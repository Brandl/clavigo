package vault

import (
	"database/sql"
	"errors"
	"io"
	"strings"

	"github.com/Brandl/clavigo/internal/scope"
)

// Request carries data, never a command to run on the host. The server checks
// the operation, both paths of a move and the authenticated recipient again.
type Request struct {
	Action, Path, To               string
	Version                        int
	JSON                           bool
	Description                    *string
	Data                           []byte
	Values                         map[string][]byte
	Directory, Profile, Executable string
	Refs                           map[string]string
	Filters                        []string
}

func Management(args []string) (Request, error) {
	if len(args) >= 2 && args[0] == "vault" && args[1] == "audit" {
		_, err := parseAudit(args[2:])
		return Request{Action: "audit", Filters: args[2:]}, err
	}
	if len(args) < 2 || args[0] != "secrets" {
		return Request{}, errors.New("only secrets and vault audit are available remotely")
	}
	q, err := secretArgs(args[1:])
	if err != nil {
		return q, err
	}
	err = q.input()
	return q, err
}

var ErrPermission = errors.New("operation not granted")

// Only the enrolled parent can use a machine's vault permissions. A session
// needs its own borrowing grant and never inherits administration.
func (r *Binding) Remote(c scope.Context, q Request, out io.Writer) error {
	if !c.Enrolled || c.Session != "" && q.Action != "borrow" {
		return ErrPermission
	}
	denied := false
	err := r.write(func(tx *sql.Tx) error {
		var prefix string
		var audit bool
		if err := tx.QueryRow(`SELECT management,auditor FROM machines,vault WHERE name=? AND revoked=0 AND needs_review=0`, c.Client).Scan(&prefix, &audit); err != nil {
			return ErrPermission
		}
		if q.Action == "borrow" {
			err := r.borrowProject(tx, c, q, out)
			if errors.Is(err, ErrPermission) {
				denied = true
				return event(tx, "reject", "borrow", c.Recipient())
			}
			return err
		}
		if q.Action == "audit" && audit {
			filter, err := parseAudit(q.Filters)
			if err != nil {
				return err
			}
			if err := r.renderAudit(tx, out, filter); err != nil {
				return err
			}
			return event(tx, "inspect-audit", "vault", c.Client)
		}
		if q.Action == "list" && q.Path == "" {
			q.Path = prefix
		}
		within := func(path string) bool {
			return prefix != "" && validPath(path) && (path == prefix || strings.HasPrefix(path, prefix+"/"))
		}
		if q.Action == "create-batch" {
			for path := range q.Values {
				if !within(path) {
					denied = true
					return event(tx, "reject", "management", c.Client)
				}
			}
			return r.importValues(tx, q.Values, c.Client)
		}
		if !within(q.Path) || q.Action == "move" && !within(q.To) {
			denied = true
			return event(tx, "reject", "management", c.Client)
		}
		switch {
		case q.metadata():
			if err := showSecrets(tx, out, q.Action, q.Path, q.JSON); err != nil {
				return err
			}
			return event(tx, "metadata", q.Action, c.Client)
		default:
			return r.mutate(tx, q, c.Client)
		}
	})
	if err == nil && denied {
		return ErrPermission
	}
	return err
}
