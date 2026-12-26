package vault

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

// Separate from one-shot grants: an API grant cannot be redeemed for a fixed
// request or disclosure. Install additively for databases predating API access.
const accessSchema = `CREATE TABLE IF NOT EXISTS api_grants (
 id TEXT PRIMARY KEY, proof BLOB NOT NULL,
 revision TEXT NOT NULL REFERENCES resources(revision) ON DELETE CASCADE,
 client TEXT NOT NULL, rules TEXT NOT NULL,
 version INTEGER NOT NULL, expires INTEGER NOT NULL,
 remaining INTEGER NOT NULL CHECK(remaining >= -1)
) STRICT;` + sessionSchema

func (r *Binding) API() bool { return strings.HasPrefix(r.target, "api+") }

// Browser approvals stay bound to the authenticated client or its child session.
// Only the host administrator can create shared grants (the @ namespace).
func (r *Binding) Grant(id string, c scope.Context, token string, version int, p scope.Proposal, follow bool) error {
	return r.grant(id, c, c.Recipient(), token, version, p, follow)
}

func (v *vault) addGrant(resource, subject string, args []string) error {
	if !scope.ValidSubject(subject) {
		return errors.New("expected global or comma-separated kind:name conditions")
	}
	for _, arg := range args {
		if strings.Contains(arg, "\n") {
			return errors.New("expected one line per argument")
		}
	}
	p, err := scope.Parse(args[0] + "\n" + args[1] + "\noperator\n" + strings.Join(args[2:], "\n"))
	if err != nil {
		return err
	}
	r, err := v.binding(resource)
	if err != nil {
		return err
	}
	_, version, err := r.Current()
	if err != nil {
		return err
	}
	return r.grant(rand.Text(), scope.Context{Client: "operator"}, "@"+subject, "", version, *p, false)
}

func (r *Binding) grant(id string, c scope.Context, subject, token string, version int, p scope.Proposal, follow bool) error {
	d, n, err := p.Limits()
	if err != nil {
		return err
	}
	if !r.API() {
		return errors.New("not an API binding")
	}
	if n == 0 {
		n = -1
	}
	return r.write(func(tx *sql.Tx) error {
		if err := active(tx, c); err != nil {
			return err
		}
		var expiry int64
		if d != 0 {
			expiry = time.Now().Add(d).UnixNano()
		}
		if c.Session != "" && (expiry == 0 || expiry > c.Expires) {
			expiry = c.Expires
		}
		result, err := tx.Exec(`INSERT INTO api_grants(id,proof,revision,client,rules,version,expires,remaining)
   SELECT ?,?,r.revision,?,?,CASE WHEN ? THEN 0 ELSE s.version END,?,?
   FROM resources r JOIN secrets s ON s.id=r.secret WHERE r.revision=? AND s.version=? AND s.deleted=0`, id, r.proof(id, subject, token), subject, strings.Join(p.Rules, "\n"), follow, expiry, n, r.revision, version)
		if err != nil {
			return err
		}
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return errors.New("credential changed")
		}
		return event(tx, "grant", r.name+"/"+id, c.Client)
	})
}

type permission struct {
	Resource  string `json:"resource"`
	ID        string `json:"id"`
	Subject   string `json:"subject"`
	Rules     string `json:"scope"`
	Remaining int    `json:"remaining"`
	Expires   int64  `json:"expires"`
}

// Pick one complete grant, never a union of rule fragments. Prefer session,
// then personal, then shared authority. Within a tier, spend earliest expiry first.
func (r *Binding) eligible(tx *sql.Tx, c scope.Context, token string, visit func(permission, int) bool) error {
	if err := active(tx, c); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT a.id,a.client,a.proof,a.rules,a.remaining,a.expires,s.version
 FROM api_grants a JOIN resources r ON r.revision=a.revision JOIN secrets s ON s.id=r.secret
 WHERE a.revision=? AND a.remaining!=0 AND (a.expires=0 OR a.expires>?) AND (a.version=0 OR a.version=s.version) AND s.deleted=0
 AND (a.client=? OR a.client=? OR a.client LIKE '@%')
 ORDER BY CASE WHEN a.client LIKE 'session:%' THEN 0 WHEN a.client LIKE '@%' THEN 2 ELSE 1 END,a.expires=0,a.expires,a.rowid`, r.revision, time.Now().UnixNano(), c.Recipient(), c.Client)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var p permission
		var proof []byte
		var version int
		if err := rows.Scan(&p.ID, &p.Subject, &proof, &p.Rules, &p.Remaining, &p.Expires, &version); err != nil {
			return err
		}
		if subject, shared := strings.CutPrefix(p.Subject, "@"); shared {
			if !c.Matches(subject) {
				continue
			}
			p.Subject = subject
		} else {
			if c.Isolated && p.Subject != c.Recipient() {
				continue
			}
			if subtle.ConstantTimeCompare(proof, r.proof(p.ID, p.Subject, token)) != 1 {
				continue
			}
			if p.Subject == c.Client {
				p.Subject = "identity:" + c.Client
			}
		}
		if visit(p, version) {
			break
		}
	}
	return rows.Err()
}

func (r *Binding) List(w io.Writer, bindings []*Binding, c scope.Context, token string) error {
	permissions := []permission{}
	err := r.write(func(tx *sql.Tx) error {
		for _, binding := range bindings {
			err := binding.eligible(tx, c, token, func(p permission, _ int) bool {
				p.Resource = binding.name
				permissions = append(permissions, p)
				return false
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Context scope.Context `json:"context"`
		Grants  []permission  `json:"grants"`
	}{c, permissions})
}

var ErrAmbiguous = errors.New("multiple eligible API bindings; use a resource alias")

// Use resolves the route and charges one grant under the same write lock.
// A second eligible binding is an error, not a reason to pick the first key.
func Use(candidates []*Binding, c scope.Context, token, method, path string) (*Binding, []byte, error) {
	if len(candidates) == 0 {
		return nil, nil, sql.ErrNoRows
	}
	var value []byte
	var r *Binding
	err := candidates[0].write(func(tx *sql.Tx) error {
		var id string
		var version int
		for _, candidate := range candidates {
			if candidate.vault != candidates[0].vault || !candidate.API() {
				return errors.New("invalid API route")
			}
			matched := false
			err := candidate.eligible(tx, c, token, func(p permission, v int) bool {
				if !scope.Allows(p.Rules, method, path) {
					return false
				}
				matched = true
				id, version = p.ID, v
				return true
			})
			if err != nil {
				return err
			}
			if matched {
				if r != nil {
					return ErrAmbiguous
				}
				r = candidate
			}
		}
		if r == nil {
			return sql.ErrNoRows
		}
		values, err := r.readVersion(tx, r.secret, version)
		if err != nil {
			return err
		}
		value = values[r.field]
		if !compatible(value, r.target) {
			return errors.New("credential unavailable")
		}
		if _, err = tx.Exec(`UPDATE api_grants SET remaining=remaining-1 WHERE id=? AND remaining>0`, id); err != nil {
			return err
		}
		return event(tx, "use", r.name+"/"+id, c.Recipient())
	})
	if err != nil {
		return nil, nil, err
	}
	return r, value, nil
}

func (v *vault) revoke(id string) error {
	return v.write(func(tx *sql.Tx) error {
		var name string
		if err := tx.QueryRow(`DELETE FROM api_grants WHERE id=? RETURNING (SELECT name FROM resources WHERE revision=api_grants.revision)`, id).Scan(&name); err != nil {
			return err
		}
		return event(tx, "revoke", name+"/"+id, "operator")
	})
}

func (v *vault) grants() error {
	return v.printRows(`SELECT json_object('id',a.id,'resource',r.name,'subject',CASE WHEN a.client LIKE '@%' THEN substr(a.client,2) WHEN a.client LIKE 'session:%' THEN a.client ELSE 'identity:'||a.client END,'scope',a.rules,
 'version',CASE WHEN a.version=0 THEN 'follow' ELSE a.version END,
 'expires',CASE WHEN a.expires=0 THEN 'permanent' ELSE datetime(a.expires/1000000000,'unixepoch') END,
 'remaining',CASE WHEN a.remaining=-1 THEN 'unlimited' ELSE a.remaining END)
 FROM api_grants a JOIN resources r ON a.revision=r.revision JOIN secrets s ON s.id=r.secret
 WHERE (a.version=0 OR a.version=s.version) AND a.remaining!=0 AND (a.expires=0 OR a.expires>?) ORDER BY r.name,a.client`, time.Now().UnixNano())
}
