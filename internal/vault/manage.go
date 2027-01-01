package vault

import (
	"bytes"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/storage"

	"golang.org/x/term"
)

const Usage = `usage: clavigo vault backup FILE
       clavigo vault check
       clavigo vault restore FILE
       clavigo vault activate --reviewed
       ` + auditUsage + `
       clavigo secrets list [PREFIX] [--json]
       clavigo secrets inspect PATH [--json | --within DIRECTORY]
       clavigo secrets history PATH [--json]
       clavigo keys generate PATH --type ed25519 [--tuf POLICY [--resource NAME --requester MACHINE]]
       clavigo keys rotate PATH [--tuf POLICY]
       clavigo keys retire PATH VERSION
       clavigo keys revoke PATH VERSION
       clavigo keys public PATH [VERSION]
       clavigo secrets set PATH [--json] [--description TEXT]
       clavigo secrets move PATH NEW_PATH
       clavigo secrets rollback PATH VERSION
       clavigo secrets delete PATH
       clavigo secrets restore PATH
       clavigo resources add NAME HTTPS_ORIGIN [--unlock]   (create a new secret named NAME)
       clavigo resources add NAME --secret PATH [--field FIELD] (--https ORIGIN | --get URL | --borrow)
       clavigo resources add NAME --key PATH --version VERSION (--sign | --tuf)
       clavigo resources list
       clavigo resources inspect NAME
       clavigo resources remove NAME
       clavigo machines approve CODE
       clavigo machines permissions NAME [--manage PREFIX] [--audit] [--operator]
       clavigo machines list
       clavigo machines revoke NAME
       clavigo access grant NAME --machine MACHINE (--borrow | --allow 'METHOD /path') [--duration TIME] [--uses N]
       clavigo access grant NAME SUBJECT --allow 'METHOD /path' [--duration TIME] [--uses N] [--follow-rotation]
       clavigo access grant --borrow MACHINE DIRECTORY [--session ID] [--profile NAME] [--duration TIME] [--uses N] [--follow-rotation] VARIABLE=PATH ...
       clavigo access list --all
       clavigo access revoke ID
       clavigo sessions list
       clavigo sessions end ID`

func Manage(args []string) error {
	if len(args) < 2 {
		return errors.New(Usage)
	}
	group, action, rest := args[0], args[1], args[2:]
	if group == "vault" && action == "restore" && len(rest) == 1 {
		return restoreVault(rest[0])
	}
	joint := group == "keys" && action == "generate" && len(rest) == 9 && rest[3] == "--tuf" && rest[5] == "--resource" && rest[7] == "--requester"
	delegated := group == "grants" && action == "grant" && len(rest) >= 4 && rest[1] == "--machine"
	if joint || delegated {
		if joint && (!credential.ValidName(rest[6]) || !credential.ValidMachineName(rest[8])) || delegated && (!credential.ValidName(rest[0]) || !credential.ValidMachineName(rest[2])) {
			return errors.New(Usage)
		}
		password, err := credential.ReadMaster(false)
		if err != nil {
			return err
		}
		defer clear(password)
		v, err := openForUnlock(password)
		if err != nil {
			return err
		}
		defer v.db.Close()
		op, err := grant.ReadOperator(os.Getenv("CLAVIGO_OPERATOR_FILE"))
		if err != nil {
			return err
		}
		defer clear(op.Executor)
		defer clear(op.ServerKey)
		if delegated {
			return v.delegate(rest[0], rest[2], rest[3:], op.Authority, password)
		}
		if op.Authority.Check(password) != nil {
			return errors.New("cannot authenticate grant authority")
		}
		return v.writeKey(action, rest[:5], &signerSetup{rest[6], rest[8], op.Authority.Identity})
	}
	var q Request
	if group == "secrets" {
		var err error
		q, err = secretArgs(args[1:])
		if err != nil {
			return err
		}
	}
	if group == "vault" && action == "audit" {
		return audit(rest)
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	if group == "keys" {
		if action == "public" {
			return v.publicKey(os.Stdout, rest)
		}
		return v.manageKey(action, rest)
	}
	if group == "secrets" {
		if err := q.input(); err != nil {
			return err
		}
		defer clear(q.Data)
		if q.metadata() {
			err := showSecrets(v.db, os.Stdout, q.Action, q.Path, q.JSON)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("secret %q not found; check clavigo secrets list", q.Path)
			}
			return err
		}
		err = v.write(func(tx *sql.Tx) error { return v.mutate(tx, q, "operator") })
	} else {
		err = v.command(group, action, rest)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("secret, resource, version, session or grant not found")
	}
	return err
}

func (v *vault) command(group, action string, args []string) error {
	n := len(args)
	switch group {
	case "vault":
		switch {
		case action == "check" && n == 0:
			if err := storage.VerifyLayout(v.db, storage.Version, storage.Schema); err != nil {
				return err
			}
			fmt.Println("Vault key, schema, SQLite integrity and foreign keys verified.")
			return v.checkAuthority(os.Stdout)
		case action == "backup" && n == 1:
			return v.backup(args[0])
		case action == "activate" && n == 1 && args[0] == "--reviewed":
			return v.activate()
		}
	case "sessions":
		if action == "list" && n == 0 {
			return v.sessions()
		}
		if action == "end" && n == 1 {
			return v.End(args[0])
		}
	case "machines":
		return v.machines(action, args)
	case "grants":
		if action == "grant" && n >= 4 && args[0] == "--borrow" {
			return v.approveProject(args[1:])
		}
		if action == "grant" && n >= 3 {
			return v.addGrant(args[0], args[1], args[2:])
		}
		if action == "list" && n == 0 {
			return v.grants()
		}
		if action == "revoke" && n == 1 {
			return v.revoke(args[0])
		}
	case "resources":
		const resources = `SELECT json_object('name',r.name,'path',s.path,'field',r.field,'target',r.target,
 'version',coalesce(k.version,s.version),'tuf',json((SELECT policy FROM tuf_keys WHERE secret=k.secret AND version=k.version))) FROM resources r JOIN secrets s ON s.id=r.secret
 LEFT JOIN managed_keys k ON k.secret=r.secret AND r.target='` + signTarget + `'||k.version`
		switch {
		case action == "list" && n == 0:
			return v.printRows(resources + ` ORDER BY r.name`)
		case action == "inspect" && n == 1:
			var line string
			if err := v.db.QueryRow(resources+` WHERE r.name=?`, args[0]).Scan(&line); err != nil {
				return err
			}
			_, err := fmt.Println(line)
			return err
		case action == "add":
			return v.addResource(args)
		case action == "remove" && n == 1:
			return v.unbind(args[0])
		}

	}
	return errors.New(Usage)
}

func (v *vault) addResource(args []string) error {
	invalid := errors.New("choose one resource type; see clavigo resources add --help")
	if len(args) < 2 || !credential.ValidName(args[0]) {
		return invalid
	}
	name := args[0]
	if len(args) == 2 && credential.ValidOrigin(args[1]) {
		return v.createAPI(name, args[1])
	}
	if len(args) < 4 {
		return invalid
	}
	path, opts := args[2], args[3:]
	switch args[1] {
	case "--key":
		if len(opts) < 3 || opts[0] != "--version" {
			return invalid
		}
		if len(opts) == 3 && (opts[2] == "--sign" || opts[2] == "--tuf") {
			return v.bindSigner(name, path, opts[1], opts[2] == "--tuf")
		}
	case "--secret":
		field := "value"
		if len(opts) >= 2 && opts[0] == "--field" {
			field, opts = opts[1], opts[2:]
		}
		if len(opts) == 1 && opts[0] == "--borrow" {
			return v.bind(name, path, field, credential.Disclosure, false)
		}
		if len(opts) == 2 && (opts[0] == "--https" || opts[0] == "--get") && opts[1] != credential.Disclosure {
			return v.bind(name, path, field, opts[1], opts[0] == "--https")
		}
	}
	return invalid
}

func readValue(label string) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return credential.Read(os.Stdin)
	}
	fmt.Fprintf(os.Stderr, "%s (hidden): ", label)
	data, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	defer clear(data)
	if err != nil {
		return nil, err
	}
	return credential.Read(bytes.NewReader(data))
}

func (q Request) metadata() bool {
	return q.Action == "list" || q.Action == "inspect" || q.Action == "history"
}

func secretArgs(args []string) (Request, error) {
	var q Request
	if len(args) == 0 {
		return q, errors.New(Usage)
	}
	q.Action, args = args[0], args[1:]
	if q.metadata() {
		q.JSON = len(args) > 0 && args[len(args)-1] == "--json"
		if q.JSON {
			args = args[:len(args)-1]
		}
		if len(args) == 1 && validPath(args[0]) && !strings.HasPrefix(args[0], "--") {
			q.Path = args[0]
		} else if q.Action != "list" || len(args) != 0 {
			return q, errors.New("expected a vault path and optional trailing --json; see clavigo secrets --help")
		}
		return q, nil
	}
	if len(args) == 0 || !validPath(args[0]) {
		return q, errors.New("invalid secret path; see clavigo secrets --help")
	}
	q.Path, args = args[0], args[1:]
	switch {
	case q.Action == "rollback" && len(args) == 1:
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 {
			return q, errors.New("expected a positive version")
		}
		q.Version = n
		return q, nil
	case q.Action == "move" && len(args) == 1 && validPath(args[0]):
		q.To = args[0]
		return q, nil
	case (q.Action == "delete" || q.Action == "restore") && len(args) == 0:
		return q, nil
	case q.Action != "set":
		return q, errors.New("unknown secrets command or arguments; see clavigo secrets --help")
	}

	flags := flag.NewFlagSet("set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	multi := flags.Bool("json", false, "")
	var description *string
	flags.Func("description", "", func(text string) error { description = &text; return nil })
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return q, errors.New(Usage)
	}
	// Keep the direct protocol stable across the CLI rename. Only `set` is
	// accepted on the command line; the authenticated wire action is `put`.
	q.Action = "put"
	q.JSON, q.Description = *multi, description
	return q, nil
}

func (q *Request) input() error {
	if q.Action != "put" {
		return nil
	}
	var err error
	q.Data, err = readValue("Value")
	return err
}

func (v *vault) mutate(tx *sql.Tx, q Request, actor string) error {
	if !validPath(q.Path) {
		return errors.New("invalid secret path")
	}
	switch q.Action {
	case "put":
		if len(q.Data) == 0 || len(q.Data) > 65536 {
			return errors.New("expected 1 to 65536 bytes")
		}
		values := fields{"value": q.Data}
		if q.JSON {
			var err error
			values, err = namedFields(q.Data)
			if err != nil {
				return err
			}
		}
		return v.putVersion(tx, q.Path, values, q.Description, 0, actor)
	case "rollback":
		if q.Version > 0 {
			return v.putVersion(tx, q.Path, nil, nil, q.Version, actor)
		}
	case "move":
		if validPath(q.To) {
			return change(tx, q.Action, q.Path, q.To, actor)
		}
	case "delete", "restore":
		return change(tx, q.Action, q.Path, "", actor)
	}
	return errors.New(Usage)
}

// Only explicit metadata projections reach stdout, never decrypted records.
func (v *vault) printRows(query string, args ...any) error {
	rows, err := v.db.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		if err = rows.Scan(&line); err != nil {
			return err
		}
		if _, err = fmt.Println(line); err != nil {
			return err
		}
	}
	return rows.Err()
}
