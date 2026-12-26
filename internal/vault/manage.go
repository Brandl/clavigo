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

	"golang.org/x/term"
)

const Usage = `usage: clavigo vault init | backup FILE | restore FILE | activate --reviewed | audit
       clavigo secrets list [PREFIX] [--json]
       clavigo secrets inspect PATH [--json]
       clavigo secrets history PATH [--json]
       clavigo secrets put PATH [--json] [--description TEXT]
       clavigo secrets move PATH NEW_PATH
       clavigo secrets rollback PATH VERSION
       clavigo secrets delete PATH
       clavigo secrets restore PATH
       clavigo resources bind NAME PATH FIELD HTTPS_URL|--disclose
       clavigo resources api NAME HTTPS_ORIGIN [--unlock]   (create a new secret named NAME)
       clavigo resources api NAME PATH [FIELD] HTTPS_ORIGIN  (use an existing secret)
       clavigo resources list | unbind NAME
       clavigo grants add NAME SUBJECT DURATION USES 'METHOD /path' [...]
       clavigo grants list | revoke ID
       clavigo sessions list | end ID`

func Manage(args []string) error {
	if len(args) < 2 {
		return errors.New(Usage)
	}
	group, action, rest := args[0], args[1], args[2:]
	if group == "vault" && action == "init" && len(rest) == 0 {
		return initVault(nil)
	}
	if group == "vault" && action == "restore" && len(rest) == 1 {
		return restoreVault(rest[0])
	}
	var metadata, asJSON bool
	var path string
	if group == "secrets" {
		switch action {
		case "list", "inspect", "history":
			metadata = true
			asJSON = len(rest) > 0 && rest[len(rest)-1] == "--json"
			if asJSON {
				rest = rest[:len(rest)-1]
			}
			if len(rest) == 1 && validPath(rest[0]) && !strings.HasPrefix(rest[0], "--") {
				path = rest[0]
			} else if action != "list" || len(rest) != 0 {
				return errors.New("expected a vault path and optional trailing --json; see clavigo secrets --help")
			}
		case "put", "move", "rollback", "delete", "restore":
		default:
			return errors.New("unknown secrets command; see clavigo secrets --help")
		}
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	if metadata {
		err := v.showSecrets(action, path, asJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("secret %q not found; check clavigo secrets list", path)
		}
		return err
	}
	if err = v.command(group, action, rest); errors.Is(err, sql.ErrNoRows) {
		return errors.New("secret, resource, version, session or grant not found")
	}
	return err
}

func (v *vault) command(group, action string, args []string) error {
	n := len(args)
	switch group {
	case "vault":
		switch {
		case action == "backup" && n == 1:
			return v.backup(args[0])
		case action == "activate" && n == 1 && args[0] == "--reviewed":
			return v.activate()
		case action == "audit" && n == 0:
			return v.printRows(`SELECT json_object('at',at,'action',action,'object',object,'actor',actor) FROM events ORDER BY rowid`)
		}
	case "sessions":
		if action == "list" && n == 0 {
			return v.sessions()
		}
		if action == "end" && n == 1 {
			return v.End(args[0])
		}
	case "grants":
		if action == "add" && n >= 5 {
			return v.addGrant(args[0], args[1], args[2:])
		}
		if action == "list" && n == 0 {
			return v.grants()
		}
		if action == "revoke" && n == 1 {
			return v.revoke(args[0])
		}
	case "resources":
		switch {
		case action == "list" && n == 0:
			return v.printRows(`SELECT json_object('name',r.name,'path',s.path,'field',r.field,'target',r.target,'version',s.version) FROM resources r JOIN secrets s ON s.id=r.secret ORDER BY r.name`)
		case action == "api" && n == 2:
			return v.createAPI(args[0], args[1])
		case action == "api" && n == 3:
			return v.bind(args[0], args[1], "value", args[2], true)
		case (action == "bind" || action == "api") && n == 4:
			return v.bind(args[0], args[1], args[2], args[3], action == "api")
		case action == "unbind" && n == 1:
			return v.unbind(args[0])
		}
	case "secrets":
		if n > 0 && !validPath(args[0]) {
			return errors.New("invalid secret path")
		}
		if n == 0 {
			return errors.New(Usage)
		}
		path := args[0]
		switch {
		case action == "put":
			return v.putInput(path, args[1:])
		case action == "rollback" && n == 2:
			version, err := strconv.Atoi(args[1])
			if err != nil || version < 1 {
				return errors.New("expected a positive version")
			}
			return v.put(path, nil, nil, version)
		case action == "move" && n == 2 && validPath(args[1]):
			return v.change(action, path, args[1])
		case (action == "delete" || action == "restore") && n == 1:
			return v.change(action, path, "")
		}
	}
	return errors.New(Usage)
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

func (v *vault) putInput(path string, args []string) error {
	flags := flag.NewFlagSet("put", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	multi := flags.Bool("json", false, "")
	var description *string
	flags.Func("description", "", func(text string) error { description = &text; return nil })
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return errors.New(Usage)
	}
	data, err := readValue("Value")
	defer clear(data)
	if err != nil {
		return err
	}
	values := fields{"value": data}
	if *multi {
		values, err = namedFields(data)
		if err != nil {
			return err
		}
	}
	return v.put(path, values, description, 0)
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
