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

	"github.com/Brandl/clavigo/internal/credential"

	"golang.org/x/term"
)

const Usage = `usage: clavigo vault init | backup FILE | restore FILE | activate --reviewed | audit
       clavigo secrets put PATH [--json] [--description TEXT] < INPUT
       clavigo secrets list [PREFIX] | inspect PATH | history PATH
       clavigo secrets move PATH NEW_PATH | rollback PATH VERSION
       clavigo secrets delete PATH | restore PATH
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
	if args[0] == "vault" {
		if args[1] == "init" && len(args) == 2 {
			return initVault(nil)
		}
		if args[1] == "restore" && len(args) == 3 {
			return restoreVault(args[2])
		}
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	if err = v.command(args[0], args[1], args[2:]); errors.Is(err, sql.ErrNoRows) {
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
		if action == "list" && n <= 1 {
			prefix := ""
			if n == 1 {
				prefix = args[0]
			}
			return v.printRows(`SELECT json_object('path',path,'version',version,'deleted',deleted) FROM secrets
			 WHERE ?1='' OR path=?1 OR instr(path,?1||'/')=1 ORDER BY path`, prefix)
		}
		if n == 0 {
			return errors.New(Usage)
		}
		path := args[0]
		switch {
		case action == "inspect" && n == 1:
			var metadata string
			err := v.db.QueryRow(`SELECT json_object('id',s.id,'path',s.path,'description',s.description,'deleted',s.deleted,
			 'version',s.version,'fields',json(v.fields),'resources',json((SELECT json_group_array(name) FROM resources WHERE secret=s.id)))
			 FROM secrets s JOIN versions v ON v.secret=s.id AND s.version=v.version WHERE s.path=?`, path).Scan(&metadata)
			if err != nil {
				return err
			}
			_, err = fmt.Println(metadata)
			return err
		case action == "history" && n == 1:
			return v.printRows(`SELECT json_object('version',v.version,'created',v.created,'fields',json(v.fields))
			 FROM versions v JOIN secrets s ON s.id=v.secret WHERE s.path=? ORDER BY v.version DESC`, path)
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
