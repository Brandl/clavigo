package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
)

// Read metadata only. None of these queries select a value or ciphertext.
func showSecrets(action string, args []string) error {
	asJSON := len(args) > 0 && args[len(args)-1] == "--json"
	if asJSON {
		args = args[:len(args)-1]
	}
	var path string
	if len(args) == 1 {
		path = args[0]
	}
	if len(args) > 1 || len(args) == 0 && action != "list" || len(args) == 1 && (!validPath(path) || strings.HasPrefix(path, "--")) {
		return errors.New("expected a vault path and optional trailing --json; see clavigo secrets --help")
	}
	v, err := openVault()
	if err != nil {
		return err
	}
	defer v.db.Close()
	switch action {
	case "list":
		return v.listSecrets(path, asJSON)
	case "inspect":
		err = v.inspectSecret(path, asJSON)
	case "history":
		err = v.secretHistory(path, asJSON)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("secret %q not found; check clavigo secrets list", path)
	}
	return err
}

type summary struct {
	Path    string `json:"path"`
	Version int    `json:"version"`
	Deleted bool   `json:"deleted"`
}

func (s summary) state() string {
	if s.Deleted {
		return "deleted"
	}
	return "active"
}

func (v *vault) listSecrets(prefix string, asJSON bool) error {
	rows, err := v.db.Query(`SELECT path,version,deleted FROM secrets
 WHERE ?1='' OR path=?1 OR instr(path,?1||'/')=1 ORDER BY path`, prefix)
	if err != nil {
		return err
	}
	defer rows.Close()
	entries := []summary{}
	for rows.Next() {
		var s summary
		if err := rows.Scan(&s.Path, &s.Version, &s.Deleted); err != nil {
			return err
		}
		entries = append(entries, s)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(entries)
	}
	if len(entries) == 0 {
		if prefix == "" {
			fmt.Println("No secrets yet. Use clavigo import PREFIX FILE or clavigo secrets put PATH.")
		} else {
			fmt.Printf("No secrets under %q.\n", prefix)
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PATH\tVERSION\tSTATE")
	for _, s := range entries {
		fmt.Fprintf(w, "%s\t%d\t%s\n", s.Path, s.Version, s.state())
	}
	return w.Flush()
}

func (v *vault) inspectSecret(path string, asJSON bool) error {
	var s struct {
		summary
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Fields      []string `json:"fields"`
		Resources   []string `json:"resources"`
	}
	var names, resources []byte
	err := v.db.QueryRow(`SELECT s.id,s.path,s.description,s.deleted,s.version,v.fields,
 (SELECT json_group_array(name ORDER BY name) FROM resources WHERE secret=s.id)
 FROM secrets s JOIN versions v ON v.secret=s.id AND s.version=v.version WHERE s.path=?`, path).Scan(&s.ID, &s.Path, &s.Description, &s.Deleted, &s.Version, &names, &resources)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(names, &s.Fields); err != nil {
		return err
	}
	if err = json.Unmarshal(resources, &s.Resources); err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(s)
	}
	fmt.Printf("Path: %s\nVersion: %d (%s)\nFields: %s\n", s.Path, s.Version, s.state(), strings.Join(s.Fields, ", "))
	if s.Description != "" {
		fmt.Printf("Description: %q\n", s.Description)
	}
	bindings := strings.Join(s.Resources, ", ")
	if bindings == "" {
		bindings = "none"
	}
	fmt.Println("Broker resources:", bindings)
	return nil
}

func (v *vault) secretHistory(path string, asJSON bool) error {
	rows, err := v.db.Query(`SELECT v.version,v.created,v.fields FROM versions v JOIN secrets s ON s.id=v.secret WHERE s.path=? ORDER BY v.version DESC`, path)
	if err != nil {
		return err
	}
	defer rows.Close()
	type version struct {
		Version int      `json:"version"`
		Created string   `json:"created"`
		Fields  []string `json:"fields"`
	}
	var history []version
	for rows.Next() {
		var r version
		var fields []byte
		if err := rows.Scan(&r.Version, &r.Created, &fields); err != nil {
			return err
		}
		if err := json.Unmarshal(fields, &r.Fields); err != nil {
			return err
		}
		history = append(history, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(history) == 0 {
		return sql.ErrNoRows
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(history)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "VERSION\tCREATED (UTC)\tFIELDS")
	for _, r := range history {
		fmt.Fprintf(w, "%d\t%s\t%s\n", r.Version, r.Created, strings.Join(r.Fields, ", "))
	}
	return w.Flush()
}
