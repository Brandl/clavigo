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

// Collect a complete result before writing either JSON or a human-readable table.
func collect[T any](db *sql.DB, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []T{}
	for rows.Next() {
		var entry T
		if err := scan(rows, &entry); err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, rows.Err()
}

// These queries read names and version metadata, never credential ciphertext.
func (v *vault) showSecrets(action, path string, asJSON bool) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	switch action {
	case "list":
		entries, err := collect(v.db, `SELECT path,version,deleted FROM secrets
   WHERE ?1='' OR path=?1 OR instr(path,?1||'/')=1 ORDER BY path`, func(rows *sql.Rows, s *summary) error {
			return rows.Scan(&s.Path, &s.Version, &s.Deleted)
		}, path)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(entries)
		}
		switch {
		case len(entries) > 0:
			fmt.Fprintln(w, "PATH\tVERSION\tSTATE")
			for _, s := range entries {
				fmt.Fprintf(w, "%s\t%d\t%s\n", s.Path, s.Version, s.state())
			}
		case path == "":
			fmt.Fprintln(w, "No secrets yet. Use clavigo import PREFIX FILE or clavigo secrets put PATH.")
		default:
			fmt.Fprintf(w, "No secrets under %q.\n", path)
		}
	case "history":
		type version struct {
			Version int      `json:"version"`
			Created string   `json:"created"`
			Fields  []string `json:"fields"`
		}
		history, err := collect(v.db, `SELECT v.version,v.created,v.fields FROM versions v
   JOIN secrets s ON s.id=v.secret WHERE s.path=? ORDER BY v.version DESC`, func(rows *sql.Rows, r *version) error {
			var fields []byte
			if err := rows.Scan(&r.Version, &r.Created, &fields); err != nil {
				return err
			}
			return json.Unmarshal(fields, &r.Fields)
		}, path)
		if err != nil {
			return err
		}
		if len(history) == 0 {
			return sql.ErrNoRows
		}
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(history)
		}
		fmt.Fprintln(w, "VERSION\tCREATED (UTC)\tFIELDS")
		for _, r := range history {
			fmt.Fprintf(w, "%d\t%s\t%s\n", r.Version, r.Created, strings.Join(r.Fields, ", "))
		}
	case "inspect":
		return v.inspectSecret(path, asJSON)
	default:
		return errors.New(Usage)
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
  FROM secrets s JOIN versions v ON v.secret=s.id AND s.version=v.version WHERE s.path=?`, path).
		Scan(&s.ID, &s.Path, &s.Description, &s.Deleted, &s.Version, &names, &resources)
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
	_, err = fmt.Println("Broker resources:", bindings)
	return err
}
