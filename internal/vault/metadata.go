package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

type reader interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// Collect a complete result before writing either JSON or a human-readable table.
func collect[T any](db reader, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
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
func showSecrets(db reader, out io.Writer, action, path string, asJSON bool) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	switch action {
	case "list":
		entries, err := collect(db, `SELECT path,version,deleted FROM secrets
   WHERE ?1='' OR path=?1 OR instr(path,?1||'/')=1 ORDER BY path`, func(rows *sql.Rows, s *summary) error {
			return rows.Scan(&s.Path, &s.Version, &s.Deleted)
		}, path)
		if err != nil {
			return err
		}
		if asJSON {
			return json.NewEncoder(out).Encode(entries)
		}
		switch {
		case len(entries) > 0:
			fmt.Fprintln(w, "PATH\tVERSION\tSTATE")
			for _, s := range entries {
				fmt.Fprintf(w, "%s\t%d\t%s\n", s.Path, s.Version, s.state())
			}
		case path == "":
			fmt.Fprintln(w, "No secrets yet. Use clavigo secrets import PREFIX FILE or clavigo secrets put PATH.")
		default:
			fmt.Fprintf(w, "No secrets under %q.\n", path)
		}
	case "history":
		type version struct {
			Version int      `json:"version"`
			Created string   `json:"created"`
			Fields  []string `json:"fields"`
		}
		history, err := collect(db, `SELECT v.version,v.created,v.fields FROM versions v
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
			return json.NewEncoder(out).Encode(history)
		}
		fmt.Fprintln(w, "VERSION\tCREATED (UTC)\tFIELDS")
		for _, r := range history {
			fmt.Fprintf(w, "%d\t%s\t%s\n", r.Version, r.Created, strings.Join(r.Fields, ", "))
		}
	case "inspect":
		return inspectSecret(db, out, path, asJSON)
	default:
		return errors.New(Usage)
	}
	return w.Flush()
}

func inspectSecret(db reader, out io.Writer, path string, asJSON bool) error {
	var s struct {
		summary
		ID          string   `json:"id"`
		Description string   `json:"description"`
		Fields      []string `json:"fields"`
		Resources   []string `json:"resources"`
	}
	var names, resources []byte
	err := db.QueryRow(`SELECT s.id,s.path,s.description,s.deleted,s.version,v.fields,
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
		return json.NewEncoder(out).Encode(s)
	}
	fmt.Fprintf(out, "Path: %s\nVersion: %d (%s)\nFields: %s\n", s.Path, s.Version, s.state(), strings.Join(s.Fields, ", "))
	if s.Description != "" {
		fmt.Fprintf(out, "Description: %q\n", s.Description)
	}
	bindings := strings.Join(s.Resources, ", ")
	if bindings == "" {
		bindings = "none"
	}
	_, err = fmt.Fprintln(out, "Broker resources:", bindings)
	return err
}
