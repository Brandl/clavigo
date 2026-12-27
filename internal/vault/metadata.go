package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

type summary struct {
	Path     string `json:"path"`
	Version  int    `json:"version"`
	Deleted  bool   `json:"deleted"`
	KeyState string `json:"key_state,omitempty"`
}

func (s summary) state() string {
	if s.KeyState != "" {
		return "Ed25519: " + s.KeyState
	}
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
		entries, err := collect(db, `SELECT path,version,deleted,coalesce((SELECT state FROM managed_keys WHERE secret=s.id AND version=s.version),'') FROM secrets s
   WHERE ?1='' OR path=?1 OR instr(path,?1||'/')=1 ORDER BY path`, func(rows *sql.Rows, s *summary) error {
			return rows.Scan(&s.Path, &s.Version, &s.Deleted, &s.KeyState)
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
			Version  int      `json:"version"`
			Created  string   `json:"created"`
			Fields   []string `json:"fields"`
			KeyState string   `json:"key_state,omitempty"`
		}
		history, err := collect(db, `SELECT v.version,v.created,v.fields,coalesce(k.state,'') FROM versions v
 LEFT JOIN managed_keys k ON k.secret=v.secret AND k.version=v.version
   JOIN secrets s ON s.id=v.secret WHERE s.path=? ORDER BY v.version DESC`, func(rows *sql.Rows, r *version) error {
			var fields []byte
			if err := rows.Scan(&r.Version, &r.Created, &fields, &r.KeyState); err != nil {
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
		fmt.Fprintln(w, "VERSION\tCREATED (UTC)\tFIELDS / KEY STATE")
		for _, r := range history {
			label := strings.Join(r.Fields, ", ")
			if r.KeyState != "" {
				label = "Ed25519: " + r.KeyState
			}
			fmt.Fprintf(w, "%d\t%s\t%s\n", r.Version, r.Created, label)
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
		ID             string     `json:"id"`
		Description    string     `json:"description"`
		Fields         []string   `json:"fields"`
		Resources      []string   `json:"resources"`
		Pinned         int        `json:"pinned_grants"`
		Following      int        `json:"following_grants"`
		LastDisclosure string     `json:"last_project_disclosure,omitempty"`
		Type           string     `json:"type"`
		TUF            *tufPolicy `json:"tuf,omitempty"`
	}
	var names, resources []byte
	err := db.QueryRow(`WITH permissions(secret,follow) AS (
  SELECT r.secret,a.version=0 FROM api_grants a JOIN resources r ON r.revision=a.revision
  JOIN secrets s ON s.id=r.secret WHERE (a.version=0 OR a.version=s.version)
    AND a.remaining!=0 AND (a.expires=0 OR a.expires>?2)
  UNION ALL SELECT r.secret,0 FROM grants g JOIN resources r ON r.revision=g.revision WHERE g.expires>?2
  UNION ALL SELECT s.id,p.follow FROM project_grants p JOIN secrets s ON s.path=?1
    WHERE p.remaining!=0 AND (p.expires=0 OR p.expires>?2)
    AND EXISTS(SELECT 1 FROM json_each(p.mappings) WHERE json_extract(value,'$.id')=s.id)
 ) SELECT s.id,s.path,s.description,s.deleted,s.version,v.fields,
  (SELECT json_group_array(name ORDER BY name) FROM resources WHERE secret=s.id),
  (SELECT count(*) FROM permissions WHERE secret=s.id AND follow=0),
  (SELECT count(*) FROM permissions WHERE secret=s.id AND follow=1),
  coalesce((SELECT max(at) FROM events WHERE action='disclose' AND instr(object,s.id||'@')=1),'')
 ,coalesce((SELECT state FROM managed_keys WHERE secret=s.id AND version=s.version),'')
  FROM secrets s JOIN versions v ON v.secret=s.id AND s.version=v.version WHERE s.path=?1`, path, time.Now().UnixNano()).
		Scan(&s.ID, &s.Path, &s.Description, &s.Deleted, &s.Version, &names, &resources, &s.Pinned, &s.Following, &s.LastDisclosure, &s.KeyState)
	s.Type = "opaque"
	if s.KeyState != "" {
		s.Type = "ed25519"
		policy, e := policyFor(db, s.ID, s.Version)
		if e != nil {
			return e
		}
		if policy.Role != "" {
			s.TUF = &policy
		}
	}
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
	bindings := strings.Join(s.Resources, ", ")
	if bindings == "" {
		bindings = "none"
	}
	if s.KeyState != "" {
		_, err := fmt.Fprintf(out, "Path: %s\nType: Ed25519\nVersion: %d (%s)\nPrivate key export: disabled\nSigning resources: %s\n", s.Path, s.Version, s.KeyState, bindings)
		if err == nil && s.TUF != nil {
			_, err = fmt.Fprintln(out, "TUF policy:", s.TUF.encoded())
		}
		return err
	}
	fmt.Fprintf(out, "Path: %s\nVersion: %d (%s)\nFields: %s\n", s.Path, s.Version, s.state(), strings.Join(s.Fields, ", "))
	if s.Description != "" {
		fmt.Fprintf(out, "Description: %q\n", s.Description)
	}
	fmt.Fprintln(out, "Broker resources:", bindings)
	if s.LastDisclosure != "" {
		fmt.Fprintln(out, "Last recorded project disclosure:", s.LastDisclosure)
	}
	_, err = fmt.Fprintf(out, "Rotation would invalidate %d pinned grants; %d follow replacements.\n", s.Pinned, s.Following)
	return err
}
