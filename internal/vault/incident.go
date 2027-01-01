package vault

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// A delivery records potential exposure, not proof the recipient saved a
// credential. Keep broker activity distinct, even for the same secret version.
type incidentKey struct {
	Actor    string `json:"actor"`
	Project  string `json:"project,omitempty"`
	Kind     string `json:"kind"`
	SecretID string `json:"secret_id,omitempty"`
	Version  int    `json:"version,omitempty"`
	Resource string `json:"resource,omitempty"`
}

type incidentRow struct {
	incidentKey
	Count          int    `json:"count"`
	First          string `json:"first"`
	Last           string `json:"last"`
	InArguments    bool   `json:"credential_in_argv"`
	Recommendation string `json:"recommendation"`
}

type incident struct {
	rows  []*incidentRow
	index map[incidentKey]*incidentRow
}

func (r *incident) add(at, actor, action, object string, d auditDetail) {
	k := incidentKey{Actor: actor, Project: d.Project, SecretID: d.SecretID, Version: d.Version}
	resource, _, _ := strings.Cut(object, "/")
	switch action {
	case "disclose":
		k.Kind = "borrow"
		if id, _, ok := strings.Cut(object, "@"); ok {
			k.SecretID = id
		}
	case "spend":
		k.Kind = "borrow"
		k.Resource = resource
	case "use":
		k.Kind = "broker"
		k.Resource = resource
	case "sign":
		k.Kind = "sign"
		k.Resource = resource
	default:
		return
	}
	row := r.index[k]
	if row == nil {
		if r.index == nil {
			r.index = make(map[incidentKey]*incidentRow)
		}
		next := "review operation"
		if k.Kind == "borrow" {
			next = "review provider rotation"
			if k.SecretID == "" || k.Version == 0 {
				next = "identify historical credential before rotation"
			}
		}
		row = &incidentRow{incidentKey: k, First: at, Recommendation: next}
		r.rows = append(r.rows, row)
		r.index[k] = row
	}
	row.Last = at
	row.Count++
	row.InArguments = row.InArguments || d.Exposure
}

func (r *incident) render(w io.Writer, asJSON bool) error {
	if asJSON {
		if r.rows == nil {
			r.rows = []*incidentRow{}
		}
		return json.NewEncoder(w).Encode(r.rows)
	}
	if len(r.rows) == 0 {
		_, err := fmt.Fprintln(w, "No matching deliveries or operations recorded.")
		return err
	}
	for _, row := range r.rows {
		id := row.SecretID
		if id == "" {
			id = "unknown"
		}
		if row.Version > 0 {
			id += fmt.Sprintf("@%d", row.Version)
		}
		context := row.Actor
		if row.Project != "" {
			context += " project=" + row.Project
		}
		if row.Resource != "" {
			context += " resource=" + row.Resource
		}
		if row.InArguments {
			context += " possible exposure in arguments"
		}
		if _, err := fmt.Fprintf(w, "%s .. %s  %s ×%d  %s  %s  %s\n", row.First, row.Last, row.Kind, row.Count, id, context, row.Recommendation); err != nil {
			return err
		}
	}
	return nil
}
