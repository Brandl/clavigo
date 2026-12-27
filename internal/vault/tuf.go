package vault

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// A deliberately narrow profile: flat target names, no delegations, SHA-256,
// and an explicit repository field inside the canonical signed bytes. These
// checks do not attest a build or authorize a release without operator review.
type tufPolicy struct {
	Repository string `json:"repository"`
	Role       string `json:"role"`
	Prefix     string `json:"prefix,omitempty"`
	Until      string `json:"until"`
}

var targetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$`)
var digest256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (p tufPolicy) lifetime() time.Duration {
	switch p.Role {
	case "targets":
		return 90 * 24 * time.Hour
	case "snapshot":
		return 14 * 24 * time.Hour
	case "timestamp":
		return 48 * time.Hour
	}
	return 0
}

func deadline(text string) time.Time {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil || t.UTC().Format(time.RFC3339) != text {
		return time.Time{}
	}
	return t
}

func readPolicy(file string) (tufPolicy, error) {
	var p tufPolicy
	data, err := credential.ReadFile(file)
	if err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
		return p, errors.New("expected one TUF policy object")
	}
	owner, repo, ok := strings.Cut(p.Repository, "/")
	if !ok || !targetName.MatchString(owner) || !targetName.MatchString(repo) || p.lifetime() == 0 || p.Role == "targets" && !targetName.MatchString(p.Prefix) || p.Role != "targets" && p.Prefix != "" {
		return p, errors.New("expected repository OWNER/NAME and role targets (with prefix), snapshot or timestamp")
	}
	until, now := deadline(p.Until), time.Now()
	if !until.After(now) || until.After(now.Add(90*24*time.Hour)) {
		return p, errors.New("TUF signing deadline must be UTC, within the next 90 days")
	}
	return p, nil
}

func (p tufPolicy) encoded() string {
	if p.Role == "" {
		return ""
	}
	data, _ := json.Marshal(p)
	return string(data)
}

func policyFor(db reader, id string, n int) (tufPolicy, error) {
	var text string
	var p tufPolicy
	err := db.QueryRow(`SELECT policy FROM tuf_keys WHERE secret=? AND version=?`, id, n).Scan(&text)
	if err == sql.ErrNoRows {
		return p, nil
	}
	if err != nil || json.Unmarshal([]byte(text), &p) != nil || p.lifetime() == 0 || p.encoded() != text {
		return p, ErrPermission
	}
	return p, nil
}

func (p tufPolicy) label(id string, n int, pub []byte) []byte {
	label := managedLabel(id, n, pub)
	if p.Role != "" {
		label = append(label, "/tuf/"+p.encoded()...)
	}
	return label
}

type tufFile struct {
	Length  int64             `json:"length"`
	Hashes  map[string]string `json:"hashes"`
	Version int64             `json:"version,omitempty"`
	Custom  json.RawMessage   `json:"custom,omitempty"`
}
type tufDocument struct {
	Role       string             `json:"_type"`
	Repository string             `json:"repository"`
	Spec       string             `json:"spec_version"`
	Version    int64              `json:"version"`
	Expires    string             `json:"expires"`
	Targets    map[string]tufFile `json:"targets,omitempty"`
	Meta       map[string]tufFile `json:"meta,omitempty"`
}

func (p tufPolicy) validate(message []byte) (tufDocument, error) {
	var doc tufDocument
	if json.Unmarshal(message, &doc) != nil || doc.Repository != p.Repository || doc.Role != p.Role || doc.Spec != metadata.SPECIFICATION_VERSION || doc.Version < 1 || doc.Version > 1<<53-1 {
		return doc, ErrPermission
	}
	// Re-encode the typed document, not a generic input map. Unknown fields,
	// alternate spellings, duplicate keys and hidden delegations must not pass.
	canonical, err := cjson.EncodeCanonical(doc)
	if err != nil || !bytes.Equal(message, canonical) {
		return doc, ErrPermission
	}
	files := doc.Targets
	if p.Role == "targets" {
		if len(files) == 0 || doc.Meta != nil {
			return doc, ErrPermission
		}
	} else {
		files = doc.Meta
		if len(files) != 1 || doc.Targets != nil {
			return doc, ErrPermission
		}
	}
	for name, f := range files {
		if f.Length <= 0 || len(f.Hashes) != 1 || !digest256.MatchString(f.Hashes["sha256"]) {
			return doc, ErrPermission
		}
		if p.Role == "targets" {
			if f.Version != 0 || !targetName.MatchString(name) || !strings.HasPrefix(name, p.Prefix) {
				return doc, ErrPermission
			}
		} else {
			expected := "targets.json"
			if p.Role == "timestamp" {
				expected = "snapshot.json"
			}
			if name != expected || f.Version <= 0 || f.Custom != nil {
				return doc, ErrPermission
			}
		}
	}
	return doc, nil
}

func (q *SignatureRequest) checkPolicy(db reader) error {
	p := q.policy
	if p.Role == "" {
		return nil
	}
	if !q.withinPolicy(time.Now()) {
		return ErrPermission
	}
	var last int64
	if db.QueryRow(`SELECT coalesce(max(version),0) FROM tuf_versions WHERE repository=? AND role=?`, p.Repository, p.Role).Scan(&last) != nil || last >= q.document.Version {
		return ErrPermission
	}
	return nil
}

func (q *SignatureRequest) withinPolicy(now time.Time) bool {
	if q.policy.Role == "" {
		return true
	}
	expires := deadline(q.document.Expires)
	return now.Before(deadline(q.policy.Until)) && expires.After(now) && !expires.After(now.Add(q.policy.lifetime()))
}

func (q *SignatureRequest) advance(tx *sql.Tx) error {
	if q.policy.Role == "" {
		return nil
	}
	var signed int64
	err := tx.QueryRow(`INSERT INTO tuf_versions(repository,role,version) VALUES(?,?,?) ON CONFLICT(repository,role) DO UPDATE SET version=excluded.version WHERE version<excluded.version RETURNING version`, q.policy.Repository, q.policy.Role, q.document.Version).Scan(&signed)
	if err != nil {
		return fmt.Errorf("cannot advance TUF metadata version: %w", err)
	}
	return nil
}
