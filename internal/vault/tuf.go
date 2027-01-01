package vault

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/storage"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// A deliberately narrow profile: flat target names, no delegations, SHA-256,
// and an explicit repository field inside the canonical signed bytes. These
// checks do not attest a build or authorize a release without operator review.
type tufPolicy credential.TUFPolicy

var digest256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

func (p tufPolicy) lifetime() time.Duration { return credential.TUFPolicy(p).Lifetime() }

func readPolicy(file string) (tufPolicy, error) {
	var p tufPolicy
	data, err := credential.ReadFile(file)
	if err != nil {
		return p, err
	}
	policy, err := credential.ParseTUFPolicy(data)
	return tufPolicy(policy), err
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
	return storage.SigningLabel(id, n, pub, p.encoded())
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
			if f.Version != 0 || !credential.ValidTargetName(name) || !strings.HasPrefix(name, p.Prefix) {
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
	expires := credential.Deadline(q.document.Expires)
	return now.Before(credential.Deadline(q.policy.Until)) && expires.After(now) && !expires.After(now.Add(q.policy.lifetime()))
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
