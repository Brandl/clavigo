package broker

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

// Machine and workload are operator assertions about a particular token, not
// values inferred from a hostname, repository, environment or client header.
type membership struct {
	Machine  string   `json:"machine"`
	Workload string   `json:"workload"`
	Projects []string `json:"projects"`
	Deny     []string `json:"deny"`
}

func (b *broker) loadContexts() error {
	raw := os.Getenv("CLAVIGO_CONTEXTS")
	if raw == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&b.contexts) != nil || dec.Decode(new(any)) != io.EOF || b.contexts == nil {
		return errors.New("invalid CLAVIGO_CONTEXTS")
	}
	for name, m := range b.contexts {
		if b.identities[name] == "" || m.Machine != "" && !credential.ValidName(m.Machine) || m.Workload != "" && !credential.ValidName(m.Workload) {
			return errors.New("invalid client, machine or workload in CLAVIGO_CONTEXTS")
		}
		for _, value := range slices.Concat(m.Projects, m.Deny) {
			if !credential.ValidName(value) {
				return errors.New("invalid project or resource in CLAVIGO_CONTEXTS")
			}
		}
	}
	return nil
}

// Machine names are never reassigned. Keep their grants and sessions in a
// different domain from gateway bearers, which cannot contain a colon.
func (b *broker) identity(name string) string {
	if b.direct && name != "" {
		return "paired:" + name
	}
	return b.identities[name]
}

func (b *broker) parent(name string) []byte {
	encoded, _ := json.Marshal(b.contexts[name])
	sum := sha256.Sum256(append(encoded, b.identity(name)...))
	return sum[:]
}

func (b *broker) authenticate(token string, peer *x509.Certificate) (scope.Context, bool) {
	c := scope.Context{Client: b.clients[token]}
	if b.direct {
		if peer == nil {
			return c, false
		}
		name, err := b.binding.MachineClient(peer, token)
		if err != nil && err != sql.ErrNoRows {
			return c, false
		}
		c.Client = name
	}
	if c.Client == "" {
		if !b.api() {
			return c, false
		}
		var parent []byte
		var err error
		c, parent, err = b.binding.Session(token)
		if err != nil || b.identity(c.Client) == "" || subtle.ConstantTimeCompare(parent, b.parent(c.Client)) != 1 {
			return c, false
		}
	}
	m := b.contexts[c.Client]
	c.Machine, c.Workload = m.Machine, m.Workload
	if b.direct {
		c.Enrolled, c.Machine = true, c.Client
	}
	return c, true
}

func (b *broker) startSession(w http.ResponseWriter, r *http.Request, c scope.Context) {
	if c.Session != "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var request struct {
		Project  string
		Isolated bool
		Duration string
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	dec.DisallowUnknownFields()
	if dec.Decode(&request) != nil || dec.Decode(new(any)) != io.EOF {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d, err := time.ParseDuration(request.Duration)
	if err != nil || d < time.Second || d > 24*time.Hour {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Project != "" && (request.Isolated || !slices.Contains(b.contexts[c.Client].Projects, request.Project)) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	c.Project, c.Isolated = request.Project, request.Isolated
	token, err := b.binding.Start(c, b.parent(c.Client), d)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, token)
}

func (b *broker) endSession(w http.ResponseWriter, r *http.Request, c scope.Context) {
	if c.Session == "" || b.binding.End(c.Session) != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *broker) accessList(w http.ResponseWriter, r *http.Request, c scope.Context) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if b.keyless {
		if err := b.binding.ScopedAccess(w, b.allowed(b.routes.bindings, c), c, b.authority.Identity); err != nil {
			w.WriteHeader(http.StatusForbidden)
		}
		return
	}
	if err := b.binding.List(w, b.allowed(b.routes.bindings, c), c, b.identity(c.Client)); err != nil {
		w.WriteHeader(http.StatusForbidden)
	}
}
