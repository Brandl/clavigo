package broker

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/vault"
)

// The broker pins one resource. Only vault-backed approvals survive a restart.
type broker struct {
	name, origin string
	endpoint     *url.URL
	bearer       string
	disclosure   []byte            // Only set for a disclosure-only resource.
	clients      map[string]string // token -> operator-assigned name
	identities   map[string]string // name -> token, for binding grants across restarts
	binding      *vault.Binding
	ttl          time.Duration

	mu      sync.Mutex
	pending map[string]*approval
}

type approval struct {
	client, reason string
	path           string
	version        int
	expires        time.Time
	reviewToken    string
	decided        chan struct{}
	decision       string
}

func newBroker(name string, target []string) (*broker, error) {
	b := &broker{name: name, bearer: os.Getenv("CLAVIGO_UPSTREAM_TOKEN"),
		clients: make(map[string]string), pending: make(map[string]*approval), ttl: 5 * time.Minute}
	switch {
	case len(target) == 1 && target[0] == "--vault":
		if b.bearer != "" {
			return nil, errors.New("unset CLAVIGO_UPSTREAM_TOKEN when using the vault")
		}
	case len(target) == 1:
		u, err := credential.HTTPS(target[0])
		if err != nil {
			return nil, err
		}
		if !credential.ValidToken(b.bearer) {
			return nil, errors.New("set CLAVIGO_UPSTREAM_TOKEN")
		}
		b.endpoint = u
	case len(target) == 2 && target[0] == "--disclose-file":
		if b.bearer != "" {
			return nil, errors.New("unset CLAVIGO_UPSTREAM_TOKEN before enabling disclosure")
		}
		value, err := credential.ReadFile(target[1])
		if err != nil {
			return nil, err
		}
		b.disclosure = value
	default:
		return nil, errors.New("expected --vault, HTTPS_URL or --disclose-file PATH")
	}
	var clients map[string]string
	if json.Unmarshal([]byte(os.Getenv("CLAVIGO_CLIENTS")), &clients) != nil || len(clients) == 0 {
		return nil, errors.New("set CLAVIGO_CLIENTS to a JSON object mapping client names to tokens")
	}
	b.identities = clients
	for name, token := range clients {
		if !credential.ValidName(name) || !credential.ValidToken(token) || token == b.bearer || token == string(b.disclosure) || b.clients[token] != "" {
			return nil, errors.New("use valid client names and distinct bearer tokens")
		}
		b.clients[token] = name
	}
	if raw := os.Getenv("CLAVIGO_APPROVAL_TTL"); raw != "" {
		var err error
		b.ttl, err = time.ParseDuration(raw)
		if err != nil || b.ttl <= 0 || b.ttl > 15*time.Minute {
			return nil, errors.New("approval lifetime must be positive and at most 15m")
		}
	}
	if target[0] == "--vault" {
		binding, err := vault.OpenBinding(name)
		if err != nil {
			return nil, err
		}
		b.binding = binding
		if binding.Target() != credential.Disclosure {
			b.endpoint, err = credential.HTTPS(binding.Target())
			if err != nil {
				binding.Close()
				return nil, err
			}
		}

	}
	return b, nil
}

func (b *broker) approvalAction() string {
	if b.endpoint == nil {
		return "disclose"
	}
	return "approve"
}

func (b *broker) clientAPI() http.Handler {
	auth := func(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			client := b.clients[token]
			if !ok || client == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next(w, r, client)
		}
	}
	mux := http.NewServeMux()
	if b.endpoint == nil {
		mux.HandleFunc("POST /disclosures/"+b.name, auth(b.create))
		mux.HandleFunc("POST /collect/{id}", auth(b.redeem))
	} else {
		mux.HandleFunc("POST /requests/"+b.name, auth(b.create))
		mux.HandleFunc("POST /redeem/{id}", auth(b.redeem))
	}
	return mux
}

func (b *broker) create(w http.ResponseWriter, r *http.Request, client string) {
	reason, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil || !utf8.Valid(reason) || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	id := rand.Text()
	a := &approval{client: client,
		reason: string(reason), expires: time.Now().Add(b.ttl), decided: make(chan struct{})}
	if b.binding != nil {
		a.path, a.version, err = b.binding.Current()
		if err != nil {
			w.WriteHeader(http.StatusGone)
			return
		}
	}
	b.mu.Lock()
	if len(b.pending) >= 128 {
		b.mu.Unlock()
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b.pending[id] = a
	b.mu.Unlock()
	time.AfterFunc(b.ttl, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.pending[id] == a {
			delete(b.pending, id)
			if a.decision == "" {
				close(a.decided)
			}
		}
	})
	w.Header().Set("Location", b.origin+"/approve/"+id)
	w.WriteHeader(http.StatusCreated)
}

func (b *broker) redeem(w http.ResponseWriter, r *http.Request, client string) {
	id := r.PathValue("id")
	b.mu.Lock()
	a := b.pending[id]
	b.mu.Unlock()
	if a == nil && b.binding != nil {
		b.dispatch(w, r, id, client)
		return
	}
	if a == nil || a.client != client {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case <-r.Context().Done():
		return
	case <-a.decided:
	}
	// Spend the grant before any upstream call or credential transfer.
	b.mu.Lock()
	status := 0
	switch {
	case !time.Now().Before(a.expires):
		status = http.StatusGone
	case a.decision != b.approvalAction():
		delete(b.pending, id)
		status = http.StatusForbidden
	case b.pending[id] != a:
		status = http.StatusConflict
	default:
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if status != 0 {
		w.Header().Set("Clavigo-Decision", "rejected")
		w.WriteHeader(status)
		return
	}
	b.dispatch(w, r, id, client)
}

func (b *broker) dispatch(w http.ResponseWriter, r *http.Request, id, client string) {
	value := b.disclosure
	if b.binding != nil {
		var err error
		value, err = b.binding.Spend(id, client, b.identities[client])
		if err == sql.ErrNoRows {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	if b.endpoint == nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(value)))
		w.Write(value)
		return
	}
	bearer := b.bearer
	if b.binding != nil {
		bearer = string(value)
	}
	relay.GET(b.endpoint, w, r, bearer)
}
