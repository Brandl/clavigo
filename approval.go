package main

import (
	"crypto/rand"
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
)

// A process serves one immutable resource revision. Reconfiguration requires a
// restart, which also discards every approval tied to the previous revision.
type broker struct {
	name, origin string
	endpoint     *url.URL
	bearer       string
	disclosure   []byte            // Only set for a disclosure-only resource.
	clients      map[string]string // token -> operator-assigned name
	ttl          time.Duration

	mu      sync.Mutex
	pending map[string]*approval
}

type approval struct {
	client, reason string
	expires        time.Time
	reviewToken    string
	decided        chan struct{}
	decision       string
}

func newBroker(name string, target []string) (*broker, error) {
	b := &broker{name: name, bearer: os.Getenv("CLAVIGO_UPSTREAM_TOKEN"),
		clients: make(map[string]string), pending: make(map[string]*approval), ttl: 5 * time.Minute}
	switch {
	case len(target) == 1:
		u, err := url.Parse(target[0])
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return nil, errors.New("expected an HTTPS endpoint without user info or fragment")
		}
		if !bearerToken.MatchString(b.bearer) {
			return nil, errors.New("set CLAVIGO_UPSTREAM_TOKEN")
		}
		b.endpoint = u
	case len(target) == 2 && target[0] == "--disclose-file":
		if b.bearer != "" {
			return nil, errors.New("unset CLAVIGO_UPSTREAM_TOKEN before enabling disclosure")
		}
		value, err := readSecret(target[1])
		if err != nil {
			return nil, err
		}
		b.disclosure = value
	default:
		return nil, errors.New(usage)
	}
	var clients map[string]string
	if json.Unmarshal([]byte(os.Getenv("CLAVIGO_CLIENTS")), &clients) != nil || len(clients) == 0 {
		return nil, errors.New("set CLAVIGO_CLIENTS to a JSON object mapping client names to tokens")
	}
	for name, token := range clients {
		if !resourceName.MatchString(name) || !bearerToken.MatchString(token) || token == b.bearer || token == string(b.disclosure) || b.clients[token] != "" {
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
	return b, nil
}

func (b *broker) approvalAction() string {
	if b.disclosure != nil {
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
	if b.disclosure != nil {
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
	if b.disclosure != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(b.disclosure)))
		w.Write(b.disclosure)
		return
	}
	b.relay(w, r)
}
