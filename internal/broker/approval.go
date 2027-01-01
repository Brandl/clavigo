package broker

import (
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

// HTTP and signing resources can share a broker. Serve plaintext disclosure alone.
type broker struct {
	direct        bool
	keyless       bool
	executor      hpke.PrivateKey
	operator      *x509.Certificate
	operatorSalt  []byte
	authority     grant.Authority
	origin        string
	clients       map[string]string // token -> operator-assigned name
	identities    map[string]string // name -> token, for binding grants across restarts
	binding       *vault.Binding    // owns the shared vault connection
	routes        *apiRoutes
	contexts      map[string]membership
	ttl           time.Duration
	commandPolicy string

	mu      sync.Mutex
	pending map[string]*approval
}

type approval struct {
	binding      *vault.Binding
	actor        scope.Context
	reason       string
	proposal     *scope.Proposal
	granted      scope.Permission
	signing      *vault.SignatureRequest
	signGrant    *vault.SignatureGrant
	offer        *grant.SignOffer
	offered      bool
	path         string
	version      int
	expires      time.Time
	reviewToken  string
	reviewDevice string
	reviewUntil  time.Time
	decided      chan struct{}
	decision     string
}

func newBroker(names []string) (*broker, error) {
	_, direct := os.LookupEnv("CLAVIGO_TLS_LISTEN")
	if len(names) == 0 && !direct {
		return nil, errors.New("expected at least one resource name")
	}
	for _, name := range names {
		if !credential.ValidName(name) {
			return nil, errors.New("expected registered resource names")
		}
	}
	b := &broker{direct: direct, clients: make(map[string]string), pending: make(map[string]*approval), ttl: 5 * time.Minute}
	var clients map[string]string
	if direct {
		if _, ok := os.LookupEnv("CLAVIGO_CLIENTS"); ok || os.Getenv("CLAVIGO_CONTEXTS") != "" {
			return nil, errors.New("direct TLS uses paired machines, not CLAVIGO_CLIENTS or CLAVIGO_CONTEXTS")
		}
	} else if json.Unmarshal([]byte(os.Getenv("CLAVIGO_CLIENTS")), &clients) != nil || len(clients) == 0 {
		return nil, errors.New("set CLAVIGO_CLIENTS to a JSON object mapping client names to tokens")
	}
	b.identities = clients
	for name, token := range clients {
		if !credential.ValidName(name) || !credential.ValidToken(token) || b.clients[token] != "" {
			return nil, errors.New("use valid client names and distinct bearer tokens")
		}
		b.clients[token] = name
	}
	if err := b.loadContexts(); err != nil {
		return nil, err
	}
	if raw := os.Getenv("CLAVIGO_APPROVAL_TTL"); raw != "" {
		var err error
		b.ttl, err = time.ParseDuration(raw)
		if err != nil || b.ttl <= 0 || b.ttl > 15*time.Minute {
			return nil, errors.New("approval lifetime must be positive and at most 15m")
		}
	}
	if _, hasKey := os.LookupEnv("CLAVIGO_KEY_FILE"); direct && !hasKey {
		if _, supplied := os.LookupEnv("CLAVIGO_PASSWORD_FD"); supplied || os.Getenv("CLAVIGO_OPERATOR_FILE") == "" {
			return nil, errors.New("scoped serving requires an operator file and no vault password")
		}
		base, err := vault.OpenExecutor()
		if err != nil {
			return nil, err
		}
		b.keyless, b.binding, b.routes = true, base, &apiRoutes{}
		if len(names) != 0 {
			first, err := base.Sibling(names[0])
			if err == nil {
				b.routes, err = registerResources(first, names[1:])
			}
			if err != nil {
				base.Close()
				return nil, err
			}
		}
		return b, nil
	}
	if len(names) == 0 {
		var err error
		b.binding, err = vault.OpenService()
		b.routes = &apiRoutes{}
		return b, err
	}
	binding, err := vault.OpenBinding(names[0])
	if err != nil {
		return nil, err
	}
	b.binding = binding
	if direct || binding.API() || binding.Signing() || len(names) > 1 {
		b.routes, err = registerResources(binding, names[1:])
	} else {
		b.commandPolicy, err = vault.CommandPolicy()
	}
	if err == nil && !direct {
		err = binding.ReserveGatewayNames(clients)
	}
	if err != nil {
		binding.Close()
		return nil, err
	}
	return b, nil
}

func (b *broker) api() bool { return b.routes != nil }

func (a *approval) action() string {
	if a.signing != nil {
		return "sign"
	}
	if a.proposal == nil {
		return "disclose"
	}
	if a.binding.FixedRule() != "" {
		return "approve"
	}
	return "grant"
}

func (b *broker) authenticated(next func(http.ResponseWriter, *http.Request, scope.Context)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" || len(r.Header.Values("Authorization")) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var peer *x509.Certificate
		if b.direct {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			peer = r.TLS.PeerCertificates[0]
		}
		c, valid := b.authenticate(token, peer)
		if !valid || !b.binding.AcceptClient(c.Client, peer) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !b.api() && slices.Contains(b.contexts[c.Client].Deny, b.binding.Name()) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next(w, r, c)
	}
}

func (b *broker) clientAPI() http.Handler {
	auth := b.authenticated
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", auth(func(w http.ResponseWriter, r *http.Request, c scope.Context) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(c)
	}))
	if b.direct {
		if !b.keyless {
			mux.HandleFunc("POST /vault", auth(b.vaultOperation))
		}
		if b.operator != nil && b.api() {
			b.operatorRoutes(mux)
		}
	}
	if b.api() {
		mux.HandleFunc("GET /access", auth(b.accessList))
		if len(b.routes.signers) > 0 {
			mux.HandleFunc("POST /sign/{resource}/{public}", auth(b.requestSignature))
			mux.HandleFunc("POST /signature/{signature}", auth(b.redeem))
		}
		if b.keyless {
			mux.HandleFunc("POST /signature/{signature}/complete", auth(b.redeem))
			mux.HandleFunc("POST /borrow/{resource}/{attempt}", auth(b.scopedBorrow))
			mux.HandleFunc("POST /execute/{resource}", auth(b.scopedExecute))
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		} else {
			mux.HandleFunc("POST /sessions", auth(b.startSession))
			mux.HandleFunc("DELETE /sessions/current", auth(b.endSession))
			mux.HandleFunc("POST /access/{resource}", auth(b.create))
			mux.HandleFunc("POST /decision/{id}", auth(b.redeem))
		}
		call := auth(b.call)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Inspect the original target before ServeMux can normalize or redirect it.
			if r.RequestURI != r.URL.Path || !strings.HasPrefix(r.RequestURI, "/") {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/broker/") {
				call(w, r)
				return
			}
			mux.ServeHTTP(w, r)
		})
	} else {
		mux.HandleFunc("POST /disclosures/"+b.binding.Name(), auth(b.create))
		mux.HandleFunc("POST /collect/{id}", auth(b.redeem))
	}
	return mux
}

func (b *broker) create(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	limit := int64(512)
	if b.api() {
		limit = scope.MaxProposal
	}
	reason, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || !utf8.Valid(reason) || r.URL.RawQuery != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	a := &approval{actor: actor, binding: b.binding, reason: string(reason)}
	if b.api() {
		name := r.PathValue("resource")
		a.binding = b.routes.names[name]
		if a.binding == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if slices.Contains(b.contexts[actor.Client].Deny, name) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.proposal, err = scope.Parse(string(reason))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !a.binding.Accepts(*a.proposal) {
			http.Error(w, "fixed GET requires one exact rule and one use", http.StatusForbidden)
			return
		}
		a.reason = a.proposal.Reason
	}
	a.path, a.version, err = a.binding.Current()
	if err != nil {
		w.WriteHeader(http.StatusGone)
		return
	}
	b.offer(w, a, time.Now().Add(b.ttl))
}

func (b *broker) requestSignature(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	name := r.PathValue("resource")
	binding := b.routes.signers[name]
	if binding == nil || slices.Contains(b.contexts[actor.Client].Deny, name) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	message, err := credential.ReadMessage(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer clear(message)
	public, err := hex.DecodeString(r.PathValue("public"))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	signing, err := binding.RequestSignature(actor, public, message)
	if err == nil && b.keyless {
		err = signing.Prepare(b.authority.Identity)
	}
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	expires := time.Now().Add(b.ttl)
	if actor.Session != "" && time.Unix(0, actor.Expires).Before(expires) {
		expires = time.Unix(0, actor.Expires)
	}
	if b.direct && r.TLS.PeerCertificates[0].NotAfter.Before(expires) {
		expires = r.TLS.PeerCertificates[0].NotAfter
	}
	path, version := signing.Key()
	b.offer(w, &approval{actor: actor, binding: binding, path: path, version: version, signing: signing}, expires)
}

func (b *broker) offer(w http.ResponseWriter, a *approval, expires time.Time) {
	id := rand.Text()
	a.expires, a.decided = expires, make(chan struct{})
	b.mu.Lock()
	if len(b.pending) >= 128 {
		b.mu.Unlock()
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	b.pending[id] = a
	b.mu.Unlock()
	time.AfterFunc(time.Until(expires), func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if a := b.pending[id]; a != nil {
			delete(b.pending, id)
			if a.decision == "" {
				close(a.decided)
			}
		}
	})
	if !b.api() {
		w.Header().Set("Clavigo-Audit-Commands", b.commandPolicy)
	}
	w.Header().Set("Location", b.origin+"/approve/"+id)
	w.WriteHeader(http.StatusCreated)
}

func (b *broker) redeem(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	client := actor.Client
	id := r.PathValue("id")
	signing := r.PathValue("signature") != ""
	complete := r.Pattern == "POST /signature/{signature}/complete"
	var inner []byte
	if signing {
		if complete {
			if r.ContentLength != grant.SigningContributionSize {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			inner = make([]byte, grant.SigningContributionSize)
			defer clear(inner)
			if _, err := io.ReadFull(r.Body, inner); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else if r.ContentLength != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id = r.PathValue("signature")
	}
	// Reports are untrusted metadata, never evidence of executable identity.
	var command []string
	if !b.api() && b.commandPolicy != "off" {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, credential.MaxCommand))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(body) > 0 {
			command = credential.CommandArgs(b.commandPolicy, strings.Split(string(body), "\x00"))
		}
		clear(body)
	}
	b.mu.Lock()
	a := b.pending[id]
	b.mu.Unlock()
	if a == nil && !b.api() {
		// Pending reviews are volatile, but an approved handoff may have
		// committed before a restart. Spend verifies the original client.
		b.collect(w, id, client, command)
		return
	}
	if a == nil || a.actor != actor || signing != (a.signing != nil) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	select {
	case <-r.Context().Done():
		return
	case <-a.decided:
	}
	// Claim this decision once before any signature or plaintext can leave.
	b.mu.Lock()
	status := 0
	switch {
	case !time.Now().Before(a.expires) || signing && a.decision == "failed":
		delete(b.pending, id)
		status = http.StatusGone
	case a.decision != a.action():
		delete(b.pending, id)
		status = http.StatusForbidden
	case b.pending[id] != a || complete != a.offered:
		status = http.StatusConflict
	case signing && b.keyless && !complete:
		a.offered = true
		b.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(a.offer)
		return
	default:
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if status != 0 {
		w.Header().Set("Clavigo-Decision", "rejected")
		w.WriteHeader(status)
		return
	}
	if signing {
		sig, err := a.signGrant.SignWith(r.Context(), actor, b.executor, inner)
		if errors.Is(err, vault.ErrPermission) {
			w.Header().Set("Clavigo-Decision", "rejected")
			w.WriteHeader(http.StatusGone)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(sig)
		return
	}
	if b.api() {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		receipt := scope.Access{Context: actor, Grants: []scope.Permission{a.granted}}
		selected := strings.Split(a.granted.Rules, "\n")
		for _, rule := range a.proposal.Rules {
			if !slices.Contains(selected, rule) {
				receipt.Removed = append(receipt.Removed, rule)
			}
		}
		_ = json.NewEncoder(w).Encode(receipt)
		return
	}
	b.collect(w, id, client, command)
}

func (b *broker) collect(w http.ResponseWriter, id, client string, command []string) {
	value, err := b.binding.Spend(id, client, b.identities[client], command)
	if err == sql.ErrNoRows {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(value)))
	w.Write(value)
}
