package broker

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

//go:embed approval.html
var approvalHTML string

var page = template.Must(template.New("approval").Parse(approvalHTML))

type reviewPage struct {
	Local                                              bool
	ID, Proof, Client, Name, Endpoint, Expires, Reason string
	Path, Field                                        string
	Version                                            int
}

func (b *broker) operatorUI() (http.Handler, error) {
	mux := http.NewServeMux()
	local := os.Getenv("CLAVIGO_OPERATOR_FILE")
	issuer := os.Getenv("CLAVIGO_OIDC_ISSUER")
	switch {
	case local != "" && issuer == "":
		login, err := b.localLogin(local)
		if err != nil {
			return nil, err
		}
		mux.HandleFunc("POST /login/{id}", login)
	case local == "" && issuer != "":
		if err := b.registerOIDC(mux, issuer); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("set exactly one of CLAVIGO_OPERATOR_FILE or CLAVIGO_OIDC_ISSUER")
	}
	mux.HandleFunc("GET /approve/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !credential.ValidName(id) {
			http.NotFound(w, r)
			return
		}
		page.Execute(w, reviewPage{ID: id, Local: local != ""})
	})
	mux.HandleFunc("POST /decide/{id}", b.decide)
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if "http://"+r.Host != b.origin || (r.Method == "POST" && r.Header.Get("Origin") != b.origin) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		protected.ServeHTTP(w, r)
	}), nil
}

func (a *approval) reviewable() bool {
	return a != nil && a.decision == "" && time.Now().Before(a.expires)
}

// Sign-in authorizes one review. The proof stays in the form, never in the link.
func (b *broker) review(w http.ResponseWriter, id string) {
	b.mu.Lock()
	a := b.pending[id]
	if !a.reviewable() {
		b.mu.Unlock()
		http.Error(w, "Request no longer pending", http.StatusGone)
		return
	}
	proof := rand.Text()
	a.reviewToken = proof
	b.mu.Unlock()
	view := reviewPage{ID: id, Proof: proof, Client: a.client, Name: b.name,
		Expires: a.expires.UTC().Format(time.RFC3339), Reason: a.reason}
	if b.endpoint != nil {
		view.Endpoint = b.endpoint.String()
	}
	if b.binding != nil {
		view.Path, view.Field, view.Version = a.path, b.binding.Field(), a.version
	}
	page.Execute(w, view)
}

func (b *broker) decide(w http.ResponseWriter, r *http.Request) {
	proof, decision := r.PostFormValue("proof"), r.PostFormValue("decision")
	if proof == "" || (decision != b.approvalAction() && decision != "deny") {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	a := b.pending[r.PathValue("id")]
	if !a.reviewable() || subtle.ConstantTimeCompare([]byte(proof), []byte(a.reviewToken)) != 1 {
		b.mu.Unlock()
		http.Error(w, "Review is invalid or expired", http.StatusForbidden)
		return
	}
	if b.binding != nil && decision != "deny" {
		if err := b.binding.Authorize(r.PathValue("id"), a.client, b.identities[a.client], a.version, a.expires); err != nil {
			a.decision = "deny"
			close(a.decided)
			b.mu.Unlock()
			http.Error(w, "Could not record approval. Request a fresh review.", http.StatusConflict)
			return
		}
	}
	a.decision = decision
	close(a.decided)
	b.mu.Unlock()
	if decision != "deny" {
		fmt.Fprintln(w, "Approved once. You can close this tab.")
	} else {
		fmt.Fprintln(w, "Denied. You can close this tab.")
	}
}
