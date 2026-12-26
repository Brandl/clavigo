package broker

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

//go:embed approval.html
var approvalHTML string

var page = template.Must(template.New("approval").Parse(approvalHTML))

type reviewPage struct {
	Actor                                              scope.Context
	Proposal                                           *scope.Proposal
	ID, Proof, Client, Name, Endpoint, Expires, Reason string
	Path, Field, DecideBy                              string
	Version                                            int
}

func (b *broker) operatorUI() (http.Handler, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /decide/{id}", b.decide)
	if b.origin == "" {
		mux.HandleFunc("GET /review/{id}", func(w http.ResponseWriter, r *http.Request) { b.review(w, r.PathValue("id")) })
		return mux, nil
	}
	if err := b.registerOIDC(mux, os.Getenv("CLAVIGO_OIDC_ISSUER")); err != nil {
		return nil, err
	}
	mux.HandleFunc("GET /approve/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !credential.ValidName(id) {
			http.NotFound(w, r)
			return
		}
		page.Execute(w, reviewPage{ID: id})
	})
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

// Bound the age of an authenticated review, not the lifetime of the resulting grant.
// This does not measure when an OIDC provider last challenged its user.
func (a *approval) reviewDeadline() time.Time {
	window := 2 * time.Minute
	if a.proposal == nil { // Plaintext leaves the broker.
		window = time.Minute
	}
	until := time.Now().Add(window)
	if a.expires.Before(until) {
		return a.expires
	}
	return until
}

// Sign-in authorizes one review. The proof never appears in the link.
func (b *broker) review(w http.ResponseWriter, id string) {
	b.mu.Lock()
	a := b.pending[id]
	if !a.reviewable() {
		b.mu.Unlock()
		http.Error(w, "Request no longer pending", http.StatusGone)
		return
	}
	proof := rand.Text()
	until := a.reviewDeadline()
	a.reviewToken, a.reviewUntil = proof, until
	b.mu.Unlock()
	view := reviewPage{Proposal: a.proposal, ID: id, Proof: proof, Client: a.actor.Client, Actor: a.actor, Name: a.binding.Name(),
		Path: a.path, Field: a.binding.Field(), Version: a.version,
		Expires: a.expires.UTC().Format(time.RFC3339), DecideBy: until.UTC().Format(time.RFC3339), Reason: a.reason}
	if a.proposal != nil {
		view.Endpoint = b.routes.origins[a.binding].String()
		if a.binding.FixedRule() != "" {
			view.Proposal = nil
		}
	}
	if b.origin == "" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(view)
		return
	}
	page.Execute(w, view)
}

func (b *broker) decide(w http.ResponseWriter, r *http.Request) {
	proof, decision := r.PostFormValue("proof"), r.PostFormValue("decision")
	if proof == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	a := b.pending[r.PathValue("id")]
	if !a.reviewable() || !time.Now().Before(a.reviewUntil) || subtle.ConstantTimeCompare([]byte(proof), []byte(a.reviewToken)) != 1 {
		b.mu.Unlock()
		http.Error(w, "Review is invalid or expired. Reopen the original approval link if the request is still pending.", http.StatusForbidden)
		return
	}
	if decision != "deny" && decision != a.action() {
		b.mu.Unlock()
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if decision != "deny" {
		var err error
		id := r.PathValue("id")
		if a.proposal != nil {
			approved := *a.proposal
			if decision == "grant" {
				approved, err = a.proposal.Narrow(r.PostFormValue("duration"), r.PostFormValue("uses"), r.PostForm["rule"])
				if err != nil {
					b.mu.Unlock()
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			a.granted, err = a.binding.Grant(id, a.actor, b.identities[a.actor.Client], a.version, approved, r.PostFormValue("follow") == "yes", a.expires)
		} else {
			err = a.binding.AuthorizeDisclosure(id, a.actor.Client, b.identities[a.actor.Client], a.version, a.expires)
		}
		if err != nil {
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
	if decision == "grant" {
		fmt.Fprintln(w, "API access granted. You can close this tab.")
	} else if decision != "deny" {
		fmt.Fprintln(w, "Approved once. You can close this tab.")
	} else {
		fmt.Fprintln(w, "Denied. You can close this tab.")
	}
}
