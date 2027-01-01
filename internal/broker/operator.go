package broker

import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"os"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

//go:embed approval.html
var approvalHTML string

var page = template.Must(template.New("approval").Parse(approvalHTML))

func (b *broker) operatorUI() (http.Handler, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /decide/{id}", func(w http.ResponseWriter, r *http.Request) { b.decide(w, r, nil) })
	if b.origin == "" {
		mux.HandleFunc("GET /review", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(b.pendingReviews())
		})
		mux.HandleFunc("GET /review/{id}", func(w http.ResponseWriter, r *http.Request) { b.review(w, r.PathValue("id"), "") })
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
		page.Execute(w, reviewDetails{ID: id})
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

func (b *broker) review(w http.ResponseWriter, id, device string) {
	view, ok := b.beginReview(id, device)
	if !ok {
		http.Error(w, "Request no longer pending", http.StatusGone)
		return
	}
	if b.origin == "" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(view)
		return
	}
	page.Execute(w, view)
}

func (b *broker) decide(w http.ResponseWriter, r *http.Request, reviewer *vault.Reviewer) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || len(r.PostForm["proof"]) != 1 || r.PostForm.Get("proof") == "" || len(r.PostForm["decision"]) != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	form := r.PostForm
	var signature []byte
	if reviewer != nil {
		if len(form["signature"]) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		signature, _ = hex.DecodeString(form.Get("signature"))
		form.Del("signature")
	}
	if form.Get("decision") == "sign" && len(form) != 2 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	d := selection(form)
	d.reviewer, d.signature = reviewer, signature
	switch err := b.applyDecision(r.PathValue("id"), d); err {
	case errInvalidReview:
		http.Error(w, "Review is invalid or expired. Reopen the original approval link if the request is still pending.", http.StatusForbidden)
	case errRecordApproval:
		http.Error(w, "Could not record approval. Request a fresh review.", http.StatusConflict)
	case nil:
		switch d.action {
		case "grant":
			fmt.Fprintln(w, "API access granted. You can close this tab.")
		case "deny":
			fmt.Fprintln(w, "Denied. You can close this tab.")
		default:
			fmt.Fprintln(w, "Approved once. You can close this tab.")
		}
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}
