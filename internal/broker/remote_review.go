package broker

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func (b *broker) operatorRoutes(mux *http.ServeMux) {
	for _, pattern := range []string{"GET /operator/salt", "GET /operator/authority", "GET /operator/review", "GET /operator/review/{id}", "POST /operator/decide/{id}"} {
		mux.HandleFunc(pattern, b.authenticated(b.remoteReview))
	}
}

func validOperatorProof(r *http.Request, cert *x509.Certificate) bool {
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	now := time.Now()
	proof, err := hex.DecodeString(r.Header.Get("Clavigo-Operator"))
	challenge, exportErr := credential.ReviewChallenge(r.TLS)
	return ok && !now.Before(cert.NotBefore) && now.Before(cert.NotAfter) && err == nil && exportErr == nil && len(r.Header.Values("Clavigo-Operator")) == 1 && ed25519.Verify(pub, challenge, proof)
}

func (b *broker) remoteReview(w http.ResponseWriter, r *http.Request, c scope.Context) {
	// The proof authenticates exactly one request on a fresh machine TLS channel.
	w.Header().Set("Connection", "close")
	w.Header().Set("Cache-Control", "no-store")
	if !c.Enrolled || c.Session != "" || r.ProtoMajor != 1 || r.Method == "HEAD" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	reviewer := &vault.Reviewer{Device: c.Client, Peer: r.TLS.PeerCertificates[0]}
	if !b.binding.CanReview(reviewer) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Pattern == "GET /operator/salt" {
		w.Write(b.operatorSalt)
		return
	}
	if !validOperatorProof(r, b.operator) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch r.Pattern {
	case "GET /operator/authority":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b.authority)
	case "GET /operator/review":
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b.pendingReviews())
	case "GET /operator/review/{id}":
		b.review(w, r.PathValue("id"), reviewer.Device)
	case "POST /operator/decide/{id}":
		b.decide(w, r, reviewer)
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}
