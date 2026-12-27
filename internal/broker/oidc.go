package broker

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

func (b *broker) registerOIDC(mux *http.ServeMux, issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1")) {
		return errors.New("OIDC requires an HTTPS issuer or a loopback test issuer")
	}
	subject := os.Getenv("CLAVIGO_OIDC_SUBJECT")
	config := oauth2.Config{ClientID: os.Getenv("CLAVIGO_OIDC_CLIENT_ID"), ClientSecret: os.Getenv("CLAVIGO_OIDC_CLIENT_SECRET"),
		RedirectURL: b.origin + "/callback", Scopes: []string{oidc.ScopeOpenID}}
	if config.ClientID == "" || subject == "" {
		return errors.New("set CLAVIGO_OIDC_CLIENT_ID and CLAVIGO_OIDC_SUBJECT")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return errors.New("OIDC discovery failed; check the configured issuer")
	}
	config.Endpoint = provider.Endpoint()
	verifier := provider.Verifier(&oidc.Config{ClientID: config.ClientID})

	mux.HandleFunc("POST /login/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !credential.ValidName(id) {
			http.NotFound(w, r)
			return
		}
		state, pkce := rand.Text(), oauth2.GenerateVerifier()
		http.SetCookie(w, &http.Cookie{Name: "clavigo-login", Value: id + "." + state + "." + pkce, Path: "/callback", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 300})
		http.Redirect(w, r, config.AuthCodeURL(state, oidc.Nonce(state), oauth2.S256ChallengeOption(pkce)), http.StatusSeeOther)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		fail := func() { http.Error(w, "Operator sign-in failed", http.StatusForbidden) }
		cookie, err := r.Cookie("clavigo-login")
		if err != nil {
			fail()
			return
		}
		http.SetCookie(w, &http.Cookie{Name: cookie.Name, Path: "/callback", MaxAge: -1})
		parts := strings.Split(cookie.Value, ".")
		if len(parts) != 3 || parts[1] == "" || parts[1] != r.URL.Query().Get("state") {
			fail()
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		token, err := config.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(parts[2]))
		if err != nil {
			fail()
			return
		}
		raw, _ := token.Extra("id_token").(string)
		id, err := verifier.Verify(ctx, raw)
		if err != nil || id.Subject != subject || id.Nonce != parts[1] {
			fail()
			return
		}
		b.review(w, parts[0], "")
	})
	return nil
}
