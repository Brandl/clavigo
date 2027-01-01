package integration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

// The fixture issues a signed ID token only after a one-use code and its PKCE
// verifier match. The real broker performs discovery, exchange and JWKS lookup.
func testIssuer(t *testing.T, subject *atomic.Value) *httptest.Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	var codes sync.Map
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": s.URL, "authorization_endpoint": s.URL + "/auth", "token_endpoint": s.URL + "/token", "jwks_uri": s.URL + "/keys"})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			w.WriteHeader(400)
			return
		}
		code := rand.Text()
		codes.Store(code, q)
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), http.StatusSeeOther)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		v, ok := codes.LoadAndDelete(r.PostFormValue("code"))
		if !ok {
			w.WriteHeader(400)
			return
		}
		q := v.(url.Values)
		if oauth2.S256ChallengeFromVerifier(r.PostFormValue("code_verifier")) != q.Get("code_challenge") {
			w.WriteHeader(400)
			return
		}
		id, err := jwt.Signed(signer).Claims(map[string]any{"iss": s.URL, "aud": q.Get("client_id"), "sub": subject.Load(), "nonce": q.Get("nonce"), "exp": time.Now().Add(time.Minute).Unix()}).Serialize()
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"access_token": "unused", "id_token": id})
	})
	return s
}

func TestOIDC(t *testing.T) {
	var subject atomic.Value
	subject.Store("another-user")
	provider := testIssuer(t, &subject)
	binary := buildForHTTPSFixture(t)
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(models)) })
	env := []string{ca, "CLAVIGO_OIDC_ISSUER=" + provider.URL, "CLAVIGO_OIDC_CLIENT_ID=clavigo", "CLAVIGO_OIDC_SUBJECT=operator"}
	env = append(env, fixedVault(t, binary, "openai-models", endpoint, bearer)...)
	d := startBroker(t, binary, bearer, []string{"openai-models"}, env...)
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	if d.request(t, func(link string) {
		login := strings.Replace(link, "/approve/", "/login/", 1)
		form(t, browser, login, nil, 403)
		subject.Store("operator")
		review(t, browser, link, "approve")
	}, "") != models {
		t.Fatal("wrong model list")
	}

	provider.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "serve", "openai-models")
	cmd.Env = append(env, "CLAVIGO_LISTEN=127.0.0.1:0", "CLAVIGO_SOCKET="+d.socket+"2", `CLAVIGO_CLIENTS={"build-helper":"local-test-client"}`)
	if out, err := withPassword(t, cmd, password).CombinedOutput(); err == nil || !strings.Contains(string(out), "OIDC discovery failed") {
		t.Fatal("expected failed discovery to stop startup")
	}
}
