package broker

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func setupBuilds(t *testing.T, origin string) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	t.Setenv("CLAVIGO_CLIENTS", `{"worker":"test-client","blocked":"test-blocked"}`)
	t.Setenv("CLAVIGO_CONTEXTS", `{"blocked":{"deny":["builds"]}}`)
	t.Setenv("CLAVIGO_APPROVAL_TTL", "")
	admin := func(args ...string) {
		t.Helper()
		if err := vault.Manage(args); err != nil {
			t.Fatal(err)
		}
	}
	pass := []byte("disposable test password")
	if err := vault.InitProtected(pass); err != nil {
		t.Fatal(err)
	}
	k, err := vault.AuthenticateOwner(pass)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Clear()
	service := filepath.Join(dir, "service.key")
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = k.Unattended(true, service); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAVIGO_KEY_FILE", service)
	func() {
		input, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer input.Close()
		if _, err = writer.WriteString("disposable-upstream"); err != nil {
			t.Fatal(err)
		}
		writer.Close()
		old := os.Stdin
		os.Stdin = input
		defer func() { os.Stdin = old }()
		admin("secrets", "set", "bakery/ci")
	}()
	admin("resources", "add", "builds", "--secret", "bakery/ci", "--field", "value", "--https", origin)
}

// Exercise the operation boundary without constructing an inbound HTTP request.
func TestExecute(t *testing.T) {
	// The fixture only speaks plaintext. TLS must fail without a plaintext retry.
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("credential sent over plaintext")
		}
	}))
	defer upstream.Close()
	setupBuilds(t, strings.Replace(upstream.URL, "http:", "https:", 1))
	if err := vault.Manage([]string{"grants", "grant", "builds", "global", "--duration", "30m", "--allow", "GET /runs", "--allow", "POST /runs"}); err != nil {
		t.Fatal(err)
	}
	b, err := newBroker([]string{"builds"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.binding.Close()
	worker, ok := b.authenticate("test-client", nil)
	if !ok {
		t.Fatal("worker authentication")
	}
	blocked, ok := b.authenticate("test-blocked", nil)
	if !ok {
		t.Fatal("blocked client authentication")
	}
	get := operation{target: "builds", method: "GET", path: "/runs"}
	check := func(ctx context.Context, c scope.Context, op operation, want error, hint string) {
		t.Helper()
		result, err := b.execute(ctx, c, op)
		if err != want || result.committed != (want == relay.ErrDispatch) || result.response.Status != 0 || result.response.Body != nil || result.requestable != hint {
			t.Fatalf("unexpected result: err=%v committed=%t hint=%q", err, result.committed, result.requestable)
		}
	}
	ctx := t.Context()
	check(ctx, scope.Context{}, get, errDenied, "")
	check(ctx, blocked, get, errDenied, "")
	check(ctx, worker, operation{target: "other", method: "GET", path: "/runs"}, errUnknownRoute, "")
	for _, op := range []operation{
		{"builds", "GET", "/runs", []byte(`{}`)},
		{"builds", "GET", "/../runs", nil},
		{"builds", "POST", "/runs", []byte(`{`)},
		{"builds", "POST", "/runs", bytes.Repeat([]byte("1"), scope.MaxBody+1)},
	} {
		check(ctx, worker, op, errInvalidCall, "")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, worker, get, context.Canceled, "")
	check(ctx, worker, get, relay.ErrDispatch, "")
	check(ctx, worker, get, errDenied, "builds")
}
