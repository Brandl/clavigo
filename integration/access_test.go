package integration

import (
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedAPI(t *testing.T) {
	binary := build(t)
	const key = "disposable-scope-key"
	var calls atomic.Int32
	var rotated atomic.Bool
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		token := key
		if rotated.Load() {
			token += "-new"
		}
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("X-Forwarded-Host") != "" {
			t.Error("unexpected upstream authorization or headers")
		}
		switch r.Method + " " + r.RequestURI {
		case "GET /build/42/jobs":
		case "POST /reports/42":
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"ok":true}` || r.Header.Get("Content-Type") != "application/json" {
				t.Error("wrong JSON request")
			}
			w.WriteHeader(201)
		default:
			t.Error("unexpected dispatch")
		}
		io.WriteString(w, "result")
	})
	dir := t.TempDir()
	env := []string{"CLAVIGO_VAULT=" + filepath.Join(dir, "vault"), "CLAVIGO_KEY_FILE=" + filepath.Join(dir, "key")}
	admin := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("admin %v: %s", args, out)
		}
		return string(out)
	}
	admin("", "vault", "init")
	admin(key, "secrets", "put", "builds")
	admin("", "resources", "api", "ci", "builds", "value", strings.TrimSuffix(endpoint, "/v1/models"))
	launch := func() deployment { return startBroker(t, binary, key, []string{"ci", "--vault"}, append(env, ca)...) }
	d := launch()
	command := func(token string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + token}
		return cmd
	}
	grant := func(duration, uses string, follow bool) {
		t.Helper()
		cmd := command(clientToken, "access", "request", "ci", "--duration", "permanent", "--uses", "unlimited", "--reason", "Inspect build", "--allow", "GET /build/*/jobs", "--allow", "POST /reports/**", "--allow", "DELETE /build/42")
		out, msg, err := d.approvedCommand(t, cmd, func(link string) {
			body := form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/login/", 1), url.Values{"password": {password}}, 200)
			proof := regexp.MustCompile(`name="proof" value="([^"]+)"`).FindStringSubmatch(body)
			if proof == nil || !strings.Contains(body, "GET /build/*/jobs") || !strings.Contains(body, "Grant API access") || strings.Contains(body, key) {
				t.Fatal("wrong API review")
			}
			fields := url.Values{"proof": {proof[1]}, "decision": {"grant"}, "duration": {duration}, "uses": {uses}, "rule": {"0", "1"}}
			if follow {
				fields.Set("follow", "yes")
			}
			form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/decide/", 1), fields, 200)
		})
		if err != nil {
			t.Fatalf("access: %v %s", err, msg)
		}
		if strings.TrimSpace(out) != "Access granted to ci" {
			t.Fatal("wrong access response")
		}
	}
	call := func(method, path, body string, ok bool) {
		t.Helper()
		cmd := command(clientToken, "call", "ci", method, path)
		cmd.Stdin = strings.NewReader(body)
		out, err := cmd.CombinedOutput()
		if ok && (err != nil || string(out) != "result") || !ok && (err == nil || !strings.Contains(string(out), "403")) {
			t.Fatalf("%s %s: %v %s", method, path, err, out)
		}
	}
	grant("30m", "2", false)
	for _, path := range []string{"/build//jobs", "/build/../jobs", "/build/%34%32/jobs", "/build/42/jobs?admin=true", "/build/a/b/jobs"} {
		req, _ := http.NewRequest("GET", "http://clavigo/api/ci"+path, nil)
		req.Header.Set("Authorization", "Bearer "+clientToken)
		resp, err := unixTransport(d.socket).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 && resp.StatusCode != 403 {
			t.Fatalf("accepted %s", path)
		}
	}
	if err := command("second-client", "call", "ci", "GET", "/build/42/jobs").Run(); err == nil {
		t.Fatal("transferred grant")
	}
	call("DELETE", "/build/42", "", false)
	call("GET", "/build/42/jobs", "", true)
	d.stop()
	d = launch()
	if !strings.Contains(admin("", "grants", "list"), `"remaining":1`) {
		t.Fatal("lost budget")
	}
	// Two independent brokers share the last use, not just a Go mutex.
	peer := launch()
	results := make(chan string, 2)
	for _, socket := range []string{d.socket, peer.socket} {
		cmd := exec.CommandContext(t.Context(), binary, "call", "ci", "POST", "/reports/42")
		cmd.Env = []string{"CLAVIGO_SOCKET=" + socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken}
		cmd.Stdin = strings.NewReader(`{"ok":true}`)
		go func() { out, _ := cmd.CombinedOutput(); results <- string(out) }()
	}
	out := <-results + <-results
	if strings.Count(out, "result") != 1 || strings.Count(out, "403") != 1 {
		t.Fatal("last use was not exclusive")
	}
	peer.stop()
	call("GET", "/build/42/jobs", "", false)
	grant("30m", "5", false)
	grant("permanent", "unlimited", true)
	admin(key+"-new", "secrets", "put", "builds")
	rotated.Store(true)
	grants := admin("", "grants", "list")
	match := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(grants)
	if match == nil || strings.Count(grants, "\n") != 1 || !strings.Contains(grants, `"version":"follow"`) {
		t.Fatal("rotation must invalidate pinned grants only")
	}
	standing := match[1]
	call("GET", "/build/42/jobs", "", true)
	snapshot := filepath.Join(dir, "backup")
	admin("", "vault", "backup", snapshot)
	admin("", "grants", "revoke", standing)
	call("GET", "/build/42/jobs", "", false)
	grant("1s", "unlimited", false)
	time.Sleep(time.Second)
	call("GET", "/build/42/jobs", "", false)
	d.stop()
	env[0] = "CLAVIGO_VAULT=" + filepath.Join(dir, "restored")
	admin("", "vault", "restore", snapshot)
	admin("", "vault", "activate", "--reviewed")
	d = launch()
	call("GET", "/build/42/jobs", "", false)
	if calls.Load() != 3 {
		t.Fatal("incorrect upstream call count")
	}
}
