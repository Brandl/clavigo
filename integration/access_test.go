package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopedAPI(t *testing.T) {
	binary := buildForHTTPSFixture(t)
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
		withPassword(t, cmd, password)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("admin %v: %s", args, out)
		}
		return string(out)
	}
	initService(t, binary, env)
	admin(key, "secrets", "set", "builds")
	admin("", "resources", "add", "ci", "--secret", "builds", "--field", "value", "--https", strings.TrimSuffix(endpoint, "/v1/models"))
	launch := func() deployment { return startBroker(t, binary, key, []string{"ci"}, append(env, ca)...) }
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
			rotation := "n"
			if follow {
				rotation = "y"
			}
			body := d.review(t, link, strings.Join([]string{"1,2", duration, uses, rotation, "grant"}, "\n"))
			if !strings.Contains(body, "GET /build/*/jobs") || !strings.Contains(body, "Broker API access") || strings.Contains(body, key) {
				t.Fatal("wrong API review")
			}
		})
		if err != nil {
			t.Fatalf("access: %v %s", err, msg)
		}
		if !strings.Contains(out, "Access granted to ci  Remaining: "+uses) || !strings.Contains(out, "GET /build/*/jobs") || !strings.Contains(out, "Not granted by this approval: DELETE /build/42") || strings.Contains(out, "Follows credential rotation") != follow {
			t.Fatal("wrong access response")
		}
	}
	request := func(socket, token, method, path, body string) int {
		req, err := http.NewRequestWithContext(t.Context(), method, "http://clavigo/broker/ci"+path, strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return 0
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := unixTransport(socket).RoundTrip(req)
		if err != nil {
			t.Error(err)
			return 0
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode/100 == 2 && string(out) != "result" {
			t.Error("unexpected response body")
		}
		return resp.StatusCode
	}
	call := func(method, path, body string, ok bool) {
		t.Helper()
		status := request(d.socket, clientToken, method, path, body)
		if ok && status != 200 || !ok && status != 403 {
			t.Fatalf("%s %s: %d", method, path, status)
		}
	}
	grant("30m", "2", false)
	preview := func(token, method, path string, want bool, left int) {
		t.Helper()
		before := calls.Load()
		out, err := command(token, "access", "check", "ci", method, path, "--json").Output()
		var result struct {
			Allowed bool
			Grant   *struct{ Remaining int }
			Reason  string
		}
		if (err == nil) != want || json.Unmarshal(out, &result) != nil || result.Allowed != want || strings.Contains(string(out), key) || calls.Load() != before {
			t.Fatal("incorrect preview", err)
		}
		if want && (result.Grant == nil || result.Grant.Remaining != left) || !want && (result.Grant != nil || result.Reason == "") {
			t.Fatal("incorrect grant or refusal")
		}
	}
	preview(clientToken, "GET", "/build/42/jobs", true, 2)
	preview(clientToken, "POST", "/reports/42", true, 2)
	preview(clientToken, "DELETE", "/build/42", false, 0)
	preview("second-client", "GET", "/build/42/jobs", false, 0)
	for _, path := range []string{"/build//jobs", "/build/../jobs", "/build/%34%32/jobs", "/build/42/jobs?admin=true", "/build/a/b/jobs"} {
		if status := request(d.socket, clientToken, "GET", path, ""); status != 400 && status != 403 {
			t.Fatalf("accepted %s", path)
		}
	}
	if request(d.socket, "second-client", "GET", "/build/42/jobs", "") != 403 {
		t.Fatal("transferred grant")
	}
	call("DELETE", "/build/42", "", false)
	call("GET", "/build/42/jobs", "", true)
	d.stop()
	d = launch()
	if !strings.Contains(admin("", "access", "list", "--all"), `"remaining":1`) {
		t.Fatal("lost budget")
	}
	// Two independent brokers share the last use, not just a Go mutex.
	peer := launch()
	results := make(chan int, 2)
	for _, socket := range []string{d.socket, peer.socket} {
		go func() { results <- request(socket, clientToken, "POST", "/reports/42", `{"ok":true}`) }()
	}
	a, b := <-results, <-results
	if min(a, b) != 201 || max(a, b) != 403 {
		t.Fatalf("last use: got %d and %d, want one 201 and one 403", a, b)
	}
	peer.stop()
	preview(clientToken, "GET", "/build/42/jobs", false, 0)
	summary := admin("", "audit", "--summary", "--json")
	if !strings.Contains(summary, `"kind":"broker"`) || !strings.Contains(summary, `"count":2`) || strings.Contains(summary, "rotation") || strings.Contains(summary, key) {
		t.Fatal("wrong broker incident summary")
	}
	call("GET", "/build/42/jobs", "", false)
	grant("30m", "5", false)
	grant("permanent", "unlimited", true)
	admin(key+"-new", "secrets", "set", "builds")
	rotated.Store(true)
	grants := admin("", "access", "list", "--all")
	match := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(grants)
	if match == nil || strings.Count(grants, "\n") != 1 || !strings.Contains(grants, `"version":"follow"`) {
		t.Fatal("rotation must invalidate pinned grants only")
	}
	standing := match[1]
	call("GET", "/build/42/jobs", "", true)
	snapshot := filepath.Join(dir, "backup")
	admin("", "vault", "backup", snapshot)
	admin("", "access", "revoke", standing)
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
