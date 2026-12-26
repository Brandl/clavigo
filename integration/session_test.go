package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSessionAccess(t *testing.T) {
	binary := build(t)
	const key = "disposable-ci-credential"
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("wrong upstream credential")
		}
		calls.Add(1)
		io.WriteString(w, "ok\n")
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
	admin(key, "secrets", "put", "ci")
	admin("", "resources", "api", "builds", "ci", "value", strings.TrimSuffix(endpoint, "/v1/models"))
	for subject, path := range map[string]string{"global": "/status", "machine:desk": "/packages", "project:bakery": "/runs", "project:bakery,machine:desk,workload:assistant": "/jobs", "identity:builder": "/private"} {
		admin("", "grants", "add", "builds", subject, "permanent", "unlimited", "GET "+path)
	}
	d := startBroker(t, binary, key, []string{"builds", "--vault"}, append(env, ca, `CLAVIGO_CLIENTS={"builder":"client-one","reviewer":"client-two","blocked":"client-three"}`, `CLAVIGO_CONTEXTS={"builder":{"machine":"desk","workload":"assistant","projects":["bakery","stock"]},"reviewer":{"machine":"other","projects":["bakery"]},"blocked":{"deny":["builds"]}}`)...)
	command := func(token string, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Dir = filepath.Join(dir, "checkout", "src")
		cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + token, `CLAVIGO_PROJECTS={"` + filepath.Join(dir, "checkout") + `":"bakery"}`, "CLAVIGO_KEY_FILE=must-not-inherit"}
		return cmd
	}
	if err := os.MkdirAll(filepath.Join(dir, "checkout", "src"), 0700); err != nil {
		t.Fatal(err)
	}
	check := func(cmd *exec.Cmd, ok bool) {
		t.Helper()
		out, err := cmd.CombinedOutput()
		if ok && (err != nil || string(out) != "ok\n") || !ok && (err == nil || !bytes.Contains(out, []byte("403"))) {
			t.Fatalf("session result: %v %s", err, out)
		}
	}
	check(command("client-one", "call", "builds", "GET", "/packages"), true)
	check(command("client-one", "call", "builds", "GET", "/runs"), false)
	check(command("client-three", "call", "builds", "GET", "/status"), false)
	session := func(token, path string, opts ...string) *exec.Cmd {
		args := append([]string{"session", "run"}, opts...)
		return command(token, append(args, "--", binary, "call", "builds", "GET", path)...)
	}
	check(session("client-one", "/jobs"), true)
	check(session("client-two", "/runs"), true)
	check(session("client-two", "/jobs"), false)
	check(session("client-one", "/runs", "--project", "stock"), false)
	check(session("client-two", "/status", "--project", "stock"), false)
	check(session("client-one", "/status", "--isolated"), false)
	list, err := command("client-one", "session", "run", "--", binary, "access", "list").Output()
	if err != nil || !bytes.Contains(list, []byte(`"project": "bakery"`)) || !bytes.Contains(list, []byte(`"subject": "machine:desk"`)) || !bytes.Contains(list, []byte(`"subject": "project:bakery"`)) {
		t.Fatal("wrong effective access")
	}
	expired := command("client-one", "session", "run", "--duration", "1s", "--", "/bin/sh", "-c", `/bin/sleep 1.1; "$1" call builds GET /status`, "test", binary)
	if out, err := expired.CombinedOutput(); err == nil || !bytes.Contains(out, []byte("401")) {
		t.Fatal("expired session could still use a global grant")
	}
	check(command("client-one", "session", "run", "--isolated", "--", binary, "session", "run", "--project", "bakery", "--", "/bin/true"), false)
	// The same running process loses access as soon as the project grant is revoked.
	cmd := command("client-one", "session", "run", "--", "/bin/sh", "-c", `test -z "$CLAVIGO_KEY_FILE$CLAVIGO_PROJECTS" || exit 2; "$1" call builds GET /runs; read next; "$1" call builds GET /runs`, "test", binary)
	input, _ := cmd.StdinPipe()
	output, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(output).ReadString('\n'); line != "ok\n" {
		t.Fatal("first project call failed")
	}
	var grant struct{ ID, Subject string }
	for line := range strings.Lines(admin("", "grants", "list")) {
		if json.Unmarshal([]byte(line), &grant) == nil && grant.Subject == "project:bakery" {
			break
		}
	}
	if grant.Subject != "project:bakery" {
		t.Fatal("project grant missing")
	}
	admin("", "grants", "revoke", grant.ID)
	input.Close()
	if err := cmd.Wait(); err == nil || !strings.Contains(stderr.String(), "403") {
		t.Fatal("running session retained revoked grant")
	}
	// An isolated session can request its own permission, but cannot leave it behind.
	cmd = command("client-one", "session", "run", "--isolated", "--", "/bin/sh", "-c", `"$1" access request builds --allow 'GET /temporary' --uses 3 && "$1" call builds GET /temporary`, "test", binary)
	out, _, err := d.approvedCommand(t, cmd, func(link string) {
		body := form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/login/", 1), url.Values{"password": {password}}, 200)
		proof := regexp.MustCompile(`name="proof" value="([^"]+)"`).FindStringSubmatch(body)
		if proof == nil || !strings.Contains(body, "Isolated session") {
			t.Fatal("review did not identify isolated session")
		}
		form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/decide/", 1), url.Values{"proof": {proof[1]}, "decision": {"grant"}, "duration": {"5m"}, "uses": {"3"}, "rule": {"0"}}, 200)
	})
	if err != nil || !strings.HasSuffix(out, "ok\n") {
		t.Fatal("session approval not usable")
	}
	check(command("client-one", "call", "builds", "GET", "/temporary"), false)
	if admin("", "sessions", "list") != "" || strings.Contains(admin("", "grants", "list"), "/temporary") || calls.Load() != 5 {
		t.Fatal("incorrect session cleanup or upstream count")
	}
}
