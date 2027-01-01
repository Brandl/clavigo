package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSessionAccess(t *testing.T) {
	binary := buildForHTTPSFixture(t)
	const key = "disposable-ci-credential"
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("wrong upstream credential")
		}
		calls.Add(1)
		io.WriteString(w, "ok\n")
	})
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
	admin(key, "secrets", "set", "ci")
	admin("", "resources", "add", "builds", "--secret", "ci", "--field", "value", "--https", strings.TrimSuffix(endpoint, "/v1/models"))
	for subject, path := range map[string]string{"global": "/status", "machine:desk": "/packages", "project:bakery": "/runs", "project:bakery,machine:desk,workload:assistant": "/jobs", "identity:builder": "/private"} {
		admin("", "access", "grant", "builds", subject, "--duration", "permanent", "--uses", "unlimited", "--allow", "GET "+path)
	}
	d := startBroker(t, binary, key, []string{"builds"}, append(env, ca, `CLAVIGO_CLIENTS={"builder":"client-one","reviewer":"client-two","blocked":"client-three"}`, `CLAVIGO_CONTEXTS={"builder":{"machine":"desk","workload":"assistant","projects":["bakery","stock"]},"reviewer":{"machine":"other","projects":["bakery"]},"blocked":{"deny":["builds"]}}`)...)
	command := func(token string, args ...string) *exec.Cmd {
		program := binary
		if args[0] == "/bin/sh" {
			program, args = args[0], args[1:]
		}
		cmd := exec.CommandContext(t.Context(), program, args...)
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
	const get = `get() { printf 'Authorization: Bearer %s\n' "$CLAVIGO_CLIENT_TOKEN" | curl -q --noproxy '*' -fsS -H @- --unix-socket "$CLAVIGO_SOCKET" "http://clavigo/broker/builds$1"; }; `
	shell := command("client-one", "shell")
	shell.Stdin = strings.NewReader(`"` + binary + `" access list` + "\n")
	if out, err := shell.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("Project: bakery")) || !bytes.Contains(out, []byte("Session expires:")) {
		t.Fatalf("shell discovery: %v %s", err, out)
	}
	child := command("client-one", "run", "--session", "--", "/bin/sh", "-c", "echo child >&2; exit 7")
	if out, err := child.CombinedOutput(); err == nil || child.ProcessState.ExitCode() != 7 || string(out) != "child\n" {
		t.Fatal("launcher changed child diagnostics or exit status")
	}
	check(command("client-one", "/bin/sh", "-c", get+"get /packages"), true)
	check(command("client-one", "/bin/sh", "-c", get+"get /runs"), false)
	check(command("client-three", "/bin/sh", "-c", get+"get /status"), false)
	session := func(token, path string, opts ...string) *exec.Cmd {
		args := append([]string{"run", "--session"}, opts...)
		return command(token, append(args, "--", "/bin/sh", "-c", get+`get "$1"`, "test", path)...)
	}
	check(session("client-one", "/jobs"), true)
	check(session("client-two", "/runs"), true)
	check(session("client-two", "/jobs"), false)
	check(session("client-one", "/runs", "--project", "stock"), false)
	check(session("client-two", "/status", "--project", "stock"), false)
	check(session("client-one", "/status", "--isolated"), false)
	list, err := command("client-one", "run", "--session", "--", binary, "access", "list", "--json").Output()
	if err != nil || !bytes.Contains(list, []byte(`"project": "bakery"`)) || !bytes.Contains(list, []byte(`"subject": "machine:desk"`)) || !bytes.Contains(list, []byte(`"subject": "project:bakery"`)) {
		t.Fatal("wrong effective access")
	}
	status, err := command("client-one", "run", "--session", "--", binary, "status", "--json").Output()
	if err != nil || !bytes.Contains(status, []byte(`"project":"bakery"`)) || !bytes.Contains(status, []byte(`"mode":"connected"`)) || bytes.Contains(status, []byte("client-one")) {
		t.Fatal("wrong connected status")
	}
	expired := command("client-one", "run", "--session", "--duration", "1s", "--", "/bin/sh", "-c", get+`/bin/sleep 1.1; "$1" status --json && exit 0; get /status`, "test", binary)
	if out, err := expired.CombinedOutput(); err == nil || expired.ProcessState.ExitCode() != 22 || !bytes.Contains(out, []byte("/status: 401")) || !bytes.Contains(out, []byte("curl: (22)")) {
		t.Fatal("expected status and dispatch to reject expired session")
	}
	check(command("client-one", "run", "--session", "--isolated", "--", binary, "run", "--session", "--project", "bakery", "--", "/bin/true"), false)
	// The same running process loses access as soon as the project grant is revoked.
	cmd := command("client-one", "run", "--session", "--", "/bin/sh", "-c", get+`test -z "$CLAVIGO_KEY_FILE$CLAVIGO_PROJECTS" || exit 2; get /runs; read next; get /runs`)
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
	for line := range strings.Lines(admin("", "access", "list", "--all")) {
		if json.Unmarshal([]byte(line), &grant) == nil && grant.Subject == "project:bakery" {
			break
		}
	}
	if grant.Subject != "project:bakery" {
		t.Fatal("project grant missing")
	}
	admin("", "access", "revoke", grant.ID)
	input.Close()
	if err := cmd.Wait(); err == nil || !strings.Contains(stderr.String(), "403") {
		t.Fatal("running session retained revoked grant")
	}
	// An isolated session can request its own permission, but cannot leave it behind.
	cmd = command("client-one", "run", "--session", "--isolated", "--", "/bin/sh", "-c", get+`"$1" access request builds --allow 'GET /temporary' --uses 3 && get /temporary`, "test", binary)
	out, _, err := d.approvedCommand(t, cmd, func(link string) {
		body := d.review(t, link, "1\n5m\n3\nn\ngrant")
		if !strings.Contains(body, "Isolated session") {
			t.Fatal("review did not identify isolated session")
		}
	})
	if err != nil || !strings.HasSuffix(out, "ok\n") {
		t.Fatal("session approval not usable")
	}
	check(command("client-one", "/bin/sh", "-c", get+"get /temporary"), false)
	admin("", "secrets", "move", "ci", "store/ci")
	for _, tc := range []struct {
		name  string
		count int
	}{{"bakery", 3}, {"stock", 0}, {"bake", 0}} {
		out := admin("", "audit", "--action", "use", "--project", tc.name, "--secret", "store/ci", "--json")
		if strings.Count(out, "\n") != tc.count || strings.Count(out, `"project":"`+tc.name+`"`) != tc.count {
			t.Fatal("wrong project or lost usage history after move", tc.name)
		}
	}
	if admin("", "sessions", "list") != "" || strings.Contains(admin("", "access", "list", "--all"), "/temporary") || calls.Load() != 5 {
		t.Fatal("incorrect session cleanup or upstream count")
	}
}
