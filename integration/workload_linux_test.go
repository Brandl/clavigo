package integration

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var podmanImage = flag.String("podman-image", "", "local image with /bin/sh and sha256sum for the rootless handoff test")

func TestWorkload(t *testing.T) {
	const secret = "disposable value with spaces\n"
	binary := build(t)
	env := fixedVault(t, binary, "example", "--borrow", secret)
	db := strings.TrimPrefix(env[0], "CLAVIGO_VAULT=")
	if err := os.WriteFile(filepath.Join(filepath.Dir(db), "audit.toml"), []byte(`commands = "redacted"`), 0600); err != nil {
		t.Fatal(err)
	}
	d := startBroker(t, binary, secret, []string{"example"}, env...)
	identity := filepath.Join(filepath.Dir(d.socket), "identity")
	if err := os.WriteFile(identity, []byte(clientToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	client := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), d.binary, args...)
		cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN_FILE=" + identity, "PATH=/usr/bin:/bin"}
		return cmd
	}
	decide := func(action string) func(string) {
		return func(link string) {
			if _, err := d.terminal(t, link, password, "approve"); err == nil {
				t.Fatal("ordinary approval released plaintext")
			}
			body := d.review(t, link, action)
			if !strings.Contains(body, "The recipient can copy and reuse plaintext") || strings.Contains(body, strings.TrimSpace(secret)) {
				t.Fatal("unsafe disclosure review")
			}
		}
	}
	if out, err := client("access", "request", "example", "--allow", "GET /example").CombinedOutput(); err == nil || !strings.Contains(string(out), "404") {
		t.Fatal("request command accepted disclosure resource")
	}
	args := []string{"borrow", "example", "--env", "APP_KEY", "--", "/bin/sh", "-c", `test -z "${CLAVIGO_CLIENT_TOKEN_FILE+x}${CLAVIGO_SOCKET+x}" || exit 2; printf %s "$APP_KEY" | sha256sum; exit 23`}
	check := func(cmd *exec.Cmd) {
		t.Helper()
		out, diagnostic, err := d.approvedCommand(t, cmd, decide("disclose"))
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 23 || !strings.HasPrefix(out, fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))) {
			t.Fatalf("child did not receive exact value or preserve exit code: %v %s", err, diagnostic)
		}
	}
	out, diagnostic, err := d.approvedCommand(t, client(args...), decide("deny"))
	if err == nil || out != "" || !strings.Contains(diagnostic, "denied") {
		t.Fatal("expected denial before launching child")
	}
	check(client(args...))
	reported := append([]string{"borrow", "example", "--env", "APP_KEY", "--report-command"}, args[4:]...)
	check(client(append(reported, "--key="+secret)...))

	t.Run("untrusted command report", func(t *testing.T) {
		post := func(path, command string, status int) string {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), "POST", "http://clavigo"+path, strings.NewReader(command))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+clientToken)
			resp, err := unixTransport(d.socket).RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != status {
				t.Fatal(resp.Status)
			}
			return resp.Header.Get("Location")
		}
		link := post("/disclosures/example", "", http.StatusCreated)
		d.review(t, link, "disclose")
		post("/collect/"+strings.TrimPrefix(link, "/approve/"), "tool\x00--token="+clientToken+"\x00"+secret+"\x00forged\nline", http.StatusOK)
		cmd := exec.CommandContext(t.Context(), binary, "audit", "--action", "spend", "--json")
		cmd.Env = env
		withPassword(t, cmd, password)
		data, err := cmd.Output()
		log := string(data)
		if err != nil || strings.Count(log, "\n") != 3 || strings.Count(log, `"client_reported":true`) != 3 || strings.Count(log, `"credential_in_argv":true`) != 2 || !strings.Contains(log, `"command":"sh"`) || !strings.Contains(log, `/bin/sh -c`) || !strings.Contains(log, "--key=[redacted]") || !strings.Contains(log, "tool --token=[redacted]") || strings.Contains(log, clientToken) || strings.Contains(log, strings.TrimSpace(secret)) {
			t.Fatal("wrong or unsafe command reports")
		}
	})

	t.Run("tmpfs", func(t *testing.T) {
		dir, err := os.MkdirTemp("/dev/shm", "clavigo-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		target := filepath.Join(dir, "credential")
		cmd := func() *exec.Cmd { return client("borrow", "example", "--file", target) }
		if _, _, err := d.approvedCommand(t, cmd(), decide("disclose")); err != nil {
			t.Fatal(err)
		}
		value, err := os.ReadFile(target)
		if err != nil || string(value) != secret {
			t.Fatal("credential bytes changed")
		}
		info, err := os.Stat(target)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("credential is not owner-only")
		}
		if out, err := cmd().CombinedOutput(); err == nil || !strings.Contains(string(out), "exist") {
			t.Fatal("existing output must be refused before approval")
		}
		var fs unix.Statfs_t
		if unix.Statfs("/var/tmp", &fs) == nil && fs.Type != unix.TMPFS_MAGIC {
			if out, err := client("borrow", "example", "--file", "/var/tmp/clavigo-test").CombinedOutput(); err == nil || !strings.Contains(string(out), "tmpfs") {
				t.Fatal("accepted disk-backed output")
			}
		}
	})
	if *podmanImage != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		run := []string{"run", "--rm", "--pull=never", "--network=none", "--read-only", "--userns=keep-id", "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--cap-drop=ALL",
			"-v", d.binary + ":/clavigo:ro", "-v", filepath.Dir(d.socket) + ":/broker:ro",
			"-e", "CLAVIGO_CLIENT_TOKEN_FILE=/broker/identity", "-e", "CLAVIGO_SOCKET=/broker/broker.sock", "--entrypoint", "/clavigo", *podmanImage}
		check(exec.CommandContext(ctx, "podman", append(run, args...)...))
	}
}
