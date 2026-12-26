package integration

import (
	"bufio"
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

func TestStandalone(t *testing.T) {
	binary, home := build(t), t.TempDir()
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+bearer || r.RequestURI != "/runs" {
			t.Error("unexpected upstream request")
		}
		io.WriteString(w, "ok")
	})
	endpoint = strings.TrimSuffix(endpoint, "/v1/models")
	command := func(args ...string) *exec.Cmd {
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = []string{"HOME=" + home}
		return cmd
	}
	unlock := func(cmd *exec.Cmd, pass string) *exec.Cmd {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		if _, err = w.WriteString(pass + "\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		cmd.ExtraFiles = []*os.File{r}
		cmd.Env = append(cmd.Env, "CLAVIGO_PASSWORD_FD=3")
		return cmd
	}
	run := func(input string, args ...string) string {
		t.Helper()
		cmd := command(args...)
		if args[0] != "access" && args[0] != "curl" {
			unlock(cmd, password)
		}
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return string(out)
	}
	run("", "init")
	if command("init").Run() == nil {
		t.Fatal("overwrote existing installation")
	}
	for _, file := range []string{"client", "operator.json", "vault.key", "vault.db"} {
		info, err := os.Stat(filepath.Join(home, ".clavigo", file))
		if err != nil || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("missing or exposed %s", file)
		}
	}
	keyFile := filepath.Join(home, ".clavigo", "vault.key")
	wrapped, err := os.ReadFile(keyFile)
	if err != nil || len(wrapped) <= 32 || strings.Contains(string(wrapped), password) {
		t.Fatal("expected protected key file")
	}
	if out, err := unlock(command("secrets", "list"), "incorrect master password").CombinedOutput(); err == nil || !strings.Contains(string(out), "cannot unlock vault key") {
		t.Fatal("incorrect password not rejected")
	}
	if err = os.WriteFile(keyFile, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := command("secrets", "list").CombinedOutput(); err == nil || !strings.Contains(string(out), "requires a password-protected vault key") {
		t.Fatal("standalone accepted an unprotected key")
	}
	wrapped[len(wrapped)-1] ^= 1
	if err = os.WriteFile(keyFile, wrapped, 0600); err != nil {
		t.Fatal(err)
	}
	if err = unlock(command("secrets", "list"), password).Run(); err == nil {
		t.Fatal("tampered vault key accepted")
	}
	wrapped[len(wrapped)-1] ^= 1
	if err = os.WriteFile(keyFile, wrapped, 0600); err != nil {
		t.Fatal(err)
	}
	run(bearer, "secrets", "put", "bakery/ci")
	run("", "resources", "api", "builds", "bakery/ci", endpoint)
	backup := filepath.Join(home, "snapshot")
	run("", "vault", "backup", backup)
	restored := filepath.Join(home, "restored.db")
	restore := func(pass string) error {
		cmd := unlock(command("vault", "restore", backup), pass)
		cmd.Env = append(cmd.Env, "CLAVIGO_VAULT="+restored, "CLAVIGO_KEY_FILE="+keyFile)
		return cmd.Run()
	}
	if restore("another wrong password") == nil || restore(password) != nil {
		t.Fatal("wrapped key backup recovery failed")
	}
	server := unlock(command("server", "builds"), password)
	server.Env = append(server.Env, ca, "CLAVIGO_LISTEN=127.0.0.1:0")
	logs, err := server.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Signal(os.Interrupt); server.Wait() }()
	if line, _ := bufio.NewReader(logs).ReadString('\n'); !strings.HasPrefix(line, "Listening on ") {
		t.Fatalf("standalone startup: %s", line)
	}
	// A partially configured external client must never pick up local authority.
	for _, args := range [][]string{{"access", "list"}, {"secrets", "list"}} {
		cmd := command(args...)
		cmd.Env = append(cmd.Env, "CLAVIGO_SOCKET="+filepath.Join(home, ".clavigo", "broker.sock"))
		if cmd.Run() == nil {
			t.Fatal("mixed explicit and standalone settings")
		}
	}
	if out, err := unlock(command("session", "run", "--", "/bin/true"), password).CombinedOutput(); err == nil || !strings.Contains(string(out), "CLAVIGO_PASSWORD_FD") {
		t.Fatal("client accepted an administrator password descriptor")
	}
	denied, err := command("curl", endpoint+"/runs").CombinedOutput()
	if err == nil || !strings.Contains(string(denied), "clavigo access request builds --allow 'GET /runs'") {
		t.Fatal("no actionable denial")
	}
	cmd := command("access", "request", "builds", "--allow", "GET /runs", "--allow", "POST /rerun", "--uses", "4", "--json")
	receipt, _, err := (deployment{key: bearer}).approvedCommand(t, cmd, func(link string) {
		deployment{binary: binary, socket: home}.review(t, link, "1\n3m\n1\nn\ngrant")
	})
	if err != nil || !json.Valid([]byte(receipt)) || !strings.Contains(receipt, `"removed":["POST /rerun"]`) || !strings.Contains(receipt, `"remaining":1`) {
		t.Fatal("unexpected grant receipt")
	}
	if list := run("", "access", "list"); !strings.Contains(list, "Identity: local") || !strings.Contains(list, " UTC") || !strings.Contains(list, "GET /runs") {
		t.Fatal("missing human-readable access")
	}
	if run("", "curl", endpoint+"/runs") != "ok" || command("curl", endpoint+"/runs").Run() == nil || calls.Load() != 1 {
		t.Fatal("unexpected dispatch or exhausted grant accepted")
	}
}
