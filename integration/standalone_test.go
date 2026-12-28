package integration

import (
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

func withPassword(t *testing.T, cmd *exec.Cmd, pass string) *exec.Cmd {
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

func TestStandalone(t *testing.T) {
	binary, home := buildForHTTPSFixture(t), socketDir(t)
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
	unlock := func(cmd *exec.Cmd, pass string) *exec.Cmd { return withPassword(t, cmd, pass) }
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
	for _, args := range [][]string{{"secrets", "--help"}, {"secrets", "history", "--help"}, {"run", "--help"}, {"status", "--help"}, {"init", "--help"}} {
		if out, err := command(args...).CombinedOutput(); err != nil || !strings.Contains(string(out), "clavigo "+args[0]+" ") {
			t.Fatalf("offline help failed: %v: %s", args, out)
		}
	}
	run("", "init")
	if out, err := command("status").Output(); err != nil || !strings.Contains(string(out), "still manage secrets") || strings.Contains(string(out), "clavigo unlock") {
		t.Fatal("status suggested starting the broker for personal use")
	}
	for _, args := range [][]string{{"secrets", "scan", "."}, {"access", "lost"}, {"session", "bad"}, {"secrets", "inspect"}, {"secrets", "list", "--bad"}} {
		out, err := command(args...).CombinedOutput()
		if err == nil || strings.Contains(string(out), "unlock") || strings.Contains(string(out), "password") || !strings.Contains(string(out), "clavigo") {
			t.Fatalf("wrong recovery guidance: %v: %s", args, out)
		}
	}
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
	run(bearer, "secrets", "set", "bakery/ci")
	run("", "resources", "add", "builds", "--secret", "bakery/ci", "--https", endpoint)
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
	status := func(active bool) {
		t.Helper()
		out, err := command("status", "--json").Output()
		var state struct {
			Mode     string
			Unlocked *bool
			Lease    *struct {
				Resources []string
				Until     string
			}
		}
		if err != nil || json.Unmarshal(out, &state) != nil || state.Mode != "standalone" || state.Unlocked == nil || *state.Unlocked != active || active && (state.Lease == nil || state.Lease.Until == "" || strings.Join(state.Lease.Resources, ",") != "builds") {
			t.Fatal("wrong standalone broker state")
		}
	}
	start := func() {
		t.Helper()
		cmd := unlock(command("unlock", "builds"), password)
		cmd.Env = append(cmd.Env, ca)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "Unlocked builds") {
			t.Fatalf("unlock: %v: %s", err, out)
		}
		status(true)
	}
	stop := func() {
		t.Helper()
		if out, err := command("lock").CombinedOutput(); err != nil {
			t.Fatalf("lock: %v: %s", err, out)
		}
		status(false)
	}
	defer func() { command("lock").Run() }()
	status(false)
	if out, err := command("curl", endpoint+"/runs").CombinedOutput(); err == nil || !strings.Contains(string(out), "clavigo unlock") {
		t.Fatal("locked client did not explain how to unlock")
	}
	if unlock(command("unlock", "builds"), "bad disposable password").Run() == nil {
		t.Fatal("bad password started broker")
	}
	status(false)
	start()
	if unlock(command("unlock", "builds"), password).Run() == nil {
		t.Fatal("duplicate unlock")
	}
	if out, err := command("run", "--session", "--", binary, "status", "--json").Output(); err != nil || !strings.Contains(string(out), `"mode":"connected"`) || !strings.Contains(string(out), `"session":`) {
		t.Fatal("session did not report connected identity")
	}
	if command("run", "--session", "--", binary, "lock").Run() == nil {
		t.Fatal("session switched to standalone control")
	}
	status(true)
	// A partially configured external client must never pick up local authority.
	for _, args := range [][]string{{"access", "list"}, {"secrets", "list"}, {"status"}, {"lock"}, {"unlock", "builds"}} {
		cmd := command(args...)
		cmd.Env = append(cmd.Env, "CLAVIGO_SOCKET="+filepath.Join(home, ".clavigo", "broker.sock"))
		if cmd.Run() == nil {
			t.Fatal("mixed explicit and standalone settings")
		}
	}
	if out, err := unlock(command("run", "--session", "--", "/bin/true"), password).CombinedOutput(); err == nil || !strings.Contains(string(out), "CLAVIGO_PASSWORD_FD") {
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
	stop()
	offline := command("status", "--json")
	offline.Env = append(offline.Env, "CLAVIGO_SOCKET="+filepath.Join(home, "missing.sock"), "CLAVIGO_CLIENT_TOKEN=test-client")
	if out, err := offline.Output(); err == nil || len(out) != 0 {
		t.Fatal("unreachable broker fell back to local status")
	}
	if command("curl", endpoint+"/runs").Run() == nil || calls.Load() != 0 {
		t.Fatal("locked broker dispatched")
	}
	start()
	if run("", "curl", endpoint+"/runs") != "ok" || command("curl", endpoint+"/runs").Run() == nil || calls.Load() != 1 {
		t.Fatal("unexpected dispatch or exhausted grant accepted")
	}
	stop()
	// The short form creates both records, or neither. It never rotates a path.
	register := func(name, value string, serve bool) (string, error) {
		args := []string{"resources", "add", name, endpoint}
		if serve {
			args = append(args, "--unlock")
		}
		c := unlock(command(args...), password)
		c.Env = append(c.Env, ca)
		c.Stdin = strings.NewReader(value)
		out, err := c.CombinedOutput()
		if strings.Contains(string(out), value) || strings.Contains(string(out), password) {
			t.Fatal("credential in setup output")
		}
		return string(out), err
	}
	if _, err := register("quick", "invalid bearer", false); err == nil {
		t.Fatal("invalid bearer accepted")
	}
	if out, err := register("quick", bearer, true); err != nil || !strings.Contains(out, "Unlocked quick") {
		t.Fatalf("quick setup: %v: %s", err, out)
	}
	if command("curl", endpoint+"/runs").Run() == nil {
		t.Fatal("setup granted access")
	}
	operator := deployment{binary: binary, socket: home}
	cmd = command("access", "request", "quick", "--allow", "GET /runs")
	_, _, err = (deployment{key: bearer}).approvedCommand(t, cmd, func(string) {
		text := operator.review(t, "", "grant")
		if !strings.Contains(text, "One GET /runs") || !strings.Contains(text, "pinned to version 1") || strings.Contains(text, "Rule numbers,") {
			t.Fatal("expected a pinned one-read review")
		}
	})
	if err != nil || run("", "curl", endpoint+"/runs") != "ok" || calls.Load() != 2 {
		t.Fatal("short workflow failed")
	}
	if text, err := operator.terminal(t, "", password, ""); err != nil || !strings.Contains(text, "No pending requests") {
		t.Fatal("decided request remained visible")
	}
	stop()
	if _, err := register("quick", "new-disposable-bearer", true); err == nil {
		t.Fatal("overwrote API")
	}
	run("", "resources", "remove", "quick")
	if _, err := register("quick", "new-disposable-bearer", true); err == nil || !strings.Contains(run("", "secrets", "inspect", "quick", "--json"), `"version":1`) {
		t.Fatal("rotated an existing secret")
	}
	status(false)
	for _, selection := range []string{"", "1,1", "2"} {
		if _, err := runTerminal(t, binary, []string{"HOME=" + home}, password, selection, "unlock"); err == nil {
			t.Fatal("invalid selection unlocked resources")
		}
		status(false)
	}
	out, err := runTerminal(t, binary, []string{"HOME=" + home, ca}, password, "1", "unlock")
	if err != nil || !strings.Contains(out, "1. builds") || !strings.Contains(out, endpoint) {
		t.Fatalf("picker: %v: %s", err, out)
	}
	status(true)
}
