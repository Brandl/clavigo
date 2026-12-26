package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestVaultLifecycle(t *testing.T) {
	binary := build(t)
	dir := t.TempDir()
	db, key, backup := filepath.Join(dir, "vault.db"), filepath.Join(t.TempDir(), "key"), filepath.Join(dir, "backup")
	const first = "known-vault-test-token-v1"
	const second = "known-vault-test-token-v2"
	const other = "not-the-selected-field"
	check := func(data []byte) {
		t.Helper()
		for _, s := range []string{first, second, other, clientToken} {
			if bytes.Contains(data, []byte(s)) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString([]byte(s)))) {
				t.Fatal("credential in stored data or command output")
			}
		}
	}
	env := func() []string { return []string{"CLAVIGO_VAULT=" + db, "CLAVIGO_KEY_FILE=" + key} }
	cli := func(input string, ok bool, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, args...)
		cmd.Env = env()
		cmd.Stdin = strings.NewReader(input)
		data, err := cmd.CombinedOutput()
		check(data)
		if ok != (err == nil) {
			t.Fatalf("%v: %v: %s", args, err, data)
		}
		return string(data)
	}
	put := func(name, value string) {
		t.Helper()
		cli(`{"token":"`+value+`","other":"`+other+`"}`, true, "secrets", "put", name, "--json")
	}
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		expected := []string{first, second, first, first}
		n := int(calls.Add(1)) - 1
		if n >= len(expected) || r.Header.Get("Authorization") != "Bearer "+expected[n] {
			t.Error("unexpected dispatch or credential version")
		}
		io.WriteString(w, models)
	})
	cli("", true, "vault", "init")
	cli("", false, "vault", "init")
	put("openai", first)
	cli("", true, "resources", "bind", "openai-models", "openai", "token", endpoint)
	const name = "providers/openai/dev"
	cli("", true, "secrets", "move", "openai", name)
	var info struct {
		Version   int
		Resources []string
	}
	if err := json.Unmarshal([]byte(cli("", true, "secrets", "inspect", name)), &info); err != nil || len(info.Resources) != 1 || info.Resources[0] != "openai-models" {
		t.Fatal("lost binding on move")
	}
	cli("", false, "secrets", "delete", name)
	cli("missing field", false, "secrets", "put", name)

	launch := func() deployment {
		t.Helper()
		return startBroker(t, binary, "known-vault-test-token", []string{"openai-models", "--vault"}, append(env(), ca)...)
	}
	// Separate approval from redemption so we can stop a real broker in between.
	approve := func(d deployment) string {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://clavigo/requests/openai-models", strings.NewReader("Check <models>"))
		req.Header.Set("Authorization", "Bearer "+clientToken)
		resp, err := unixTransport(d.socket).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		link := resp.Header.Get("Location")
		review(t, http.DefaultClient, link, "approve")
		return path.Base(link)
	}
	resume := func(d deployment, id, token string, ok bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "resume", id)
		cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + token}
		out, err := cmd.CombinedOutput()
		check(out)
		if ok && (err != nil || string(out) != models) || !ok && (err == nil || !bytes.Contains(out, []byte("404"))) {
			t.Fatalf("resume: %v: %s", err, out)
		}
	}
	d := launch()
	id := approve(d)
	d.stop()
	d = launch()
	resume(d, id, "second-client", false)
	resume(d, id, clientToken, true)
	d.stop()
	d = launch()
	resume(d, id, clientToken, false)
	stale := approve(d)
	put(name, second)
	resume(d, stale, clientToken, false)
	resume(d, approve(d), clientToken, true)
	cli("", true, "secrets", "rollback", name, "1")
	if strings.Count(cli("", true, "secrets", "history", name), "\n") != 3 {
		t.Fatal("rollback must append a version")
	}
	id = approve(d)
	cli("", true, "vault", "backup", backup)
	resume(d, id, clientToken, true)
	d.stop()
	cli("", true, "vault", "audit")
	for _, p := range []string{db, backup} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		check(data)
	}

	db = filepath.Join(t.TempDir(), "restored.db")
	recoveryKey := key
	key = filepath.Join(t.TempDir(), "wrong")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	cli("", false, "vault", "restore", backup)
	key = recoveryKey
	cli("", true, "vault", "restore", backup)
	cli("", false, "vault", "restore", backup)
	cli("", true, "resources", "list")
	blocked := exec.CommandContext(t.Context(), binary, "server", "openai-models", "--vault")
	blocked.Env = append(env(), "CLAVIGO_SOCKET="+filepath.Join(dir, "blocked.sock"), `CLAVIGO_CLIENTS={"build-helper":"local-test-client"}`)
	if data, err := blocked.CombinedOutput(); err == nil || !bytes.Contains(data, []byte("restore review")) {
		t.Fatal("restored broker did not require review")
	}
	cli("", true, "vault", "activate", "--reviewed")
	d = launch()
	resume(d, id, clientToken, false)
	resume(d, approve(d), clientToken, true)
	if calls.Load() != 4 {
		t.Fatalf("unexpected upstream calls: %d", calls.Load())
	}

	cli("", true, "resources", "bind", "worker", name, "other", "--disclose")
	worker := startBroker(t, binary, other, []string{"worker", "--vault"}, env()...)
	cmd := exec.CommandContext(t.Context(), binary, "run", "--secret", "worker:APP_KEY", "--", "/bin/sh", "-c", `printf %s "$APP_KEY" | sha256sum`)
	cmd.Env = []string{"CLAVIGO_SOCKET=" + worker.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken, "PATH=/usr/bin:/bin"}
	out, _, err := worker.approvedCommand(t, cmd, func(link string) {
		body := form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/login/", 1), url.Values{"password": {password}}, 200)
		check([]byte(body))
		proof := regexp.MustCompile(`name="proof" value="([^"]+)"`).FindStringSubmatch(body)
		if proof == nil || !strings.Contains(body, name+" · other · version 3") {
			t.Fatal("wrong credential in review")
		}
		form(t, http.DefaultClient, strings.Replace(link, "/approve/", "/decide/", 1), url.Values{"proof": {proof[1]}, "decision": {"disclose"}}, 200)
	})
	if err != nil || !strings.HasPrefix(out, fmt.Sprintf("%x", sha256.Sum256([]byte(other)))) {
		t.Fatal("workload did not receive the selected field")
	}
	cli("", true, "resources", "unbind", "worker")
	cli("", true, "resources", "unbind", "openai-models")
	cli("", true, "secrets", "delete", name)
	cli("", false, "resources", "bind", "worker", name, "other", "--disclose")
	cli("", true, "secrets", "restore", name)
	cli("", true, "resources", "bind", "worker", name, "other", "--disclose")
}
