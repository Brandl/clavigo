package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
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
	cli("", true, "server", "init")
	cli("", false, "server", "init")
	if !strings.Contains(cli("", true, "secrets", "list"), "No secrets yet") || strings.TrimSpace(cli("", true, "secrets", "list", "--json")) != "[]" {
		t.Fatal("empty vault output")
	}
	cli("", false, "secrets", "history", "absent")
	put("openai", first)
	cli("", true, "server", "resources", "add", "--get", "openai-models", "openai", "token", endpoint)
	const name = "providers/openai/dev"
	cli("", true, "secrets", "move", "openai", name)
	var info struct {
		Version   int
		Resources []string
	}
	if out := cli("", true, "secrets", "inspect", name); !strings.Contains(out, "Broker resources: openai-models") || !strings.Contains(out, "Fields: other, token") {
		t.Fatal("missing field names or broker binding")
	}
	if err := json.Unmarshal([]byte(cli("", true, "secrets", "inspect", name, "--json")), &info); err != nil || len(info.Resources) != 1 || info.Resources[0] != "openai-models" {
		t.Fatal("lost binding on move")
	}
	cli("", false, "secrets", "delete", name)
	cli("missing field", false, "secrets", "put", name)

	launch := func() deployment {
		t.Helper()
		return startBroker(t, binary, "known-vault-test-token", []string{"openai-models"}, append(env(), ca)...)
	}
	// Separate approval from redemption so we can stop a real broker in between.
	approve := func(d deployment) {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://clavigo/access/openai-models", strings.NewReader("5m\n1\nCheck <models>\nGET /v1/models"))
		req.Header.Set("Authorization", "Bearer "+clientToken)
		resp, err := unixTransport(d.socket).RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		link := resp.Header.Get("Location")
		d.review(t, link, "approve")
	}
	call := func(d deployment, token string, ok bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "curl", endpoint)
		cmd.Env = []string{"CLAVIGO_SOCKET=" + d.socket, "CLAVIGO_CLIENT_TOKEN=" + token}
		out, err := cmd.CombinedOutput()
		check(out)
		if ok && (err != nil || string(out) != models) || !ok && (err == nil || !bytes.Contains(out, []byte("403"))) {
			t.Fatalf("call: %v: %s", err, out)
		}
	}
	d := launch()
	cli("", false, "access", "grant", "openai-models", "global", "--allow", "GET /v1/models")
	approve(d)
	d.stop()
	d = launch()
	call(d, "second-client", false)
	call(d, clientToken, true)
	d.stop()
	d = launch()
	call(d, clientToken, false)
	approve(d)
	put(name, second)
	call(d, clientToken, false)
	approve(d)
	call(d, clientToken, true)
	cli("", true, "secrets", "rollback", name, "1")
	if out := cli("", true, "secrets", "history", name); !strings.Contains(out, "CREATED (UTC)") || strings.Count(out, "other, token") != 3 {
		t.Fatal("expected version table")
	}
	var versions []struct{ Version int }
	if err := json.Unmarshal([]byte(cli("", true, "secrets", "history", name, "--json")), &versions); err != nil || len(versions) != 3 || versions[0].Version != 3 || versions[2].Version != 1 {
		t.Fatal("rollback must append a version")
	}
	approve(d)
	cli("", true, "vault", "backup", backup)
	call(d, clientToken, true)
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
	cli("", true, "server", "resources", "list")
	blocked := exec.CommandContext(t.Context(), binary, "server", "start", "openai-models")
	blocked.Env = append(env(), "CLAVIGO_SOCKET="+filepath.Join(dir, "blocked.sock"), `CLAVIGO_CLIENTS={"build-helper":"local-test-client"}`)
	if data, err := blocked.CombinedOutput(); err == nil || !bytes.Contains(data, []byte("restore review")) {
		t.Fatal("restored broker did not require review")
	}
	cli("", true, "vault", "activate", "--reviewed")
	d = launch()
	call(d, clientToken, false)
	approve(d)
	call(d, clientToken, true)
	if calls.Load() != 4 {
		t.Fatalf("unexpected upstream calls: %d", calls.Load())
	}

	cli("", true, "server", "resources", "add", "worker", name, "other", "--disclose")
	worker := startBroker(t, binary, other, []string{"worker"}, env()...)
	cmd := exec.CommandContext(t.Context(), binary, "run", "--secret", "worker:APP_KEY", "--", "/bin/sh", "-c", `printf %s "$APP_KEY" | sha256sum`)
	cmd.Env = []string{"CLAVIGO_SOCKET=" + worker.socket, "CLAVIGO_CLIENT_TOKEN=" + clientToken, "PATH=/usr/bin:/bin"}
	out, _, err := worker.approvedCommand(t, cmd, func(link string) {
		body := worker.review(t, link, "disclose")
		check([]byte(body))
		if !strings.Contains(body, name+`" · other · version 3`) {
			t.Fatal("wrong credential in review")
		}
	})
	if err != nil || !strings.HasPrefix(out, fmt.Sprintf("%x", sha256.Sum256([]byte(other)))) {
		t.Fatal("workload did not receive the selected field")
	}
	var handoff string
	for _, action := range []string{"authorize", "spend"} {
		var entry struct {
			Action, Object, Actor string
			Detail                struct {
				Mode          string
				Version, Uses int
				Expires       string
			}
		}
		line := cli("", true, "vault", "audit", "--action", action, "--json")
		if json.Unmarshal([]byte(line), &entry) != nil || entry.Action != action || entry.Actor != "build-helper" || !strings.HasPrefix(entry.Object, "worker/") || entry.Detail.Mode != "borrow" || entry.Detail.Version != 3 {
			t.Fatal("missing or incorrect handoff event")
		}
		if action == "authorize" {
			if entry.Detail.Uses != 1 || entry.Detail.Expires == "" {
				t.Fatal("missing handoff limits")
			}
			handoff = entry.Object
		} else if entry.Object != handoff || !strings.Contains(line, `"command":"sh"`) || !strings.Contains(line, `"client_reported":true`) || strings.Contains(line, "sha256sum") {
			t.Fatal("handoff did not match approval")
		}
	}
	cli("", true, "server", "resources", "remove", "worker")
	cli("", true, "server", "resources", "remove", "openai-models")
	cli("", true, "secrets", "delete", name)
	if out := cli("", true, "secrets", "list", "providers"); !strings.Contains(out, name) || !strings.Contains(out, "deleted") || !strings.Contains(out, "VERSION") {
		t.Fatal("deleted secret not visible in list")
	}
	var listed []struct {
		Path    string
		Deleted bool
	}
	if err := json.Unmarshal([]byte(cli("", true, "secrets", "list", "providers", "--json")), &listed); err != nil || len(listed) != 1 || listed[0].Path != name || !listed[0].Deleted {
		t.Fatal("unexpected JSON list")
	}
	cli("", false, "server", "resources", "add", "worker", name, "other", "--disclose")
	cli("", true, "secrets", "restore", name)
	cli("", true, "server", "resources", "add", "worker", name, "other", "--disclose")

	worker.stop()
	d.stop()
	database, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	// Restoring the same plaintext in version 3 must not make version 1's
	// ciphertext valid there. A second secret also has its own identity.
	for range 3 {
		put("other", second)
	}
	for _, source := range []struct {
		path    string
		version int
	}{{name, 1}, {"other", 3}} {
		if _, err := database.Exec(`UPDATE versions SET ciphertext=(SELECT ciphertext FROM versions JOIN secrets ON secrets.id=versions.secret WHERE secrets.path=? AND versions.version=?) WHERE secret=(SELECT id FROM secrets WHERE path=?) AND version=3`, source.path, source.version, name); err != nil {
			t.Fatal(err)
		}
		if out := cli("", false, "secrets", "rollback", name, "3"); !strings.Contains(out, "credential authentication failed") {
			t.Fatal("wrong version or secret accepted")
		}
	}
	if _, err := database.Exec(`PRAGMA user_version=2; DROP TABLE sessions`); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cli("", false, "server", "resources", "list"), "unsupported or unreadable vault schema") {
		t.Fatal("expected schema rejection")
	}
	after, err := os.ReadFile(db)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("opening an unsupported vault modified it")
	}
}
