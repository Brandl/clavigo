package integration

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

func TestScopedDirect(t *testing.T) {
	bin := buildForHTTPSFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	var calls atomic.Int32
	endpoint, ca := tlsFixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/labels" || r.Header.Get("Authorization") != "Bearer "+bearer {
			t.Error("unexpected upstream operation")
		}
		body, _ := io.ReadAll(r.Body)
		if !json.Valid(body) {
			t.Error("missing JSON")
		}
		io.WriteString(w, "received")
	})
	dir := socketDir(t)
	path := dir + "/vault.db"
	host := []string{"CLAVIGO_VAULT=" + path, "CLAVIGO_KEY_FILE=" + dir + "/key"}
	initService(t, bin, host)
	op := "CLAVIGO_OPERATOR_FILE=" + serviceOperator(t, host, dir)
	host = append(host, op)
	admin := func(input string, args ...string) { t.Helper(); vaultCommand(t, bin, host, input, args...) }
	admin(bearer, "secrets", "set", "bakery/shipping")
	admin("disposable-database-value", "secrets", "set", "bakery/database")
	admin("", "resources", "add", "shipping", "--secret", "bakery/shipping", "--https", strings.TrimSuffix(endpoint, "/v1/models"))
	admin("", "resources", "add", "database", "--secret", "bakery/database", "--borrow")
	pair, trust := directTLS(t)
	executor := []string{host[0], op, ca}
	origin, stop := startDirectAt(t, ctx, bin, executor, pair, "127.0.0.1:0", "shipping", "database")
	store := pairClient(t, ctx, bin, host, origin, trust, "store")
	other := pairClient(t, ctx, bin, host, origin, trust, "inventory")
	run := func(env []string, ok bool, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok || bytes.Contains(out, []byte(bearer)) || bytes.Contains(out, []byte("disposable-database-value")) {
			t.Fatalf("unexpected result for %s: %v", args[0], err)
		}
		return out
	}
	curl := []string{"curl", "https://shipping/labels", "--json", `{"order":1}`}
	borrow := []string{"borrow", "database", "--env", "DB_PASSWORD", "--", "/bin/sh", "-c", `expected=disposable-database; test "$DB_PASSWORD" = "$expected-value" && printf ready`}
	run(store, false, curl...)
	run(store, false, borrow...)
	allow := func() {
		admin("", "access", "grant", "shipping", "--machine", "store", "--allow", "POST /labels", "--uses", "2")
	}
	disclose := func() { admin("", "access", "grant", "database", "--machine", "store", "--borrow") }
	allow()
	disclose()
	stop()
	if err := os.Rename(dir+"/key", dir+"/offline"); err != nil {
		t.Fatal(err)
	}
	_, stop = startDirectAt(t, ctx, bin, executor, pair, strings.TrimPrefix(origin, "https://"), "shipping", "database")
	run(other, false, curl...)
	run(other, false, borrow...)
	run(store, false, "curl", "https://shipping/wrong", "--json", "{}")
	run(store, false, "borrow", "shipping", "--env", "PASSWORD", "--", "/bin/true")
	if calls.Load() != 0 {
		t.Fatal("unauthorized dispatch")
	}
	list := func() scope.Access {
		var a scope.Access
		if json.Unmarshal(run(store, true, "access", "list", "--json"), &a) != nil {
			t.Fatal("bad access list")
		}
		return a
	}
	if len(list().Grants) != 2 {
		t.Fatal("missing signed permissions")
	}
	run(store, true, "access", "check", "shipping", "POST", "/labels")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	execSQL := func(stmt string) {
		t.Helper()
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	execSQL(`CREATE TRIGGER stop_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)
	run(store, false, curl...)
	run(store, false, borrow...)
	execSQL(`DROP TRIGGER stop_event`)
	if calls.Load() != 0 || len(list().Grants) != 2 {
		t.Fatal("audit failure leaked or consumed a use")
	}
	if string(run(store, true, borrow...)) != "ready" {
		t.Fatal("borrower did not receive expected field")
	}
	run(store, false, borrow...)
	if string(run(store, true, curl...)) != "received" {
		t.Fatal("missing response")
	}
	stop()
	_, stop = startDirectAt(t, ctx, bin, executor, pair, strings.TrimPrefix(origin, "https://"), "shipping", "database")
	curl[3] = `{"order":2}`
	run(store, true, curl...)
	run(store, false, curl...)
	if calls.Load() != 2 || len(list().Grants) != 0 {
		t.Fatal("restart reset usage budget")
	}
	if err := os.Rename(dir+"/offline", dir+"/key"); err != nil {
		t.Fatal(err)
	}
	allow()
	a := list()
	if len(a.Grants) != 1 {
		t.Fatal("missing replacement grant")
	}
	admin("", "vault", "backup", dir+"/snapshot")
	restored := dir + "/restored.db"
	vaultCommand(t, bin, []string{"CLAVIGO_VAULT=" + restored, host[1]}, "", "vault", "restore", dir+"/snapshot")
	recovery, err := sql.Open("sqlite", restored)
	if err != nil {
		t.Fatal(err)
	}
	var inactive bool
	err = recovery.QueryRow(`SELECT needs_review=1 AND NOT EXISTS(SELECT 1 FROM scoped_grants) AND NOT EXISTS(SELECT 1 FROM scoped_leaves) AND NOT EXISTS(SELECT 1 FROM scoped_uses) AND NOT EXISTS(SELECT 1 FROM machine_authorities) AND EXISTS(SELECT 1 FROM events WHERE action='disclose') FROM vault`).Scan(&inactive)
	recovery.Close()
	if err != nil || !inactive {
		t.Fatal("recovery retained permission or dropped audit", err)
	}
	admin("", "access", "revoke", a.Grants[0].ID)
	run(store, false, curl...)
	allow()
	admin("new-disposable-token", "secrets", "set", "bakery/shipping")
	run(store, false, curl...)
	if calls.Load() != 2 {
		t.Fatal("revoked or replaced credential reached upstream")
	}
	disclose()
	admin("", "secrets", "move", "bakery/database", "bakery/renamed")
	admin("", "secrets", "move", "bakery/renamed", "bakery/database")
	run(store, false, borrow...)
	admin("", "access", "grant", "database", "--machine", "store", "--borrow", "--duration", "2s")
	time.Sleep(2100 * time.Millisecond)
	run(store, false, borrow...)
	disclose()
	var wins atomic.Int32
	done := make(chan struct{}, 12)
	for range 12 {
		go func() {
			defer func() { done <- struct{}{} }()
			cmd := exec.CommandContext(ctx, bin, borrow...)
			cmd.Env = store
			if out, err := cmd.Output(); err == nil && string(out) == "ready" {
				wins.Add(1)
			}
		}()
	}
	for range 12 {
		<-done
	}
	if wins.Load() != 1 {
		t.Fatal("one-use grant race", wins.Load())
	}
	disclose()
	admin("", "machines", "revoke", "store")
	run(store, false, borrow...)
	stop()
	var n int
	if err = db.QueryRow(`SELECT count(*) FROM events WHERE action IN ('use','disclose') AND actor='store'`).Scan(&n); err != nil || n != 4 {
		t.Fatal("incorrect exposure audit", n, err)
	}
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil || bytes.Contains(raw, []byte(bearer)) || bytes.Contains(raw, []byte("disposable-database-value")) {
		t.Fatal("plaintext in vault")
	}
}
