package integration

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Model the prior schema-9 layout before the CLI recorded initialization.
// This helper is restricted to freshly generated, disposable fixtures.
func legacyService(t *testing.T, bin, dir string, host []string) {
	t.Helper()
	initService(t, bin, host)
	for _, suffix := range []string{".operator", ".protected"} {
		if err := os.Remove(serviceKey(t, host) + suffix); err != nil {
			t.Fatal(err)
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	result, err := db.Exec(`DELETE FROM events WHERE action='owner' AND object='initial'`)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected exactly one initial owner record")
	}
}

func TestProtectExistingService(t *testing.T) {
	bin, dir := build(t), socketDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	key := filepath.Join(dir, "service.key")
	host := []string{"CLAVIGO_VAULT=" + filepath.Join(dir, "vault.db"), "CLAVIGO_KEY_FILE=" + key}
	legacyService(t, bin, dir, host)
	run := func(env []string, success bool, pass string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		if pass != "" {
			withPassword(t, cmd, pass)
		}
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("unexpected %s result: %v", args[0], err)
		}
		return out
	}
	vaultCommand(t, bin, host, "test-secret", "secrets", "set", "bakery/shipping")
	vaultCommand(t, bin, host, "", "keys", "generate", "bakery/ci", "--type", "ed25519")
	before := run(host, true, "", "keys", "public", "bakery/ci")
	pair, ca := directTLS(t)
	origin, stop := startDirectAt(t, ctx, bin, host, pair, "127.0.0.1:0")
	worker := pairClient(t, ctx, bin, host, origin, ca, "worker")
	run(host, true, "", "machines", "permissions", "worker", "--manage", "bakery/shipping")
	enrollment := run(host, true, "", "machines", "list")
	admin := append(append([]string{}, host...), "CLAVIGO_OPERATOR_FILE="+key+".operator")
	protect := []string{"update", "--database", "--protect", key + ".protected"}
	run(worker, false, "", protect...)
	run(admin, false, password, protect...)
	stop()
	run(admin, true, password, protect...)
	run(admin, false, password, protect...)
	run(admin, false, "incorrect passphrase", "update", "--database", "--protect", key+".second")
	protected := append(admin, "CLAVIGO_KEY_FILE="+key+".protected")
	if !bytes.Equal(before, run(protected, true, password, "keys", "public", "bakery/ci")) || !bytes.Equal(enrollment, run(protected, true, password, "machines", "list")) {
		t.Fatal("key or enrollment changed")
	}
	startDirectAt(t, ctx, bin, host, pair, strings.TrimPrefix(origin, "https://"))
	run(worker, true, "", "secrets", "inspect", "bakery/shipping")
	run(worker, false, "", "secrets", "inspect", "bakery/ci")
}
