package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/storage"
	"github.com/Brandl/clavigo/internal/testutil"
)

func TestKeyRecovery(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "vault.db")
	t.Setenv("CLAVIGO_VAULT", db)
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(InitProtected(fixturePassword))
	v, err := openForUnlock(fixturePassword)
	must(err)
	defer v.db.Close()
	const path = "bakery/builds"
	must(v.manageKey("generate", []string{path, "--type", "ed25519"}))
	must(v.manageKey("rotate", []string{path}))
	must(v.bindSigner("builds", path, "2", false, ""))
	var first, second []byte
	must(v.db.QueryRow(`SELECT ciphertext FROM versions WHERE version=1`).Scan(&first))
	must(v.db.QueryRow(`SELECT ciphertext FROM versions WHERE version=2`).Scan(&second))
	var before bytes.Buffer
	must(v.publicKey(&before, []string{path}))
	snapshot := filepath.Join(dir, "snapshot")
	must(v.backup(snapshot))
	sealed, err := os.ReadFile(snapshot)
	must(err)
	data, err := v.box.Open(nil, nil, sealed, []byte(storage.BackupLabel))
	must(err)
	if bytes.Contains(data, first) || bytes.Contains(data, second) {
		t.Fatal("snapshot retained sealed seed")
	}
	// Simulate a current-schema snapshot that still includes private keys.
	old := filepath.Join(dir, "old")
	raw, err := os.ReadFile(db)
	must(err)
	must(os.WriteFile(old, v.box.Seal(nil, nil, raw, []byte(storage.BackupLabel)), 0600))
	must(v.manageKey("revoke", []string{path, "2"}))
	for _, src := range []string{snapshot, old} {
		t.Setenv("CLAVIGO_VAULT", src+".db")
		testutil.Prompt(t)
		must(restoreVault(src))
		recovered, err := openForUnlock(fixturePassword)
		must(err)
		must(recovered.activate())
		var n int
		must(recovered.db.QueryRow(`SELECT count(*) FROM managed_keys JOIN versions USING(secret,version) WHERE state='revoked' AND length(ciphertext)=0`).Scan(&n))
		if n != 2 {
			t.Fatal("restored historical signing authority")
		}
		var after bytes.Buffer
		must(recovered.publicKey(&after, []string{path}))
		if !bytes.Equal(before.Bytes(), after.Bytes()) {
			t.Fatal("lost public history")
		}
		must(recovered.manageKey("rotate", []string{path}))
		stale, err := recovered.binding("builds")
		must(err)
		var public []byte
		must(recovered.db.QueryRow(`SELECT public FROM managed_keys WHERE state='active'`).Scan(&public))
		if _, err := stale.RequestSignature(scope.Context{Client: "worker"}, public, []byte("test")); err == nil {
			t.Fatal("restored signing resource accepted the replacement key")
		}
		must(recovered.db.Close())
	}
}
