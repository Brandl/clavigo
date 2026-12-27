package vault

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/scope"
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
	must(initVault(nil))
	v, err := openVault()
	must(err)
	defer v.db.Close()
	const path = "bakery/builds"
	must(v.manageKey("generate", []string{path, "--type", "ed25519"}))
	must(v.manageKey("rotate", []string{path}))
	must(v.bindSigner("builds", path, "2"))
	var first, second []byte
	must(v.db.QueryRow(`SELECT ciphertext FROM versions WHERE version=1`).Scan(&first))
	must(v.db.QueryRow(`SELECT ciphertext FROM versions WHERE version=2`).Scan(&second))
	var before bytes.Buffer
	must(v.publicKey(&before, []string{path}))
	snapshot := filepath.Join(dir, "snapshot")
	must(v.backup(snapshot))
	sealed, err := os.ReadFile(snapshot)
	must(err)
	data, err := v.box.Open(nil, nil, sealed, []byte(backupLabel))
	must(err)
	if bytes.Contains(data, first) || bytes.Contains(data, second) {
		t.Fatal("snapshot retained sealed seed")
	}
	// Simulate a current-schema snapshot that still includes private keys.
	old := filepath.Join(dir, "old")
	raw, err := os.ReadFile(db)
	must(err)
	must(os.WriteFile(old, v.box.Seal(nil, nil, raw, []byte(backupLabel)), 0600))
	must(v.manageKey("revoke", []string{path, "2"}))
	for _, src := range []string{snapshot, old} {
		t.Setenv("CLAVIGO_VAULT", src+".db")
		must(restoreVault(src))
		recovered, err := openVault()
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

func TestSigningKeyUpgrade(t *testing.T) {
	for _, schema := range []int{5, 6} {
		for _, restored := range []bool{false, true} {
			t.Run(fmt.Sprintf("schema%d/restored=%t", schema, restored), func(t *testing.T) {
				dir := t.TempDir()
				t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
				t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				must(initVault(nil))
				v, err := openVault()
				must(err)
				const path = "bakery/receipts"
				must(v.manageKey("generate", []string{path, "--type", "ed25519"}))
				var public, seed []byte
				const key = `SELECT public,ciphertext FROM managed_keys JOIN versions USING(secret,version)`
				must(v.db.QueryRow(key).Scan(&public, &seed))
				// Early restores left the original managed key intact behind the review gate.
				_, err = v.db.Exec(`UPDATE vault SET needs_review=?`, restored)
				must(err)
				_, err = v.db.Exec(`DROP TABLE gateway_names; PRAGMA user_version=6`)
				must(err)
				if schema == 5 {
					_, err = v.db.Exec(`DROP TABLE pairings; DROP TABLE machine_tokens; PRAGMA user_version=5`)
					must(err)
				}
				must(v.db.Close())
				_, err = UpdateSchema()
				must(err)
				v, err = openVault()
				must(err)
				defer v.db.Close()
				var gotPublic, gotSeed []byte
				must(v.db.QueryRow(key).Scan(&gotPublic, &gotSeed))
				if !bytes.Equal(public, gotPublic) {
					t.Fatal("lost public history")
				}
				if !restored {
					if !bytes.Equal(seed, gotSeed) {
						t.Fatal("changed live signing key")
					}
					must(v.bindSigner("receipts", path, "1"))
					return
				}
				if len(gotSeed) != 0 {
					t.Fatal("retained restored signing seed")
				}
				must(v.activate())
				if v.bindSigner("receipts", path, "1") == nil {
					t.Fatal("restored key accepted after activation")
				}
			})
		}
	}
}

func TestRefusePreviouslyUpgradedSigningAuthority(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	if err := initVault(nil); err != nil {
		t.Fatal(err)
	}
	v, err := openVault()
	if err != nil {
		t.Fatal(err)
	}
	defer v.db.Close()
	if err := v.manageKey("generate", []string{"bakery/demo", "--type", "ed25519"}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.db.Exec(`UPDATE vault SET needs_review=1`); err != nil {
		t.Fatal(err)
	}
	if v.activate() == nil {
		t.Fatal("activated a restore with signing authority")
	}
	if r, err := OpenService(); err == nil {
		r.Close()
		t.Fatal("failed activation opened the review gate")
	}
}
