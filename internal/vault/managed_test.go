package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/storage"
	"github.com/Brandl/clavigo/internal/testutil"
)

func managedLabel(id string, n int, pub []byte) []byte { return storage.SigningLabel(id, n, pub, "") }

func TestManagedKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "vault.key"))
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	v, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	defer v.db.Close()
	const path = "bakery/builds"
	action := func(ok bool, op string, extra ...string) {
		t.Helper()
		err := v.manageKey(op, append([]string{path}, extra...))
		if (err == nil) != ok {
			t.Fatalf("%s: %v", op, err)
		}
	}
	public := func(args ...string) ed25519.PublicKey {
		t.Helper()
		var out bytes.Buffer
		if err := v.publicKey(&out, append([]string{path}, args...)); err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(out.Bytes())
		if block == nil || block.Type != "PUBLIC KEY" {
			t.Fatal("wrong key encoding")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return key.(ed25519.PublicKey)
	}
	action(true, "generate", "--type", "ed25519")
	action(false, "generate", "--type", "ed25519")
	first := public()
	var id string
	var sealed []byte
	if err := v.db.QueryRow(`SELECT secret,ciphertext FROM versions`).Scan(&id, &sealed); err != nil {
		t.Fatal(err)
	}
	seed, err := v.box.Open(nil, nil, sealed, managedLabel(id, 1, first))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	if !bytes.Equal(first, private[ed25519.SeedSize:]) {
		t.Fatal("public key mismatch")
	}
	for _, label := range [][]byte{versionLabel(id, 1), managedLabel(id, 2, first), managedLabel("other", 1, first)} {
		if _, err := v.box.Open(nil, nil, sealed, label); err == nil {
			t.Fatal("ciphertext accepted under a different label")
		}
	}
	if err := v.put(path, fields{"value": []byte("replacement")}, nil, 0); err == nil {
		t.Fatal("ordinary put replaced key")
	}
	if err := v.put(path, nil, nil, 1); err == nil {
		t.Fatal("generic rollback accepted")
	}
	for _, target := range []string{"--disclose", "https://ci.example.com"} {
		if err := v.bind("builds", path, "value", target, target != "--disclose"); err == nil {
			t.Fatal("binding accepted")
		}
	}
	if _, err := projectSnapshot(v.db, map[string]string{"TOKEN": path}); err == nil {
		t.Fatal("project approval accepted")
	}
	if err := v.write(func(tx *sql.Tx) error {
		if _, err := v.readVersion(tx, id, 1); err == nil {
			t.Fatal("ordinary field reader accepted managed key")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	action(true, "rotate")
	if bytes.Equal(first, public()) || !bytes.Equal(first, public("1")) {
		t.Fatal("wrong key rotation")
	}
	action(false, "retire", "1")
	action(true, "revoke", "1")
	action(false, "retire", "1")
	action(true, "retire", "2")
	action(true, "rotate")
	action(true, "revoke", "3")
	if _, err := v.db.Exec(`UPDATE managed_keys SET state='active' WHERE version=1`); err == nil {
		t.Fatal("revoked key reactivated")
	}
	var out bytes.Buffer
	if err := showSecrets(v.db, &out, "inspect", path, true); err != nil || !bytes.Contains(out.Bytes(), []byte(`"key_state":"revoked"`)) {
		t.Fatal("incorrect metadata", err)
	}
}

func TestUpgradeFromFour(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "vault.key"))
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	v, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.db.Exec(dropTUF + `DROP TABLE operator_devices; DROP TABLE gateway_names; DROP TABLE pairings; DROP TABLE machine_tokens; DROP TABLE managed_keys; PRAGMA user_version=4`); err != nil {
		t.Fatal(err)
	}
	v.db.Close()
	testutil.Prompt(t)
	backup, err := migration.UpdateSchema(true)
	if err != nil || backup != path+".schema4.backup" {
		t.Fatal("schema 4 recovery", err)
	}
	if from, to, err := migration.SchemaPlan(); err != nil || from != currentSchema || to != currentSchema {
		t.Fatal("current schema unavailable", err)
	}
}
