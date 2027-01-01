package vault

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/storage"

	"github.com/Brandl/clavigo/internal/testutil"
)

var fixturePassword = []byte(testutil.Password)

const dropPins = `DROP TABLE scoped_uses;DROP TABLE scoped_leaves;DROP TABLE scoped_grants;DROP TABLE machine_authorities;`
const dropTUF = dropPins + `DROP TABLE tuf_versions; DROP TABLE tuf_keys;`

func TestUpgradePairedMachines(t *testing.T) {
	for _, version := range []string{"6", "7", "8", "9"} {
		t.Run(version, func(t *testing.T) { upgradePairedMachines(t, version) })
	}
}

func upgradePairedMachines(t *testing.T, version string) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	v, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	drop := dropPins
	if version != "9" {
		drop = dropTUF
	}
	if version == "6" || version == "7" {
		drop += `DROP TABLE operator_devices;`
	}
	if version == "6" {
		drop += `DROP TABLE gateway_names;`
	}
	_, err = v.db.Exec(drop + `PRAGMA user_version=` + version + `;
 INSERT INTO machines VALUES ('store',x'01','shipping',0,0);
 INSERT INTO machine_tokens VALUES ('store',zeroblob(32));`)
	if err != nil {
		t.Fatal(err)
	}
	if version == "8" || version == "9" {
		if _, err = v.db.Exec(`INSERT INTO operator_devices VALUES('owner','store')`); err != nil {
			t.Fatal(err)
		}
	}
	v.db.Close()
	testutil.Prompt(t)
	file, err := migration.UpdateSchema(true)
	if err != nil || file != path+".schema"+version+".backup" {
		t.Fatal("paired machine upgrade", err)
	}
	v, err = openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	defer v.db.Close()
	var n int
	if err := v.db.QueryRow(`SELECT count(*) FROM machines WHERE name='store' AND management='' AND auditor=0 AND revoked=1`).Scan(&n); err != nil || n != 1 {
		t.Fatal("machine name not retired", err)
	}
	if err := v.db.QueryRow(`SELECT (SELECT count(*) FROM machine_tokens)+(SELECT count(*) FROM operator_devices)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("upgrade retained enrollment authority", err)
	}
}

func TestUpgradeFromFive(t *testing.T) {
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
	if _, err := v.db.Exec(dropTUF + `DROP TABLE operator_devices; DROP TABLE gateway_names; DROP TABLE pairings; DROP TABLE machine_tokens; PRAGMA user_version=5;
		INSERT INTO machines(name,certificate,management,auditor) VALUES('shop',X'00','bakery',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := openForUnlock(fixturePassword); err == nil {
		t.Fatal("opened old schema")
	}
	v.db.Close()
	testutil.Prompt(t)
	if snapshot, err := migration.UpdateSchema(true); err != nil || snapshot != path+".schema5.backup" {
		t.Fatal("schema 5 migration", err)
	}
	testutil.Prompt(t)
	r, err := OpenService()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var reserved bool
	if err := r.db.QueryRow(`SELECT revoked=1 AND NOT EXISTS(SELECT 1 FROM machine_tokens) FROM machines WHERE name='shop'`).Scan(&reserved); err != nil || !reserved {
		t.Fatal("lost retired name or issued credentials", err)
	}
}

// Force the real final audit insert to fail after all DDL and data changes.
// This avoids mutable migration scripts or fault hooks in production code.
func failedMigration(t *testing.T, path string, backup bool) string {
	t.Helper()
	exec := func(stmt string) {
		t.Helper()
		db, err := storage.Connect(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err = db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO events(seq,action,object,actor) VALUES(9223372036854775807,'fixture','overflow','operator')`)
	defer exec(`DELETE FROM events WHERE seq=9223372036854775807 AND action='fixture'`)
	testutil.Prompt(t)
	snapshot, err := migration.UpdateSchema(backup)
	if err == nil || !strings.Contains(err.Error(), "cannot append migration audit") {
		t.Fatalf("expected final audit refusal: %v", err)
	}
	return snapshot
}

func TestSchemaUpdate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	key := filepath.Join(dir, "key")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", key)
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	v, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"first-fixture", "second-fixture"} {
		if err := v.put("shipping", fields{"value": []byte(value)}, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.db.Exec(dropTUF + `DROP TABLE operator_devices; DROP TABLE gateway_names; DROP TABLE pairings; DROP TABLE machine_tokens; DROP TABLE managed_keys; DROP TABLE project_grants; DROP TABLE machines; PRAGMA user_version=3`); err != nil {
		t.Fatal(err)
	}
	v.db.Close()
	if _, err := openForUnlock(fixturePassword); err == nil {
		t.Fatal("ordinary open upgraded an old vault")
	}
	plan := func(want int) {
		t.Helper()
		from, to, err := migration.SchemaPlan()
		if err != nil || from != want || to != currentSchema {
			t.Fatalf("unexpected plan %d -> %d: %v", from, to, err)
		}
	}
	plan(3)
	snapshot := failedMigration(t, path, true)
	if snapshot == "" {
		t.Fatal("failed update did not leave recovery material")
	}
	plan(3)
	prior, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Prompt(t)
	if _, err := migration.UpdateSchema(true); err == nil {
		t.Fatal("replaced an existing snapshot")
	}
	plan(3)
	after, err := os.ReadFile(snapshot)
	if err != nil || !bytes.Equal(prior, after) {
		t.Fatal("previous recovery material changed")
	}
	if err := os.Rename(snapshot, snapshot+".previous"); err != nil {
		t.Fatal(err)
	}
	testutil.Prompt(t)
	if got, err := migration.UpdateSchema(false); err != nil || got != "" {
		t.Fatalf("migration without snapshot: %q, %v", got, err)
	}
	if _, err := os.Lstat(snapshot); !os.IsNotExist(err) {
		t.Fatal("created a snapshot despite explicit opt-out")
	}
	plan(currentSchema)
	upgraded, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.db.Close()
	err = upgraded.write(func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRow(`SELECT id FROM secrets WHERE path='shipping'`).Scan(&id); err != nil {
			return err
		}
		for n, want := range []string{"first-fixture", "second-fixture"} {
			values, err := upgraded.readVersion(tx, id, n+1)
			if err != nil || string(values["value"]) != want {
				t.Fatal("credential history changed")
			}
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM events WHERE action='version'`).Scan(&n); err != nil || n != 2 {
			t.Fatal("audit history changed")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
