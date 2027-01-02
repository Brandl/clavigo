package vault

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/testutil"
)

// Run the actual updater on a separate copy. The original fixture is also
// used to exercise the still-experimental two-party custody conversion.
func testResetSigningVault(t *testing.T, source *vault, pins map[string]pinnedSigner) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "reset.db")
	// SQLite otherwise creates the copy with the runner's default umask.
	check(credential.WriteNew(path, nil))
	_, err := source.db.Exec(`VACUUM INTO ?`, path)
	check(err)
	t.Setenv("CLAVIGO_VAULT", path)
	v, err := openFixtureNine()
	check(err)
	_, err = v.db.Exec(`INSERT INTO sessions VALUES('child',randomblob(32),randomblob(32),'worker','store',1,999999);
 INSERT INTO project_grants VALUES('project','worker',NULL,'/store','default','{}',0,999999,1);
 INSERT INTO grants SELECT randomblob(32),revision,1,999999 FROM resources;
 INSERT INTO api_grants SELECT name,randomblob(32),revision,'worker','[]',1,999999,1 FROM resources;
 INSERT INTO pairings VALUES('pending','123-456','pending',randomblob(32),999999,'waiting')`)
	check(err)
	before, err := custodyInventory(v.db)
	check(err)
	check(v.db.Close())
	if opened, err := openForUnlock(fixturePassword); err == nil {
		opened.db.Close()
		t.Fatal("ordinary open accepted schema 9")
	}
	// Fail after every reset statement. No partial retirement or audit append.
	failedMigration(t, path, false)
	old, err := openFixtureNine()
	check(err)
	after, err := custodyInventory(old.db)
	check(err)
	if before != after {
		t.Fatal("rollback changed the original inventory")
	}
	const authority = `SELECT (SELECT count(*) FROM sessions)+(SELECT count(*) FROM grants)+(SELECT count(*) FROM api_grants)+(SELECT count(*) FROM project_grants)+(SELECT count(*) FROM pairings)+(SELECT count(*) FROM operator_devices)+(SELECT count(*) FROM machine_tokens)+(SELECT count(*) FROM machines WHERE revoked=0 OR management!='' OR auditor!=0)`
	var n int
	check(old.db.QueryRow(authority).Scan(&n))
	if n != 13 {
		t.Fatalf("authority changed after rollback: %d", n)
	}
	check(old.db.Close())
	testutil.Prompt(t)
	snapshot, err := migration.UpdateSchema(true)
	check(err)
	if snapshot != path+".schema9.backup" {
		t.Fatal("missing schema 9 recovery snapshot")
	}
	current, err := openForUnlock(fixturePassword)
	check(err)
	defer current.db.Close()
	check(current.db.QueryRow(authority).Scan(&n))
	if n != 0 {
		t.Fatal("retained stale authority")
	}
	for i, role := range []string{"targets", "snapshot", "timestamp"} {
		pin := pins[role]
		var original, converted, public []byte
		var revision, field, target string
		check(source.db.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=1`, pin.id).Scan(&original))
		check(source.db.QueryRow(`SELECT revision,field,target FROM resources WHERE name=?`, role).Scan(&revision, &field, &target))
		check(current.db.QueryRow(`SELECT ciphertext,public FROM versions JOIN managed_keys USING(secret,version) WHERE secret=? AND version=1 AND state='active'`, pin.id).Scan(&converted, &public))
		policy, err := policyFor(current.db, pin.id, 1)
		check(err)
		if policy != pin.policy || !bytes.Equal(public, pin.public) || !bytes.Equal(original, converted) {
			t.Fatal("changed key or purpose", role)
		}
		check(current.db.QueryRow(`SELECT count(*) FROM resources WHERE name=? AND secret=? AND revision=? AND field=? AND target=?`, role, pin.id, revision, field, target).Scan(&n))
		if n != 1 {
			t.Fatal("changed binding", role)
		}
		check(current.db.QueryRow(`SELECT version FROM tuf_versions WHERE repository=? AND role=?`, policy.Repository, role).Scan(&n))
		if n != i+7 {
			t.Fatal("changed signing counter", role)
		}
	}
	if _, err := requesterField(current.db, "worker"); err == nil {
		t.Fatal("retired requester still eligible")
	}
}
