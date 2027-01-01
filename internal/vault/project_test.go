package vault

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestCommandPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	t.Chdir(t.TempDir())
	if err := os.WriteFile("audit.toml", []byte(`commands = "redacted"`), 0600); err != nil {
		t.Fatal(err)
	}
	if mode, err := CommandPolicy(); err != nil || mode != "executable" {
		t.Fatal("checkout changed policy")
	}
	path := filepath.Join(dir, "audit.toml")
	for _, setting := range []string{`commands = "raw"`, `unknown = true`, `commands = "redacted"` + "\nprivate = true"} {
		if err := os.WriteFile(path, []byte(setting), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := CommandPolicy(); err == nil {
			t.Fatal("accepted invalid audit policy")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "missing"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := CommandPolicy(); err == nil {
		t.Fatal("accepted symlinked audit policy")
	}
}

func TestProjectReview(t *testing.T) {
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
	refs := map[string]string{"A": "store/db", "B": "store/shipping"}
	for _, path := range refs {
		if err := v.put(path, fields{"value": []byte("unused")}, nil, 0); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		live, err := openForUnlock(fixturePassword)
		if err != nil {
			t.Fatal(err)
		}
		defer live.db.Close()
		out, err := live.discloseProject(refs, nil, func(_ []ProjectSecret, until time.Time) (bool, error) {
			if time.Until(until) != time.Minute {
				t.Fatal("wrong review deadline")
			}
			time.Sleep(time.Minute)
			return true, nil
		})
		if err == nil || out != nil {
			t.Fatal("accepted expired review")
		}
		var n int
		if err := live.db.QueryRow(`SELECT count(*) FROM events WHERE action='expired'`).Scan(&n); err != nil || n != 1 {
			t.Fatal("missing expiry audit")
		}
	})
	// A change to the second value must prevent both releases and audit entries.
	out, err := v.discloseProject(refs, nil, func(review []ProjectSecret, _ time.Time) (bool, error) {
		if len(review) != 2 || review[1].Version != 1 {
			t.Fatal("wrong review")
		}
		if err := v.put(refs["B"], fields{"value": []byte("replacement")}, nil, 0); err != nil {
			t.Fatal(err)
		}
		return true, nil
	})
	if err == nil || out != nil {
		t.Fatal("followed rotation during review")
	}
	var count int
	if err := v.db.QueryRow(`SELECT count(*) FROM events WHERE action='disclose'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial disclosure audit")
	}
	// Even a program name can itself be a credential. Do not
	// record it on a different row belonging to the same launch.
	if err := v.put(refs["B"], fields{"value": []byte("git")}, nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := v.discloseProject(refs, []string{"git", "status"}, func([]ProjectSecret, time.Time) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if err := v.renderAudit(v.db, &log, auditFilter{action: "disclose", json: true}); err != nil || bytes.Count(log.Bytes(), []byte(`"command":"[redacted]"`)) != 2 {
		t.Fatal("command exposed a credential across rows")
	}
	if _, err := v.db.Exec(`UPDATE events SET command=(SELECT command FROM events WHERE command IS NOT NULL LIMIT 1) WHERE action='disclose' AND command IS NULL`); err != nil {
		t.Fatal(err)
	}
	if err := v.renderAudit(v.db, &log, auditFilter{action: "disclose"}); err == nil {
		t.Fatal("accepted transplanted command ciphertext")
	}
	if _, err := v.db.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	out, err = v.discloseProject(refs, nil, func([]ProjectSecret, time.Time) (bool, error) { return true, nil })
	if err == nil || out != nil {
		t.Fatal("released plaintext despite audit failure")
	}
	if _, err := v.db.Exec(`UPDATE vault SET needs_review=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := v.discloseProject(refs, nil, func([]ProjectSecret, time.Time) (bool, error) { t.Fatal("reviewed inactive vault"); return false, nil }); err == nil {
		t.Fatal("ignored recovery gate")
	}
}
