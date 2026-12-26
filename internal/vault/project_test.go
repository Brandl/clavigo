package vault

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestProjectReview(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "vault.key"))
	if err := initVault(nil); err != nil {
		t.Fatal(err)
	}
	v, err := openVault()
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
		live, err := openVault()
		if err != nil {
			t.Fatal(err)
		}
		defer live.db.Close()
		out, err := live.discloseProject(refs, func(_ []ProjectSecret, until time.Time) (bool, error) {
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
	// The first value is still valid. A change to the second must roll back
	// the first audit entry as well as preventing both values from escaping.
	out, err := v.discloseProject(refs, func(review []ProjectSecret, _ time.Time) (bool, error) {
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
	if _, err := v.db.Exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	out, err = v.discloseProject(refs, func([]ProjectSecret, time.Time) (bool, error) { return true, nil })
	if err == nil || out != nil {
		t.Fatal("released plaintext despite audit failure")
	}
	if _, err := v.db.Exec(`UPDATE vault SET needs_review=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := v.discloseProject(refs, func([]ProjectSecret, time.Time) (bool, error) { t.Fatal("reviewed inactive vault"); return false, nil }); err == nil {
		t.Fatal("ignored recovery gate")
	}
}
