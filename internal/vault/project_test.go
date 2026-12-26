package vault

import (
	"path/filepath"
	"testing"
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
	// The first value is still valid. A change to the second must roll back
	// the first audit entry as well as preventing both values from escaping.
	out, err := v.discloseProject(refs, func(review []ProjectSecret) error {
		if len(review) != 2 || review[1].Version != 1 {
			t.Fatal("wrong review")
		}
		if err := v.put(refs["B"], fields{"value": []byte("replacement")}, nil, 0); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if err == nil || out != nil {
		t.Fatal("followed rotation during review")
	}
	var count int
	if err := v.db.QueryRow(`SELECT count(*) FROM events WHERE action='disclose'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("partial disclosure audit")
	}
	if _, err := v.db.Exec(`UPDATE vault SET needs_review=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := v.discloseProject(refs, func([]ProjectSecret) error { t.Fatal("reviewed inactive vault"); return nil }); err == nil {
		t.Fatal("ignored recovery gate")
	}
}
