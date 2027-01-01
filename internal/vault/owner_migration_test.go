package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerRegistrationBoundary(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "service.key")
	t.Setenv("CLAVIGO_KEY_FILE", key)
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	if err := initVault(nil); err != nil {
		t.Fatal(err)
	}
	b, err := OwnerRegistration()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if b.box != nil {
		t.Fatal("migration retained the vault cipher")
	}
	reject := func() {
		t.Helper()
		if other, err := OwnerRegistration(); err == nil {
			other.Close()
			t.Fatal("accepted invalid migration source")
		}
	}
	original, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original)
	if err = os.WriteFile(key, make([]byte, keySize), 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err = os.WriteFile(key, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = b.db.Exec(`UPDATE vault SET needs_review=1`); err != nil {
		t.Fatal(err)
	}
	reject()
	if _, err = b.db.Exec(`UPDATE vault SET needs_review=0; CREATE TABLE extra(id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	reject()
}
