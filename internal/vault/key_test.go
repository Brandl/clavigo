package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Brandl/clavigo/internal/storage"
)

func TestRejectUnwrappedKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "owner.key"))
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	owner, err := AuthenticateOwner(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Clear()
	// Use the real matching bytes, not a random key that would already fail
	// the database key check. Neither host nor broker may accept this file.
	raw := filepath.Join(dir, "raw")
	if err = os.WriteFile(raw, owner.material, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAVIGO_KEY_FILE", raw)
	for _, password := range [][]byte{nil, fixturePassword} {
		if _, err := storage.UnlockKey(raw, password); err == nil || !strings.Contains(err.Error(), "password-protected") {
			t.Fatal("expected format refusal", err)
		}
	}
	if service, err := OpenService(); err == nil {
		service.Close()
		t.Fatal("broker accepted an unwrapped key")
	}
	if _, err := AuthenticateOwner(fixturePassword); err == nil {
		t.Fatal("owner accepted an unwrapped key")
	}
}
