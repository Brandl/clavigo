package vault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Brandl/clavigo/internal/storage"
)

func TestServiceLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", path+".key")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	lock := func(exclusive, want bool) *os.File {
		t.Helper()
		f, err := storage.ServiceLock(exclusive)
		if (err == nil) != want {
			t.Fatalf("exclusive=%t want success=%t: %v", exclusive, want, err)
		}
		if f != nil {
			t.Cleanup(func() { f.Close() })
		}
		return f
	}
	a, b := lock(false, true), lock(false, true)
	db, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := a.Stat()
	if err != nil || os.SameFile(info, db) {
		t.Fatal("service lock must not share SQLite's inode")
	}
	lock(true, false)
	a.Close()
	lock(true, false)
	b.Close()
	admin := lock(true, true)
	lock(false, false)
	lock(true, false)
	admin.Close()
	if err := os.Link(path, path+".alias"); err != nil {
		t.Fatal(err)
	}
	lock(false, false)
	if err := os.Remove(path + ".alias"); err != nil {
		t.Fatal(err)
	}
	sidecar := path + ".service.lock"
	if err := os.Remove(sidecar); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, sidecar); err != nil {
		t.Fatal(err)
	}
	lock(true, false)
}
