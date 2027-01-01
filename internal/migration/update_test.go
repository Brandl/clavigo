package migration

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Brandl/clavigo/internal/storage"
)

func TestUpgradeLayouts(t *testing.T) {
	for from := 3; from < storage.Version; from++ {
		t.Run(fmt.Sprint(from), func(t *testing.T) {
			db, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			db.SetMaxOpenConns(1)
			apply := func(start, end int) {
				t.Helper()
				ddl, err := schemaSteps(start, end)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = db.Exec(ddl); err != nil {
					t.Fatal(err)
				}
			}
			apply(0, from)
			if err = VerifySource(db, from); err != nil {
				t.Fatal(err)
			}
			apply(from, storage.Version)
			if err = storage.VerifyLayout(db, storage.Version, storage.Schema); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// LIKE 'sqlite_%' treats the underscore as a wildcard and would hide this
// user-created trigger from the preflight comparison.
func TestUnexpectedSourceTrigger(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ddl, err := schemaSteps(0, 9)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ddl + `CREATE TRIGGER sqlitex AFTER DELETE ON machine_tokens BEGIN DELETE FROM events; END;`); err != nil {
		t.Fatal(err)
	}
	if err = VerifySource(db, 9); err == nil || !strings.Contains(err.Error(), "unexpected database layout") {
		t.Fatal("unexpected trigger not detected", err)
	}
}

func TestServingBlocksMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", path+".missing")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	serving, err := storage.ServiceLock(false)
	if err != nil {
		t.Fatal(err)
	}
	defer serving.Close()
	for _, backup := range []bool{false, true} {
		if dest, err := UpdateSchema(backup); dest != "" || err == nil || !strings.Contains(err.Error(), "stop the broker") {
			t.Fatalf("migration did not stop before key access: %q, %v", dest, err)
		}
	}
}
