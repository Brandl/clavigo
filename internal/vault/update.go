package vault

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
)

// SchemaPlan does not unlock the vault or create a missing database.
func SchemaPlan() (int, int, error) {
	path, _, err := vaultPaths()
	if err != nil {
		return 0, 0, err
	}
	if err := privateFile(path); err != nil {
		return 0, 0, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return 0, 0, err
	}
	if version < 3 || version > currentSchema {
		return 0, 0, fmt.Errorf("no supported update from vault schema %d", version)
	}
	return version, currentSchema, nil
}

// Reject databases that merely claim to be the requested schema. SQLite
// stores the original CREATE statements, including insignificant spacing.
func verifyLayout(db reader, version int) error {
	reference, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer reference.Close()
	ddl := schemaSteps(0, version)
	if _, err := reference.Exec(ddl); err != nil {
		return err
	}
	definitions := func(source reader) (string, error) {
		var text string
		err := source.QueryRow(`SELECT json_group_array(sql ORDER BY type,name) FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'`).Scan(&text)
		return text, err
	}
	expected, err := definitions(reference)
	if err != nil {
		return err
	}
	actual, err := definitions(db)
	if err != nil || expected != actual {
		return errors.New("unexpected database layout; update refused")
	}
	var n int
	var result string
	if db.QueryRow(`PRAGMA user_version`).Scan(&n) != nil || n != version || db.QueryRow(`PRAGMA integrity_check`).Scan(&result) != nil || result != "ok" || db.QueryRow(`SELECT count(*) FROM pragma_foreign_key_check`).Scan(&n) != nil || n != 0 {
		return errors.New("vault integrity verification failed")
	}
	return nil
}

// Keep a recovery snapshot usable by the original release. Like ordinary
// backups, it must never restore an old session or a spent grant.
func (v *vault) recovery(path string, version int) (string, error) {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".upgrade-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	stage := filepath.Join(dir, "snapshot.db")
	if _, err := v.db.Exec(`VACUUM INTO ?`, stage); err != nil {
		return "", err
	}
	if err := os.Chmod(stage, 0600); err != nil {
		return "", err
	}
	copy, err := connectDB(stage, v.box)
	if err != nil {
		return "", err
	}
	reset := clearAuthority
	if version < 6 {
		reset = clearLegacyAuthority
	}
	if version == 3 {
		reset = `DELETE FROM sessions; DELETE FROM grants; DELETE FROM api_grants; UPDATE vault SET needs_review=1`
	}
	if version >= 5 {
		reset += ";" + clearSigningKeys + " VACUUM;"
	}
	_, err = copy.db.Exec(reset)
	if err == nil {
		err = copy.verifyKey()
	}
	if err == nil {
		err = verifyLayout(copy.db, version)
	}
	if err = errors.Join(err, copy.db.Close()); err != nil {
		return "", err
	}
	plain, err := readSnapshot(stage)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	if len(plain)+v.box.Overhead() > snapshotLimit {
		return "", errors.New("upgrade snapshot exceeds 128 MiB")
	}
	dest := fmt.Sprintf("%s.schema%d.backup", path, version)
	if err := credential.WriteNew(dest, v.box.Seal(nil, nil, plain, []byte(backupLabel))); err != nil {
		return "", fmt.Errorf("cannot create recovery snapshot; preserve any previous snapshot separately: %w", err)
	}
	sealed, err := readSnapshot(dest)
	if err != nil {
		return "", err
	}
	check, err := v.box.Open(nil, nil, sealed, []byte(backupLabel))
	defer clear(check)
	if err != nil || !bytes.Equal(plain, check) {
		return "", errors.New("cannot verify upgrade snapshot")
	}
	parent, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer parent.Close()
	if err := parent.Sync(); err != nil {
		return "", err
	}
	return dest, nil
}

// UpdateSchema is called only on an explicit update. The single SQLite
// connection retains the exclusive lock across backup and transactional DDL.
func UpdateSchema() (string, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return "", err
	}
	box, err := unlockKey(key, nil)
	if err != nil {
		return "", err
	}
	v, err := connectDB(path, box)
	if err != nil {
		return "", err
	}
	defer v.db.Close()
	var journal string
	if v.db.QueryRow(`PRAGMA journal_mode`).Scan(&journal) != nil || !strings.EqualFold(journal, "delete") {
		return "", errors.New("upgrade requires the standard SQLite rollback journal")
	}
	if _, err := v.db.Exec(`PRAGMA busy_timeout=0; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT`); err != nil {
		return "", errors.New("cannot lock vault; stop all users and the broker before updating")
	}
	if err := v.verifyKey(); err != nil {
		return "", err
	}
	var from int
	if v.db.QueryRow(`PRAGMA user_version`).Scan(&from) != nil || from < 3 || from >= currentSchema {
		return "", errors.New("unsupported or changed source schema")
	}
	if err := verifyLayout(v.db, from); err != nil {
		return "", err
	}
	// We cannot import a live machine's bearer from an old service environment.
	// Never silently disconnect it or transfer its permissions to a new key.
	if from >= 4 && from < 6 {
		var active bool
		if err := v.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM machines WHERE revoked=0)`).Scan(&active); err != nil {
			return "", err
		}
		if active {
			return "", errors.New("revoke enrolled machines with the original binary before updating; pair fresh names and review permissions afterward")
		}
	}
	backup, err := v.recovery(path, from)
	if err != nil {
		return "", err
	}
	err = v.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(schemaSteps(from, currentSchema)); err != nil {
			return err
		}
		// Early schema 5 and 6 restores kept sealed signing keys. Sanitize the
		// restored database itself, not just its upgrade snapshot. Live keys stay put.
		var restored bool
		if err := tx.QueryRow(`SELECT needs_review FROM vault WHERE id=1`).Scan(&restored); err != nil {
			return err
		}
		if restored {
			if _, err := tx.Exec(clearSigningKeys); err != nil {
				return err
			}
		}
		if err := verifyLayout(tx, currentSchema); err != nil {
			return err
		}
		return event(tx, "update", fmt.Sprintf("schema-%d", currentSchema), "operator")
	})
	return backup, err
}
