// Package migration owns offline upgrades. Only the update command may import it.
package migration

import (
	"bytes"
	"crypto/cipher"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/storage"
)

//go:embed *.sql
var steps embed.FS

func schemaSteps(from, to int) (string, error) {
	var ddl strings.Builder
	for n := max(3, from+1); n <= to; n++ {
		data, err := steps.ReadFile(fmt.Sprintf("%03d.sql", n))
		if err != nil {
			return "", err
		}
		ddl.Write(data)
		ddl.WriteByte('\n')
	}
	return ddl.String(), nil
}

// VerifySource checks a historical layout without modifying the database.
func VerifySource(db storage.Reader, version int) error {
	if version < 3 || version >= storage.Version {
		return errors.New("unsupported source schema")
	}
	ddl, err := schemaSteps(0, version)
	if err != nil {
		return err
	}
	return storage.VerifyLayout(db, version, ddl)
}

// SchemaPlan does not unlock the vault or create a missing database.
func SchemaPlan() (int, int, error) {
	path, _, err := storage.Paths()
	if err != nil {
		return 0, 0, err
	}
	if err := storage.PrivateFile(path); err != nil {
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
	if version < 3 || version > storage.Version {
		return 0, 0, fmt.Errorf("no supported update from vault schema %d", version)
	}
	return version, storage.Version, nil
}

// Keep a recovery snapshot usable by the original release. Like ordinary
// backups, it must never restore an old session or a spent grant.
func recovery(db *sql.DB, box cipher.AEAD, path string, version int) (string, error) {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".upgrade-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	stage := filepath.Join(dir, "snapshot.db")
	if _, err := db.Exec(`VACUUM INTO ?`, stage); err != nil {
		return "", err
	}
	if err := os.Chmod(stage, 0600); err != nil {
		return "", err
	}
	copy, err := storage.Connect(stage)
	if err != nil {
		return "", err
	}
	reset := storage.ClearAuthority
	if version < 12 {
		reset = storage.ClearPaired
	}
	if version < 6 {
		reset = storage.ClearAccess
	}
	if version == 3 {
		reset = `DELETE FROM sessions; DELETE FROM grants; DELETE FROM api_grants; UPDATE vault SET needs_review=1`
	}
	if version >= 5 {
		reset += ";" + storage.ClearSigningKeys + " VACUUM;"
	}
	_, err = copy.Exec(reset)
	if err == nil {
		err = storage.VerifyKey(copy, box)
	}
	if err == nil {
		err = VerifySource(copy, version)
	}
	if err = errors.Join(err, copy.Close()); err != nil {
		return "", err
	}
	plain, err := storage.ReadSnapshot(stage)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	if len(plain)+box.Overhead() > storage.SnapshotLimit {
		return "", errors.New("upgrade snapshot exceeds 128 MiB")
	}
	dest := fmt.Sprintf("%s.schema%d.backup", path, version)
	if err := credential.WriteNew(dest, box.Seal(nil, nil, plain, []byte(storage.BackupLabel))); err != nil {
		return "", fmt.Errorf("cannot create recovery snapshot; preserve any previous snapshot separately: %w", err)
	}
	sealed, err := storage.ReadSnapshot(dest)
	if err != nil {
		return "", err
	}
	check, err := box.Open(nil, nil, sealed, []byte(storage.BackupLabel))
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

func exclusive(db *sql.DB) error {
	var journal string
	if db.QueryRow(`PRAGMA journal_mode`).Scan(&journal) != nil || !strings.EqualFold(journal, "delete") {
		return errors.New("upgrade requires the standard SQLite rollback journal")
	}
	if _, err := db.Exec(`PRAGMA busy_timeout=0; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT`); err != nil {
		return errors.New("cannot lock vault; stop all users and the broker before updating")
	}
	return nil
}

// UpdateSchema is called only on an explicit update. The single SQLite
// connection retains the exclusive lock across backup and transactional DDL.
func UpdateSchema(backupVault bool) (string, error) {
	path, key, err := storage.Paths()
	if err != nil {
		return "", err
	}
	lock, err := storage.ServiceLock(true)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	box, err := storage.UnlockKey(key, nil)
	if err != nil {
		return "", err
	}
	db, err := storage.Connect(path)
	if err != nil {
		return "", err
	}
	defer db.Close()
	if err := exclusive(db); err != nil {
		return "", err
	}
	if err := storage.VerifyKey(db, box); err != nil {
		return "", err
	}
	var from int
	if db.QueryRow(`PRAGMA user_version`).Scan(&from) != nil || from < 3 || from >= storage.Version {
		return "", errors.New("unsupported or changed source schema")
	}
	if err := VerifySource(db, from); err != nil {
		return "", err
	}
	var backup string
	if backupVault {
		backup, err = recovery(db, box, path, from)
		if err != nil {
			return "", err
		}
	}
	ddl, err := schemaSteps(from, storage.Version)
	if err != nil {
		return backup, err
	}
	tx, err := db.Begin()
	if err != nil {
		return backup, err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(ddl); err != nil {
		return backup, err
	}
	if err = storage.VerifyLayout(tx, storage.Version, storage.Schema); err != nil {
		return backup, err
	}
	// Require a strictly increasing audit sequence. SQLite otherwise selects a
	// random unused rowid on overflow, placing the update in past history.
	if _, err = tx.Exec(`INSERT INTO events(seq,action,object,actor) SELECT coalesce(max(seq),0)+1,'update',?,'operator' FROM events`, fmt.Sprintf("schema-%d", storage.Version)); err != nil {
		return backup, fmt.Errorf("cannot append migration audit: %w", err)
	}
	return backup, tx.Commit()
}
