package vault

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/storage"
)

// VACUUM INTO takes a consistent SQLite snapshot, including writes committed
// while a broker is running. The temporary database still holds sealed values.
func (v *vault) backup(dest string) error {
	db, _, err := storage.Paths()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(filepath.Dir(db), ".snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "snapshot.db")
	if _, err = v.db.Exec(`VACUUM INTO ?`, path); err != nil {
		return err
	}
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	copy, err := openDB(path, v.box)
	if err != nil {
		return err
	}
	_, err = copy.db.Exec(storage.ClearAuthority + ";" + storage.ClearSigningKeys + " VACUUM;")
	if err = errors.Join(err, copy.db.Close()); err != nil {
		return err
	}
	data, err := storage.ReadSnapshot(path)
	if err != nil {
		return err
	}
	if len(data)+v.box.Overhead() > storage.SnapshotLimit {
		return errors.New("encrypted snapshot would exceed 128 MiB")
	}
	return credential.WriteNew(dest, v.box.Seal(nil, nil, data, []byte(storage.BackupLabel)))
}

func restoreVault(src string) error {
	db, key, err := storage.Paths()
	if err != nil {
		return err
	}
	box, err := storage.UnlockKey(key, nil)
	if err != nil {
		return err
	}
	sealed, err := storage.ReadSnapshot(src)
	if err != nil {
		return err
	}
	data, err := box.Open(nil, nil, sealed, []byte(storage.BackupLabel))
	if err != nil {
		return errors.New("backup authentication failed")
	}
	dir, err := os.MkdirTemp(filepath.Dir(db), ".restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "restored.db")
	if err = credential.WriteNew(path, data); err != nil {
		return err
	}
	v, err := openDB(path, box)
	if err != nil {
		return err
	}
	err = v.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(storage.ClearAuthority + ";" + storage.ClearSigningKeys); err != nil {
			return err
		}
		return event(tx, "restore", "vault", "operator")
	})
	if err = errors.Join(err, v.db.Close()); err != nil {
		return err
	}
	// Never overwrite a running vault or open the restored one before review.
	return os.Link(path, db)
}

func (v *vault) activate() error {
	return v.write(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE vault SET needs_review=0 WHERE needs_review=1`)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errors.New("vault is already active")
		}
		return event(tx, "activate", "vault", "operator")
	})
}
