package vault

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/credential"
)

const backupLabel = "clavigo/v1/backup"
const snapshotLimit = 128 << 20

const clearLegacyAuthority = `DELETE FROM sessions; DELETE FROM grants; DELETE FROM api_grants; DELETE FROM machines; UPDATE vault SET needs_review=1`
const clearAuthority = `DELETE FROM pairings; ` + clearLegacyAuthority

// Recovery never restores signing authority. Keep public history, but discard
// sealed seeds and revoke even versions that were active at snapshot time.
// Repeat on restore for snapshots made before seed removal was introduced.
const clearSigningKeys = `
UPDATE versions SET ciphertext=x'' WHERE (secret,version) IN (SELECT secret,version FROM managed_keys);
UPDATE managed_keys SET state='revoked' WHERE state!='revoked';`

// VACUUM INTO takes a consistent SQLite snapshot, including writes committed
// while a broker is running. The temporary database still holds sealed values.
func (v *vault) backup(dest string) error {
	db, _, err := vaultPaths()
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
	_, err = copy.db.Exec(clearAuthority + ";" + clearSigningKeys + " VACUUM;")
	if err = errors.Join(err, copy.db.Close()); err != nil {
		return err
	}
	data, err := readSnapshot(path)
	if err != nil {
		return err
	}
	if len(data)+v.box.Overhead() > snapshotLimit {
		return errors.New("encrypted snapshot would exceed 128 MiB")
	}
	return credential.WriteNew(dest, v.box.Seal(nil, nil, data, []byte(backupLabel)))
}

func readSnapshot(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > snapshotLimit {
		return nil, errors.New("expected a regular snapshot no larger than 128 MiB")
	}
	return os.ReadFile(path)
}

func restoreVault(src string) error {
	db, key, err := vaultPaths()
	if err != nil {
		return err
	}
	box, err := unlockKey(key, nil)
	if err != nil {
		return err
	}
	sealed, err := readSnapshot(src)
	if err != nil {
		return err
	}
	data, err := box.Open(nil, nil, sealed, []byte(backupLabel))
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
		if _, err := tx.Exec(clearAuthority + ";" + clearSigningKeys); err != nil {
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
		// A previous build may already have upgraded a legacy restore to the
		// current schema without removing its signing authority.
		var unsafe bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM managed_keys LEFT JOIN versions USING(secret,version)
 WHERE state!='revoked' OR ciphertext IS NULL OR length(ciphertext)!=0)`).Scan(&unsafe); err != nil {
			return err
		}
		if unsafe {
			return errors.New("restored signing authority remains; leave this vault inactive and repeat recovery from the original backup with the current upgrade procedure")
		}
		return event(tx, "activate", "vault", "operator")
	})
}
