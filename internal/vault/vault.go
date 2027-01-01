package vault

import (
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"

	"github.com/Brandl/clavigo/internal/storage"

	"github.com/Brandl/clavigo/internal/credential"
	"modernc.org/sqlite"
)

const currentSchema = storage.Version

func connectDB(path string, box cipher.AEAD) (*vault, error) {
	db, err := storage.Connect(path)
	if err != nil {
		return nil, err
	}
	return &vault{db, box}, nil
}

type vault struct {
	db  *sql.DB
	box cipher.AEAD
}

func InitProtected(password []byte) error {
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("invalid master password length")
	}
	path, key, err := storage.Paths()
	if err != nil {
		return err
	}
	material := make([]byte, storage.KeySize)
	defer clear(material)
	rand.Read(material)
	box, err := credential.AES256(material)
	if err != nil {
		return err
	}
	encoded, err := storage.KeyEnvelope.Wrap(password, material)
	if err != nil {
		return err
	}
	if err = credential.WriteNew(path, nil); err != nil {
		return err
	}
	if err = credential.WriteNew(key, encoded); err != nil {
		os.Remove(path)
		return err
	}
	v, err := connectDB(path, box)
	if err != nil {
		return err
	}
	defer v.db.Close()
	return v.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(storage.Schema); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO vault(id,key_check) VALUES(1,?)`, box.Seal(nil, nil, nil, []byte(storage.KeyCheck)))
		if err != nil {
			return err
		}
		return event(tx, "owner", "initial", "operator")
	})
}

func openVault() (*vault, error) {
	path, key, err := storage.Paths()
	if err != nil {
		return nil, err
	}
	box, err := storage.UnlockKey(key, nil)
	if err != nil {
		return nil, err
	}
	return openDB(path, box)
}

// Only initialization creates tables. Opening a live vault or a snapshot
// must not silently upgrade an incompatible database.
func openDB(path string, box cipher.AEAD) (*vault, error) {
	v, err := connectDB(path, box)
	if err != nil {
		return nil, err
	}
	if err = v.checkSchema(); err == nil {
		err = storage.VerifyKey(v.db, v.box)
	}
	if err != nil {
		v.db.Close()
		return nil, err
	}
	return v, nil
}

func (v *vault) checkSchema() error {
	var version int
	if err := v.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != currentSchema {
		var dbErr *sqlite.Error
		if errors.As(err, &dbErr) && (dbErr.Code()&255 == 5 || dbErr.Code()&255 == 6) {
			return errors.New("vault database busy; check for another process holding a lock")
		}
		return errors.New("unsupported or unreadable vault schema")
	}
	return nil
}

// BEGIN IMMEDIATE serializes the authorization check and its effects across
// processes. Never hold the transaction while waiting for a user or provider.
func (v *vault) write(fn func(*sql.Tx) error) error {
	tx, err := v.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
