package vault

import (
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

//go:embed vault.sql
var schema string

const keyCheck = "clavigo/v1/key-check"

type vault struct {
	db  *sql.DB
	box cipher.AEAD
}

func vaultPaths() (string, string, error) {
	db, key := os.Getenv("CLAVIGO_VAULT"), os.Getenv("CLAVIGO_KEY_FILE")
	if !filepath.IsAbs(db) || !filepath.IsAbs(key) || filepath.Clean(db) == filepath.Clean(key) {
		return "", "", errors.New("set CLAVIGO_VAULT and CLAVIGO_KEY_FILE to distinct absolute paths")
	}
	return db, key, nil
}

func privateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must be an owner-only regular file", path)
	}
	return nil
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		os.Remove(path)
	}
	return err
}

func connectDB(path string, box cipher.AEAD) (*vault, error) {
	if err := privateFile(path); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return &vault{db, box}, nil
}

func InitProtected(password []byte) error {
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("invalid master password length")
	}
	return initVault(password)
}

func initVault(password []byte) error {
	path, key, err := vaultPaths()
	if err != nil {
		return err
	}
	material := make([]byte, keySize)
	defer clear(material)
	rand.Read(material)
	box, err := aesBox(material)
	if err != nil {
		return err
	}
	encoded := material
	if password != nil {
		encoded, err = wrapKey(password, material)
		if err != nil {
			return err
		}
	}
	if err = writeNew(path, nil); err != nil {
		return err
	}
	if err = writeNew(key, encoded); err != nil {
		os.Remove(path)
		return err
	}
	v, err := connectDB(path, box)
	if err != nil {
		return err
	}
	defer v.db.Close()
	return v.write(func(tx *sql.Tx) error {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO vault(id,key_check) VALUES(1,?)`, box.Seal(nil, nil, nil, []byte(keyCheck)))
		return err
	})
}

func openVault() (*vault, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return nil, err
	}
	box, err := unlockKey(key, nil)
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
	var version int
	if err := v.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 1 {
		v.db.Close()
		return nil, errors.New("unsupported or unreadable vault schema")
	}
	var check []byte
	err = v.db.QueryRow(`SELECT key_check FROM vault WHERE id=1`).Scan(&check)
	if err == nil {
		_, err = v.box.Open(nil, nil, check, []byte(keyCheck))
	}
	if err != nil {
		v.db.Close()
		return nil, errors.New("cannot unlock database; check the vault and key files")
	}
	return v, nil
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

func event(tx *sql.Tx, action, object, actor string) error {
	_, err := tx.Exec(`INSERT INTO events(action,object,actor) VALUES(?,?,?)`, action, object, actor)
	return err
}
