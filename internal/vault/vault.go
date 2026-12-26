package vault

import (
	"crypto/aes"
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

func unlockKey(file string) (cipher.AEAD, error) {
	if err := privateFile(file); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("expected a 32-byte vault key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func openDB(path string, box cipher.AEAD) (*vault, error) {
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

func initVault() error {
	path, key, err := vaultPaths()
	if err != nil {
		return err
	}
	if err = writeNew(path, nil); err != nil {
		return err
	}
	material := make([]byte, 32)
	rand.Read(material)
	if err = writeNew(key, material); err != nil {
		os.Remove(path)
		return err
	}
	box, err := unlockKey(key)
	if err != nil {
		return err
	}
	v, err := openDB(path, box)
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
	box, err := unlockKey(key)
	if err != nil {
		return nil, err
	}
	v, err := openDB(path, box)
	if err != nil {
		return nil, err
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
	if _, err = v.db.Exec(accessSchema); err != nil {
		v.db.Close()
		return nil, err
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
