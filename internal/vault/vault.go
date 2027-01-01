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

	"github.com/Brandl/clavigo/internal/credential"
	"modernc.org/sqlite"
)

//go:embed vault.sql
var baseline string

//go:embed 004.sql
var migration4 string

//go:embed 005.sql
var migration5 string

//go:embed 006.sql
var migration6 string

//go:embed 007.sql
var migration7 string

//go:embed 008.sql
var migration8 string

//go:embed 009.sql
var migration9 string

//go:embed 010.sql
var migration10 string

//go:embed 011.sql
var migration11 string

const currentSchema = 11

func schemaSteps(from, to int) string {
	var ddl string
	if from < 3 && to >= 3 {
		ddl += baseline
	}
	if from < 4 && to >= 4 {
		ddl += migration4
	}
	if from < 5 && to >= 5 {
		ddl += migration5
	}
	if from < 6 && to >= 6 {
		ddl += migration6
	}
	if from < 7 && to >= 7 {
		ddl += migration7
	}
	if from < 8 && to >= 8 {
		ddl += migration8
	}
	if from < 9 && to >= 9 {
		ddl += migration9
	}
	if from < 10 && to >= 10 {
		ddl += migration10
	}
	if from < 11 && to >= 11 {
		ddl += migration11
	}
	return ddl
}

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
	path, key, err := vaultPaths()
	if err != nil {
		return err
	}
	material := make([]byte, keySize)
	defer clear(material)
	rand.Read(material)
	box, err := credential.AES256(material)
	if err != nil {
		return err
	}
	encoded, err := keyEnvelope.Wrap(password, material)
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
		if _, err := tx.Exec(schemaSteps(0, currentSchema)); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO vault(id,key_check) VALUES(1,?)`, box.Seal(nil, nil, nil, []byte(keyCheck)))
		if err != nil {
			return err
		}
		return event(tx, "owner", "initial", "operator")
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
	if err = v.checkSchema(); err == nil {
		err = v.verifyKey()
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

func (v *vault) verifyKey() error {
	var check []byte
	err := v.db.QueryRow(`SELECT key_check FROM vault WHERE id=1`).Scan(&check)
	if err == nil {
		_, err = v.box.Open(nil, nil, check, []byte(keyCheck))
	}
	if err != nil {
		return errors.New("cannot unlock database; check the vault and key files")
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
