// Package storage shares current database and protected-file primitives. It
// has no knowledge of older schemas or upgrade procedures.
package storage

import (
	"crypto/cipher"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const KeyCheck = "clavigo/v1/key-check"

// SigningLabel commits to the exact stored policy, including its deadline.
func SigningLabel(id string, version int, public []byte, policy string) []byte {
	label := fmt.Appendf(nil, "clavigo/v1/ed25519/%s/%d/%x", id, version, public)
	if policy != "" {
		label = append(label, "/tuf/"+policy...)
	}
	return label
}

func Paths() (string, string, error) {
	db, key := os.Getenv("CLAVIGO_VAULT"), os.Getenv("CLAVIGO_KEY_FILE")
	if !filepath.IsAbs(db) || !filepath.IsAbs(key) || filepath.Clean(db) == filepath.Clean(key) {
		return "", "", errors.New("set CLAVIGO_VAULT and CLAVIGO_KEY_FILE to distinct absolute paths")
	}
	return db, key, nil
}

func PrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("%s must be an owner-only regular file", path)
	}
	return nil
}

func Connect(path string) (*sql.DB, error) {
	if err := PrivateFile(path); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_txlock=immediate"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

func VerifyKey(db *sql.DB, box cipher.AEAD) error {
	var check []byte
	err := db.QueryRow(`SELECT key_check FROM vault WHERE id=1`).Scan(&check)
	if err == nil {
		_, err = box.Open(nil, nil, check, []byte(KeyCheck))
	}
	if err != nil {
		return errors.New("cannot unlock database; check the vault and key files")
	}
	return nil
}
