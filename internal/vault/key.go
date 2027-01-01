package vault

import (
	"bytes"
	"crypto/cipher"
	"errors"

	"github.com/Brandl/clavigo/internal/credential"
)

const keySize = 32

var keyEnvelope = credential.Envelope{Domain: "clavigo/v1/argon2id-aes256gcm\x00", Size: keySize}

func unlockKey(file string, password []byte) (cipher.AEAD, error) {
	if err := privateFile(file); err != nil {
		return nil, err
	}
	data, err := credential.ReadFile(file)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	// Legacy schema 9 service access is not scoped execution.
	if password == nil && len(data) == keySize && !bytes.HasPrefix(data, []byte(keyEnvelope.Domain)) {
		return credential.AES256(data)
	}
	key, err := unwrapKey(data, password)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return credential.AES256(key)
}

func unwrapKey(data, password []byte) ([]byte, error) {
	if !keyEnvelope.Valid(data) {
		return nil, errors.New("invalid vault key file")
	}
	if password == nil {
		var err error
		password, err = credential.ReadMaster(false)
		if err != nil {
			return nil, err
		}
		defer clear(password)
	}
	key, err := keyEnvelope.Unwrap(data, password)
	if err != nil {
		return nil, errors.New("cannot unlock vault key: incorrect master password or damaged key file")
	}
	return key, nil
}
