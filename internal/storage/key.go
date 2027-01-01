package storage

import (
	"crypto/cipher"
	"errors"

	"github.com/Brandl/clavigo/internal/credential"
)

const KeySize = 32

var KeyEnvelope = credential.Envelope{Domain: "clavigo/v1/argon2id-aes256gcm\x00", Size: KeySize}

func UnlockKey(file string, password []byte) (cipher.AEAD, error) {
	if err := PrivateFile(file); err != nil {
		return nil, err
	}
	data, err := credential.ReadFile(file)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	key, err := UnwrapKey(data, password)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return credential.AES256(key)
}

func UnwrapKey(data, password []byte) ([]byte, error) {
	if !KeyEnvelope.Valid(data) {
		return nil, errors.New("invalid vault key file; expected a password-protected key")
	}
	if password == nil {
		var err error
		password, err = credential.ReadMaster(false)
		if err != nil {
			return nil, err
		}
		defer clear(password)
	}
	key, err := KeyEnvelope.Unwrap(data, password)
	if err != nil {
		return nil, errors.New("cannot unlock vault key: incorrect master password or damaged key file")
	}
	return key, nil
}
