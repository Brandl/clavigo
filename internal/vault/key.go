package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"github.com/Brandl/clavigo/internal/credential"
	"golang.org/x/crypto/argon2"
)

// v1 fixes the Argon2id parameters and the envelope layout. Never accept KDF
// costs from a file. GCM prepends its own random nonce to the sealed data.
const keyFormat = "clavigo/v1/argon2id-aes256gcm\x00"
const saltSize = 16
const keySize = 32

func aesBox(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func wrappingBox(password, header []byte) (cipher.AEAD, error) {
	// The salt includes the format label and 128 random bits. The login
	// verifier uses an independent salt and is never key material.
	kek := argon2.IDKey(password, header, 3, 64*1024, 4, keySize)
	defer clear(kek)
	return aesBox(kek)
}

func wrapKey(password, key []byte) ([]byte, error) {
	header := make([]byte, len(keyFormat)+saltSize)
	copy(header, keyFormat)
	rand.Read(header[len(keyFormat):])
	box, err := wrappingBox(password, header)
	if err != nil {
		return nil, err
	}
	return box.Seal(header, nil, key, header), nil
}

func unlockKey(file string, password []byte) (cipher.AEAD, error) {
	if err := privateFile(file); err != nil {
		return nil, err
	}
	data, err := credential.ReadFile(file)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	// Explicitly managed installations may supply an external raw key.
	if password == nil && len(data) == keySize && !bytes.HasPrefix(data, []byte(keyFormat)) {
		return aesBox(data)
	}
	key, err := unwrapKey(data, password)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return aesBox(key)
}

func unwrapKey(data, password []byte) ([]byte, error) {
	const headerSize = len(keyFormat) + saltSize
	if len(data) != headerSize+keySize+12+16 || !bytes.HasPrefix(data, []byte(keyFormat)) {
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
	box, err := wrappingBox(password, data[:headerSize])
	if err != nil {
		return nil, err
	}
	key, err := box.Open(nil, nil, data[headerSize:], data[:headerSize])
	if err != nil {
		return nil, errors.New("cannot unlock vault key: incorrect master password or damaged key file")
	}
	return key, nil
}
