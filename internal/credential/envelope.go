package credential

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/argon2"
)

// Envelope descriptions come from the program, never from input files. Domain
// separates password uses. Keep the existing vault key format byte-compatible.
type Envelope struct {
	Domain string
	Size   int
}

const saltSize = 16

func AES256(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("expected a 256-bit key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func wrappingBox(password, header []byte) (cipher.AEAD, error) {
	kek := argon2.IDKey(password, header, 3, 64*1024, 4, 32)
	defer clear(kek)
	return AES256(kek)
}

func (e Envelope) Valid(data []byte) bool {
	return e.Domain != "" && e.Size > 0 && len(data) == len(e.Domain)+saltSize+e.Size+12+16 && bytes.HasPrefix(data, []byte(e.Domain))
}

func (e Envelope) Wrap(password, key []byte) ([]byte, error) {
	if len(password) < 12 || len(password) > 1024 || e.Domain == "" || e.Size <= 0 || len(key) != e.Size {
		return nil, errors.New("invalid password or key material")
	}
	header := make([]byte, len(e.Domain)+saltSize)
	copy(header, e.Domain)
	rand.Read(header[len(e.Domain):])
	box, err := wrappingBox(password, header)
	if err != nil {
		return nil, err
	}
	return box.Seal(header, nil, key, header), nil
}

func (e Envelope) Unwrap(data, password []byte) ([]byte, error) {
	if !e.Valid(data) || len(password) < 12 || len(password) > 1024 {
		return nil, errors.New("invalid protected key or password")
	}
	n := len(e.Domain) + saltSize
	box, err := wrappingBox(password, data[:n])
	if err != nil {
		return nil, err
	}
	return box.Open(nil, nil, data[n:], data[:n])
}
