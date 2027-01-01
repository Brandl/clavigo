package vault

import (
	"errors"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/storage"
)

// OwnerKey is available only after unlocking a protected key and checking it
// against this database. Never return the raw bytes to command handlers.
type OwnerKey struct{ material []byte }

func (k OwnerKey) Clear() { clear(k.material) }

func AuthenticateOwner(password []byte) (OwnerKey, error) {
	path, key, err := storage.Paths()
	if err != nil {
		return OwnerKey{}, err
	}
	data, err := credential.ReadPrivate(key)
	if err != nil {
		return OwnerKey{}, err
	}
	defer clear(data)
	if len(password) == 0 {
		return OwnerKey{}, errors.New("supply the master password")
	}
	raw, err := storage.UnwrapKey(data, password)
	if err != nil {
		return OwnerKey{}, err
	}
	box, err := credential.AES256(raw)
	if err == nil {
		var v *vault
		v, err = openDB(path, box)
		if err == nil {
			err = v.db.Close()
		}
	}
	if err != nil {
		clear(raw)
		return OwnerKey{}, err
	}
	return OwnerKey{raw}, nil
}

func (k OwnerKey) Stage(path string, password []byte) error {
	if len(k.material) != storage.KeySize || len(password) < 12 || len(password) > 1024 {
		return errors.New("invalid key or password")
	}
	data, err := storage.KeyEnvelope.Wrap(password, k.material)
	if err != nil {
		return err
	}
	defer clear(data)
	return credential.WriteNew(path, data)
}
