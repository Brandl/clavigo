package vault

import (
	"errors"

	"github.com/Brandl/clavigo/internal/credential"
)

// Only the explicit offline updater may use these entry points. Keep the
// original database connection across validation and owner registration.
func legacySource() (*vault, OwnerKey, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return nil, OwnerKey{}, err
	}
	raw, err := credential.ReadPrivate(key)
	if err != nil {
		return nil, OwnerKey{}, err
	}
	if len(raw) != keySize {
		clear(raw)
		return nil, OwnerKey{}, errors.New("expected an existing unwrapped service key")
	}
	box, err := credential.AES256(raw)
	if err != nil {
		clear(raw)
		return nil, OwnerKey{}, err
	}
	v, err := connectDB(path, box)
	if err != nil {
		clear(raw)
		return nil, OwnerKey{}, err
	}
	if err = verifyLayout(v.db, 9); err == nil {
		err = v.verifyKey()
	}
	v.box = nil
	if err != nil {
		v.db.Close()
		clear(raw)
		return nil, OwnerKey{}, err
	}
	return v, OwnerKey{raw}, nil
}

// LegacyOwnerKey is for rewrapping a verified service key, not serving it.
func LegacyOwnerKey() (OwnerKey, error) {
	v, k, err := legacySource()
	if err != nil {
		return OwnerKey{}, err
	}
	if err = v.db.Close(); err != nil {
		k.Clear()
		return OwnerKey{}, err
	}
	return k, nil
}

// OwnerRegistration drops the key before the one-route migration listener
// starts. Registration needs enrollment and audit rows, never secret values.
func OwnerRegistration() (*Binding, error) {
	v, k, err := legacySource()
	if err != nil {
		return nil, err
	}
	k.Clear()
	return serviceBinding(v)
}
