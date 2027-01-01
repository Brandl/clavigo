package vault

import (
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Brandl/clavigo/internal/credential"
	"golang.org/x/sys/unix"
)

// Keep an administrative credential change exclusive with serving, even if the
// service uses a different key file for the same database.
func ServiceLock(exclusive bool) (*os.File, error) {
	path, _, err := vaultPaths()
	if err != nil {
		return nil, err
	}
	// Darwin's flock conflicts with SQLite's fcntl locks on the same inode.
	// Keep the sidecar in place: unlinking it would split concurrent lockers.
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, errors.New("expected a regular vault file without hard links")
	}
	f, err := os.OpenFile(path+".service.lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 0 || info.Sys().(*syscall.Stat_t).Nlink != 1 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, errors.New("expected a private, empty service lock file")
	}
	mode := unix.LOCK_SH
	if exclusive {
		mode = unix.LOCK_EX
	}
	if err = unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("vault busy; stop the broker before changing credentials")
	}
	return f, nil
}

// OwnerKey is available only after unlocking a protected key and checking it
// against this database. Never return the raw bytes to command handlers.
type OwnerKey struct{ material []byte }

func (k OwnerKey) Clear() { clear(k.material) }

func AuthenticateOwner(password []byte) (OwnerKey, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return OwnerKey{}, err
	}
	data, err := credential.ReadPrivate(key)
	if err != nil {
		return OwnerKey{}, err
	}
	defer clear(data)
	if len(data) == keySize || len(password) == 0 {
		return OwnerKey{}, errors.New("supply the password-protected key, not an unattended key")
	}
	raw, err := unwrapKey(data, password)
	if err != nil {
		return OwnerKey{}, err
	}
	return verifiedKey(path, raw)
}

// LegacyOwnerKey is confined to the explicit, offline update command. It
// never replaces the service key or mutates database contents.
func LegacyOwnerKey() (OwnerKey, error) {
	path, key, err := vaultPaths()
	if err != nil {
		return OwnerKey{}, err
	}
	raw, err := credential.ReadPrivate(key)
	if err != nil {
		return OwnerKey{}, err
	}
	if len(raw) != keySize {
		clear(raw)
		return OwnerKey{}, errors.New("expected an existing unwrapped service key")
	}
	return verifiedKey(path, raw)
}

func verifiedKey(path string, raw []byte) (OwnerKey, error) {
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
	if len(k.material) != keySize || len(password) < 12 || len(password) > 1024 {
		return errors.New("invalid key or password")
	}
	data, err := keyEnvelope.Wrap(password, k.material)
	if err != nil {
		return err
	}
	defer clear(data)
	return credential.WriteNew(path, data)
}

func (k OwnerKey) Unattended(enable bool, path string) error {
	if len(k.material) != keySize || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("expected an absolute key file path")
	}
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("use a private directory owned by the current user")
	}
	if enable {
		return credential.WriteNew(path, k.material)
	}
	data, err := credential.ReadPrivate(path)
	if err != nil {
		return err
	}
	defer clear(data)
	if subtle.ConstantTimeCompare(k.material, data) != 1 {
		return errors.New("not the unattended key for this vault; nothing removed")
	}
	return os.Remove(path)
}
