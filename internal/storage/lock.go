package storage

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Keep an administrative credential change exclusive with serving, even if the
// service uses a different key file for the same database.
func ServiceLock(exclusive bool) (*os.File, error) {
	return LockDatabase(os.Getenv("CLAVIGO_VAULT"), exclusive)
}

func LockDatabase(path string, exclusive bool) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("set CLAVIGO_VAULT to an absolute database path")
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
