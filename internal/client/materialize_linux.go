package client

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func Materialize(socket, name, target string) error {
	dir, leaf := filepath.Split(target)
	if !filepath.IsAbs(target) || leaf == "" || leaf == "." || leaf == ".." {
		return errors.New("expected an absolute output file path")
	}
	// Pin the directory before waiting for approval. A path swap must not
	// redirect the write to a different filesystem.
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return err
	}
	if fs.Type != unix.TMPFS_MAGIC {
		return errors.New("output directory must be on tmpfs")
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
		if err == nil {
			return os.ErrExist
		}
		return err
	}
	// The unnamed inode disappears on failure. Linkat publishes the complete
	// value only if nobody created the destination during approval.
	tmp, err := unix.Openat(fd, ".", unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(tmp), "temporary credential")
	defer file.Close()
	value, err := borrow(socket, name, "Supply a credential file", nil)
	if err != nil {
		return err
	}
	if _, err := file.Write(value); err != nil {
		return err
	}
	return unix.Linkat(int(file.Fd()), "", fd, leaf, unix.AT_EMPTY_PATH)
}
