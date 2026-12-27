package release

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
	"golang.org/x/sys/unix"
)

// Keep the verified public state outside the vault. Each go-tuf Persist call
// must survive even if the next role fails to download. Keep the root chain so
// a cached leaf cannot become an independent trust anchor after a restart.
type trustStore struct {
	dir   *os.File
	Roots [][]byte          `json:"roots"`
	Roles map[string][]byte `json:"roles"`
}

const stateLimit = 32 << 20

func openTrust(path string, anchor []byte) (*trustStore, error) {
	trusted, err := trustedmetadata.New(anchor)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected absolute update state directory")
	}
	if err = os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	success := false
	defer func() {
		if !success {
			dir.Close()
		}
	}()
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("update state requires a private user-owned directory")
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, errors.New("cannot lock update state; stop other updates")
	}
	store := &trustStore{dir: dir}
	stateFD, err := unix.Openat(fd, "trusted.state", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		store.Roots = [][]byte{anchor}
		store.Roles = make(map[string][]byte)
	} else {
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(stateFD), "trusted.state")
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > stateLimit {
			return nil, errors.New("invalid update state file")
		}
		data, err := io.ReadAll(io.LimitReader(file, stateLimit+1))
		// Detect damage before the library can treat corrupted local roles as
		// absent. The account itself is trusted, not defended by this checksum.
		if err != nil || len(data) > stateLimit || len(data) < sha256.Size {
			return nil, errors.New("incomplete update state")
		}
		body := data[:len(data)-sha256.Size]
		sum := sha256.Sum256(body)
		if !bytes.Equal(sum[:], data[len(body):]) || json.Unmarshal(body, store) != nil || len(store.Roots) == 0 || store.Roles == nil || !bytes.Equal(store.Roots[0], anchor) {
			return nil, errors.New("invalid update state or different embedded root")
		}
		for _, next := range store.Roots[1:] {
			if _, err = trusted.UpdateRoot(next); err != nil {
				return nil, err
			}
		}
	}
	success = true
	return store, nil
}

func (s *trustStore) Load(_ context.Context, role string) ([]byte, error) {
	if role == metadata.ROOT {
		return s.Roots[len(s.Roots)-1], nil
	}
	data, ok := s.Roles[role]
	if !ok {
		return nil, os.ErrNotExist
	}
	if len(data) == 0 {
		return nil, errors.New("empty cached metadata")
	}
	return data, nil
}

func (s *trustStore) Persist(_ context.Context, role string, data []byte) error {
	if old, err := s.Load(context.Background(), role); err == nil && bytes.Equal(old, data) {
		return nil
	}
	switch role {
	case metadata.ROOT:
		s.Roots = append(s.Roots, data)
	case metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS:
		s.Roles[role] = data
	default:
		return errors.New("unexpected update metadata role")
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw)+sha256.Size > stateLimit {
		return errors.New("cannot encode bounded update state")
	}
	tmp, err := os.CreateTemp(s.dir.Name(), ".trust-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	sum := sha256.Sum256(raw)
	_, err = tmp.Write(append(raw, sum[:]...))
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(s.dir.Name(), "trusted.state")); err != nil {
		return err
	}
	return s.dir.Sync()
}
