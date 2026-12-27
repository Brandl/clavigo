package credential

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const DisclosureReviewWindow = time.Minute

// A prompt cannot authorize a release. The vault or broker checks the deadline
// again when it consumes the decision, even if the terminal was suspended.
func ConfirmDisclosure(tty io.ReadWriter, until time.Time) (bool, error) {
	if _, err := fmt.Fprint(tty, "The recipient can copy and reuse plaintext after expiry. Type disclose or deny: "); err != nil {
		return false, err
	}
	if f, ok := tty.(*os.File); ok {
		poll := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
		for {
			remaining := time.Until(until)
			if remaining <= 0 {
				return false, errors.New("disclosure review expired; review again")
			}
			n, err := unix.Poll(poll, int(remaining.Milliseconds())+1)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return false, err
			}
			if n != 0 {
				break
			}
		}
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 10)).ReadString('\n')
	if err != nil || line != "disclose\n" && line != "deny\n" {
		return false, errors.New("disclosure cancelled")
	}
	return line == "disclose\n", nil
}

// WriteNew never replaces an existing path, including a symlink.
func WriteNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		os.Remove(path)
	}
	return err
}

// ReadPrivate refuses links, device files and credentials owned by another user.
func ReadPrivate(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("expected an owner-only regular file owned by the current user")
	}
	return Read(f)
}

func ReadFile(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

const MaxSignBytes = 64 << 10

func ReadMessage(r io.Reader) ([]byte, error) {
	return readBounded(r, MaxSignBytes, "message")
}

// Read a complete value before starting a process or publishing a file.
func Read(r io.Reader) ([]byte, error) {
	return readBounded(r, 64<<10, "credential")
}

func readBounded(r io.Reader, limit int64, label string) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(value) == 0 || int64(len(value)) > limit {
		return nil, fmt.Errorf("%s must contain 1 to %d bytes", label, limit)
	}
	return value, nil
}
