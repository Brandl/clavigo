package credential

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const DisclosureReviewWindow = time.Minute

// A prompt cannot authorize a release. The vault or broker checks the deadline
// again when it consumes the decision, even if the terminal was suspended.
func ConfirmDisclosure(tty io.ReadWriter, until time.Time) (bool, error) {
	if _, err := fmt.Fprint(tty, "Borrow once: the recipient can copy and reuse plaintext after expiry. Type disclose or deny: "); err != nil {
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

func ReadFile(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Read a complete value before starting a process or publishing a file.
func Read(r io.Reader) ([]byte, error) {
	const limit = 64 << 10
	value, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(value) == 0 || len(value) > limit {
		return nil, errors.New("credential must contain 1 to 65536 bytes")
	}
	return value, nil
}
