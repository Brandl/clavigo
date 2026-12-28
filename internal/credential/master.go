package credential

import (
	"bufio"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/term"
)

// ReadMaster keeps the password separate from stdin: secrets set may be
// reading a different, byte-exact value there. Never take passwords in argv.
func ReadMaster(confirm bool) ([]byte, error) {
	if raw, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
		fd, err := strconv.Atoi(raw)
		if err != nil || fd < 3 {
			return nil, errors.New("CLAVIGO_PASSWORD_FD must name an inherited descriptor >= 3")
		}
		f := os.NewFile(uintptr(fd), "master password")
		if f == nil {
			return nil, errors.New("invalid master password descriptor")
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 1026), 1026)
		if !scanner.Scan() {
			return nil, errors.New("cannot read master password from descriptor")
		}
		return validMaster(scanner.Bytes())
	}
	return readTerminal("Master password: ", confirm)
}

func NewPassword() ([]byte, error) { return readTerminal("New master password: ", true) }

func readTerminal(prompt string, confirm bool) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("master password requires a terminal or CLAVIGO_PASSWORD_FD")
	}
	defer tty.Close()
	read := func(prompt string) ([]byte, error) {
		fmt.Fprint(tty, prompt)
		p, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		return p, err
	}
	p, err := read(prompt)
	if err != nil {
		return nil, err
	}
	if confirm {
		second, err := read("Confirm master password: ")
		defer clear(second)
		if err != nil || subtle.ConstantTimeCompare(p, second) != 1 {
			clear(p)
			return nil, errors.New("master passwords do not match")
		}
	}
	return validMaster(p)
}

func validMaster(p []byte) ([]byte, error) {
	if len(p) < 12 || len(p) > 1024 {
		clear(p)
		return nil, errors.New("use a master password of 12 to 1024 bytes")
	}
	return p, nil
}
