package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
)

func readSecret(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return credential(f)
}

// Read a complete value before starting a process or publishing a file.
func credential(r io.Reader) ([]byte, error) {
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

func borrow(socket, name, reason string) ([]byte, error) {
	var value []byte
	err := exchange(socket, "/disclosures/"+name, "/collect/", reason, func(body io.Reader) error {
		var err error
		value, err = credential(body)
		return err
	})
	return value, err
}

var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func runWithSecret(socket, spec string, args []string) error {
	name, variable, _ := strings.Cut(spec, ":")
	if !resourceName.MatchString(name) || !variableName.MatchString(variable) || strings.HasPrefix(variable, "CLAVIGO_") {
		return errors.New("expected NAME:VARIABLE with a non-Clavigo environment variable")
	}
	binary, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	value, err := borrow(socket, name, "Supply process environment variable "+variable)
	if err != nil {
		return err
	}
	if bytes.IndexByte(value, 0) >= 0 {
		return errors.New("environment variables cannot contain NUL; use materialize")
	}
	env := os.Environ()
	keep := env[:0]
	for _, entry := range env {
		if !strings.HasPrefix(entry, "CLAVIGO_") && !strings.HasPrefix(entry, variable+"=") {
			keep = append(keep, entry)
		}
	}
	// Replace the wrapper so a container's PID 1 receives signals directly.
	return syscall.Exec(binary, args, append(keep, variable+"="+string(value)))
}
