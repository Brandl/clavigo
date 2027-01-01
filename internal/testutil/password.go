// Package testutil supplies disposable credentials to in-process CLI tests.
package testutil

import (
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

const Password = "disposable bakery passphrase"

// Prompt supplies exactly one password read. ReadMaster takes ownership of
// the read descriptor, just as it would for a pipe inherited by the CLI.
func Prompt(t *testing.T) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	unix.CloseOnExec(fds[0])
	if _, err := unix.Write(fds[1], []byte(Password+"\n")); err != nil {
		unix.Close(fds[0])
		t.Fatal(err)
	}
	t.Setenv("CLAVIGO_PASSWORD_FD", strconv.Itoa(fds[0]))
}
