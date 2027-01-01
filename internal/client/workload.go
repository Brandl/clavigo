package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/Brandl/clavigo/internal/credential"
)

func (e Endpoint) borrow(name, reason string, args []string) ([]byte, error) {
	if e.Broker != "" {
		return e.borrowPaired(name)
	}
	var value []byte
	err := e.exchange("/disclosures/"+name, "/collect/", reason, args, nil, func(body io.Reader) error {
		var err error
		value, err = credential.Read(body)
		return err
	})
	return value, err
}

func (e Endpoint) Run(name, variable string, args []string, report bool) error {
	if e.Broker != "" && report {
		return errors.New("paired borrowing does not accept command reports")
	}
	if !credential.ValidName(name) || !credential.ValidVariable(variable) {
		return errors.New("expected a resource and a non-Clavigo environment variable")
	}
	binary, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	auditArgs := args
	if !report {
		auditArgs = credential.CommandArgs("executable", args)
	}
	value, err := e.borrow(name, "Supply process environment variable "+variable, auditArgs)
	if err != nil {
		return err
	}
	return Exec(binary, args, map[string][]byte{variable: value}, nil)
}

// Exec replaces inherited values and strips Clavigo configuration in both delivery modes.
func Exec(binary string, args []string, values map[string][]byte, inherit func(string) bool) error {
	env := os.Environ()
	keep := env[:0]
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		if _, replace := values[key]; !replace && !strings.HasPrefix(key, "CLAVIGO_") && (inherit == nil || inherit(key)) {
			keep = append(keep, entry)
		}
	}
	warned := false
	for key, value := range values {
		if !warned && credential.InCommand(args, value) {
			fmt.Fprintln(os.Stderr, "Warning: a supplied credential may be in command arguments. Check process listings and shell history; rotate if exposed.")
			warned = true
		}
		if bytes.IndexByte(value, 0) >= 0 {
			return errors.New("environment variables cannot contain NUL; file delivery requires a local disclosure binding and clavigo borrow NAME --file PATH")
		}
		keep = append(keep, key+"="+string(value))
	}
	// Replace the wrapper so a container's PID 1 receives signals directly.
	return syscall.Exec(binary, args, keep)
}
