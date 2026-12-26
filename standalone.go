package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

// Standalone is one local trust domain. Never fill gaps in an explicit
// configuration with a different vault, operator or parent client identity.
func standalone(command string) error {
	create := command == "init"
	for _, key := range []string{"CLAVIGO_SOCKET", "CLAVIGO_VAULT", "CLAVIGO_KEY_FILE", "CLAVIGO_CLIENT_TOKEN", "CLAVIGO_CLIENT_TOKEN_FILE", "CLAVIGO_CLIENTS", "CLAVIGO_OPERATOR_FILE", "CLAVIGO_OIDC_ISSUER", "CLAVIGO_OIDC_CLIENT_ID", "CLAVIGO_OIDC_CLIENT_SECRET", "CLAVIGO_OIDC_SUBJECT"} {
		if _, ok := os.LookupEnv(key); ok {
			if create {
				return fmt.Errorf("%s is set; use a clean shell for standalone setup or specify an operator file", key)
			}
			return nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		if create {
			return errors.New("standalone setup requires an absolute home directory")
		}
		return nil
	}
	dir := filepath.Join(home, ".clavigo")
	if create {
		if err := os.Mkdir(dir, 0700); err != nil {
			return fmt.Errorf("cannot create standalone directory (will not overwrite): %w", err)
		}
		// Never remove a vault on failure. Only undo creation of an empty directory.
		defer os.Remove(dir)
	} else {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			return errors.New("no local setup; run clavigo init or configure an existing broker")
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			return errors.New("expected a private ~/.clavigo directory")
		}
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	operator, token := path("operator.json"), path("client")
	if command == "review" {
		return os.Setenv("CLAVIGO_OPERATOR_FILE", operator)
	}
	if command == "server" || create || isAdmin(command) {
		if err := os.Setenv("CLAVIGO_VAULT", path("vault.db")); err != nil {
			return err
		}
		if err := os.Setenv("CLAVIGO_KEY_FILE", path("vault.key")); err != nil {
			return err
		}
	}
	if create {
		password, err := credential.ReadMaster(true)
		if err != nil {
			return err
		}
		defer clear(password)
		if err := broker.WriteOperator(operator, password); err != nil {
			return err
		}
		if err := vault.InitProtected(password); err != nil {
			return err
		}
		f, err := os.OpenFile(token, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.WriteString(rand.Text())
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return err
		}
		fmt.Println("Standalone vault initialized in", dir)
		fmt.Println("Recovery requires both the master password and vault.key. Back up the key separately.")
		return nil
	}
	if isAdmin(command) || command == "server" {
		info, err := os.Lstat(path("vault.key"))
		if err != nil {
			return err
		}
		if info.Size() == 32 {
			return errors.New("standalone mode requires a password-protected vault key")
		}
	}
	if isAdmin(command) {
		return nil
	}
	if err := os.Setenv("CLAVIGO_SOCKET", path("broker.sock")); err != nil {
		return err
	}
	if command != "server" {
		return os.Setenv("CLAVIGO_CLIENT_TOKEN_FILE", token)
	}
	value, err := credential.ReadFile(token)
	if err != nil {
		return err
	}
	identity := strings.TrimSpace(string(value))
	if !credential.ValidToken(identity) {
		return errors.New("invalid standalone client file")
	}
	if err := os.Setenv("CLAVIGO_CLIENTS", `{"local":"`+identity+`"}`); err != nil {
		return err
	}
	return os.Setenv("CLAVIGO_OPERATOR_FILE", operator)
}

func isAdmin(command string) bool {
	switch command {
	case "vault", "secrets", "resources", "grants", "sessions":
		return true
	}
	return false
}
