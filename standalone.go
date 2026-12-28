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

func explicitSetting() string {
	for _, key := range []string{"CLAVIGO_BROKER", "CLAVIGO_MACHINE_FILE", "CLAVIGO_SERVER_CERT", "CLAVIGO_TLS_LISTEN", "CLAVIGO_TLS_FILE", "CLAVIGO_SOCKET", "CLAVIGO_VAULT", "CLAVIGO_KEY_FILE", "CLAVIGO_CLIENT_TOKEN", "CLAVIGO_CLIENT_TOKEN_FILE", "CLAVIGO_CLIENTS", "CLAVIGO_OPERATOR_FILE", "CLAVIGO_OIDC_ISSUER", "CLAVIGO_OIDC_CLIENT_ID", "CLAVIGO_OIDC_CLIENT_SECRET", "CLAVIGO_OIDC_SUBJECT"} {
		if _, ok := os.LookupEnv(key); ok {
			return key
		}
	}
	return ""
}

// Standalone is one local trust domain. Never fill gaps in explicit configuration.
func standalone(command string) error {
	create := command == "init"
	admin := isAdmin(command) || command == "project"
	if key := explicitSetting(); key != "" {
		if create {
			return initialize("")
		}
		if command == "unlock" || command == "lock" || command == "_serve" || command == "project" {
			return fmt.Errorf("%s is set; %s requires standalone mode", key, command)
		}
		return nil
	}
	dir, exists, err := setupDir()
	if err != nil {
		return err
	}
	if create {
		if err := os.Mkdir(dir, 0700); err != nil {
			return fmt.Errorf("cannot create standalone directory (will not overwrite): %w", err)
		}
		// Never remove a vault on failure. Only undo creation of an empty directory.
		defer os.Remove(dir)
	} else if !exists {
		return errors.New("no local setup; run clavigo init or clavigo connect HTTPS_ORIGIN")
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	operator, token := path("operator.json"), path("client")
	if command == "review" {
		return errors.Join(os.Setenv("CLAVIGO_OPERATOR_FILE", operator), os.Setenv("CLAVIGO_SOCKET", path("broker.sock")))
	}
	if command == "serve" {
		return errors.New("for standalone use, run clavigo unlock NAME [NAME ...]; serve requires explicit configuration")
	}
	if command == "_serve" || command == "unlock" || create || admin {
		if err := os.Setenv("CLAVIGO_VAULT", path("vault.db")); err != nil {
			return err
		}
		if err := os.Setenv("CLAVIGO_KEY_FILE", path("vault.key")); err != nil {
			return err
		}
	}
	if create {
		if err := os.Setenv("CLAVIGO_OPERATOR_FILE", operator); err != nil {
			return err
		}
		if err := initialize(dir); err != nil {
			return err
		}
		if err := credential.WriteNew(token, []byte(rand.Text())); err != nil {
			return err
		}
		fmt.Println("Standalone vault initialized in", dir)
		fmt.Println("Recovery requires both the master password and vault.key. Back up the key separately.")
		fmt.Println("Trusted account only: this setup does not isolate agents running as you.")
		return nil
	}
	if admin || command == "_serve" || command == "unlock" {
		info, err := os.Lstat(path("vault.key"))
		if err != nil {
			return err
		}
		if info.Size() == 32 {
			return errors.New("standalone mode requires a password-protected vault key")
		}
	}
	if admin {
		return nil
	}
	if err := os.Setenv("CLAVIGO_SOCKET", path("broker.sock")); err != nil {
		return err
	}
	if command != "_serve" {
		if command == "unlock" || command == "lock" || command == "status" {
			return nil
		}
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

func initialize(dir string) error {
	if dir == "" {
		if err := checkOwnerPaths(); err != nil {
			return err
		}
	}
	operator := os.Getenv("CLAVIGO_OPERATOR_FILE")
	for _, p := range []string{operator, operator + ".pending", operator + ".sock", os.Getenv("CLAVIGO_VAULT"), os.Getenv("CLAVIGO_KEY_FILE")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			return errors.New("initialization requires new vault, key and operator paths; nothing replaced")
		}
	}
	password, err := credential.ReadMaster(true)
	if err != nil {
		return err
	}
	defer clear(password)
	if err = broker.WriteOperator(operator, password); err != nil {
		return err
	}
	if err = vault.InitProtected(password); err != nil {
		if _, stat := os.Lstat(os.Getenv("CLAVIGO_VAULT")); os.IsNotExist(stat) {
			os.Remove(operator)
		}
		return err
	}
	if dir == "" {
		fmt.Println("Vault and operator initialized. Back up the protected key separately. Unattended unlocking is off.")
	}
	return nil
}

func isAdmin(command string) bool {
	switch command {
	case "vault", "secrets", "resources", "grants", "sessions", "machines", "keys":
		return true
	}
	return false
}
