package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
)

func checkOwnerPaths() error {
	seen := map[string]bool{}
	for _, name := range []string{"CLAVIGO_VAULT", "CLAVIGO_KEY_FILE", "CLAVIGO_OPERATOR_FILE"} {
		p := os.Getenv(name)
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || seen[p] {
			return errors.New("use a clean shell or set distinct absolute CLAVIGO_VAULT, CLAVIGO_KEY_FILE and CLAVIGO_OPERATOR_FILE paths")
		}
		seen[p] = true
	}
	op := os.Getenv("CLAVIGO_OPERATOR_FILE")
	if seen[op+".pending"] || seen[op+".sock"] {
		return errors.New("operator sidecar path conflicts with vault or key")
	}
	for _, name := range []string{"CLAVIGO_SOCKET", "CLAVIGO_MACHINE_FILE", "CLAVIGO_CLIENT_TOKEN", "CLAVIGO_CLIENT_TOKEN_FILE", "CLAVIGO_BROKER", "CLAVIGO_SERVER_CERT"} {
		if _, set := os.LookupEnv(name); set {
			return fmt.Errorf("unset %s before local vault administration", name)
		}
	}
	return nil
}

func ownerCommand(cmd string, args []string) error {
	if cmd == "passwd" {
		if len(args) != 0 {
			return errors.New("usage: clavigo passwd")
		}
		if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
			return errors.New("passwd requires a trusted terminal")
		}
	} else if len(args) != 3 || (args[1] != "enable" && args[1] != "disable") || !filepath.IsAbs(args[2]) {
		return errors.New("usage: clavigo vault unattended (enable | disable) ABSOLUTE_KEY_FILE")
	}
	if explicitSetting() == "" {
		if err := standalone("vault"); err != nil {
			return err
		}
		if err := os.Setenv("CLAVIGO_OPERATOR_FILE", filepath.Join(filepath.Dir(os.Getenv("CLAVIGO_KEY_FILE")), "operator.json")); err != nil {
			return err
		}
	}
	if err := checkOwnerPaths(); err != nil {
		return err
	}
	lock, err := vault.ServiceLock(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	old, err := credential.ReadMaster(false)
	if err != nil {
		return err
	}
	defer clear(old)
	owner, err := vault.AuthenticateOwner(old)
	if err != nil {
		return err
	}
	defer owner.Clear()
	op, key := os.Getenv("CLAVIGO_OPERATOR_FILE"), os.Getenv("CLAVIGO_KEY_FILE")
	if _, err = os.Lstat(op + ".pending"); !os.IsNotExist(err) {
		if cmd != "passwd" {
			return errors.New("finish the interrupted change with clavigo passwd")
		}
		return finishPassword(op, old)
	}
	if err = broker.CheckOperator(op, old); err != nil {
		return err
	}
	if cmd == "vault" {
		if args[2] == op+".pending" || args[2] == op+".sock" {
			return errors.New("use a separate service key path")
		}
		if err = owner.Unattended(args[1] == "enable", args[2]); err != nil {
			return err
		}
		if err = syncParent(args[2]); err != nil {
			return err
		}
		if args[1] == "enable" {
			fmt.Println("Unwrapped key created. This key can decrypt the entire vault without a password or grant. Protect it separately.")
		} else {
			fmt.Println("Matching key file removed. Other copies and running processes are not revoked.")
		}
		return nil
	}
	next, err := credential.NewPassword()
	if err != nil {
		return err
	}
	defer clear(next)
	if bytes.Equal(next, old) {
		return errors.New("choose a different password")
	}
	if err = replacePassword(owner, key, op, next); err != nil {
		return err
	}
	fmt.Println("Password changed. Back up the new protected key. Old copies and unattended keys still work.")
	return nil
}

func syncParent(path string) error {
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// The wrapped key rename is the commit point. Until the matching identity is
// installed, the durable pending marker blocks review under either password.
func replacePassword(owner vault.OwnerKey, key, op string, next []byte) error {
	stage := key + "." + rand.Text()
	if err := owner.Stage(stage, next); err != nil {
		return err
	}
	defer os.Remove(stage)
	tmp := op + "." + rand.Text()
	if err := broker.WriteOperator(tmp, next); err != nil {
		return err
	}
	defer os.Remove(tmp)
	pending := op + ".pending"
	if err := os.Link(tmp, pending); err != nil {
		return err
	}
	if err := syncParent(op); err != nil {
		return err
	}
	if err := os.Rename(stage, key); err != nil {
		return err
	}
	if err := syncParent(key); err != nil {
		return err
	}
	if err := os.Rename(pending, op); err != nil {
		return err
	}
	return syncParent(op)
}

// Recovery is explicit. Never infer the active password from an operator file:
// the caller has already unlocked the live vault with the current wrapper.
func finishPassword(op string, password []byte) error {
	pending := op + ".pending"
	for _, p := range []string{op, pending} {
		if err := broker.ValidateOperator(p); err != nil {
			return errors.New("damaged or unexpected operator files; nothing replaced")
		}
	}
	if err := broker.CheckOperator(pending, password); err == nil {
		if err = os.Rename(pending, op); err != nil {
			return err
		}
		fmt.Println("Completed the interrupted password change.")
	} else {
		if err = broker.CheckOperator(op, password); err != nil {
			return errors.New("neither operator identity matches the protected key; restore matching credentials")
		}
		if err = os.Remove(pending); err != nil {
			return err
		}
		fmt.Println("Interrupted change cancelled. Password unchanged; run clavigo passwd again.")
	}
	return syncParent(op)
}
