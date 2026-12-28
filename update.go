package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

const updateUsage = `clavigo update [--channel alpha|stable | --version TAG | --database] [--check [--json] | --yes]
       clavigo update --database --protect NEW_PROTECTED_KEY_FILE
       clavigo update --database --owner MACHINE   (one-time legacy operator enrollment)`

// A pre-password service retains its original key and enrollments. This is
// deliberately not part of unattended schema migration or ordinary open.
func protectLegacyVault(dest string) error {
	if err := checkOwnerPaths(); err != nil {
		return err
	}
	op := os.Getenv("CLAVIGO_OPERATOR_FILE")
	if !filepath.IsAbs(dest) || filepath.Clean(dest) != dest || dest == op || dest == op+".pending" {
		return errors.New("choose a new absolute path for the protected key")
	}
	for _, path := range []string{dest, op + ".pending"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return errors.New("destination exists or password change pending; nothing replaced")
		}
	}
	lock, err := vault.ServiceLock(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	k, err := vault.LegacyOwnerKey()
	if err != nil {
		return err
	}
	defer k.Clear()
	_, err = os.Lstat(op)
	create := os.IsNotExist(err)
	if err != nil && !create {
		return err
	}
	password, err := credential.ReadMaster(create)
	if err != nil {
		return err
	}
	defer clear(password)
	if create {
		service, err := vault.OpenService()
		if err != nil {
			return err
		}
		defer service.Close()
		if err = service.InitialOwner(nil, "", func() error { return broker.WriteOperator(op, password) }); err != nil {
			return fmt.Errorf("initial owner not installed; verify existing identity before retrying: %w", err)
		}
		if err = syncParent(op); err != nil {
			return err
		}
	} else if err = broker.CheckOperator(op, password); err != nil {
		return err
	}
	if err = k.Stage(dest, password); err != nil {
		return err
	}
	if err = syncParent(dest); err != nil {
		return err
	}
	fmt.Println("Protected key created. Use it for administration. The original unattended key still works; keep it separate.")
	return nil
}

// Apply only the migrations embedded in this installed executable. Never
// dispatch a schema change to the broker referenced by a connected client.
func updateDatabase(args []string) error {
	if len(args) == 2 && args[0] == "--owner" {
		if err := checkOwnerPaths(); err != nil {
			return err
		}
		return broker.MigrateOwner(args[1], os.Getenv("CLAVIGO_OPERATOR_FILE"))
	}
	if len(args) == 2 && args[0] == "--protect" {
		return protectLegacyVault(args[1])
	}
	asJSON := slices.Equal(args, []string{"--check", "--json"})
	check := asJSON || slices.Equal(args, []string{"--check"})
	yes := slices.Equal(args, []string{"--yes"})
	if len(args) != 0 && !check && !yes {
		return errors.New("usage: " + updateUsage)
	}
	if _, ok := os.LookupEnv("CLAVIGO_BROKER"); ok {
		return errors.New("connected client: update the vault on its host, not through this connection")
	}
	if err := standalone("vault"); err != nil {
		return err
	}
	from, to, err := vault.SchemaPlan()
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]int{"schema": from, "required": to})
	}
	if from == to {
		fmt.Printf("Vault schema %d is current for this binary.\n", to)
		return nil
	}
	fmt.Printf("Local vault schema %d -> %d. This updates the database, not the executable.\n", from, to)
	if check {
		return nil
	}
	if !yes {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return errors.New("review the update on a terminal or explicitly pass --yes")
		}
		defer tty.Close()
		fmt.Fprint(tty, "Stop all vault users first. Older binaries cannot open the updated vault. Create an encrypted recovery snapshot and migrate? Type update: ")
		text, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil || text != "update\n" {
			return errors.New("update cancelled")
		}
	}
	guard, err := reserve(filepath.Dir(os.Getenv("CLAVIGO_VAULT")), unix.LOCK_EX)
	if err != nil {
		return errors.New("cannot lock vault directory; stop the broker before updating")
	}
	defer guard.Close()
	backup, err := vault.UpdateSchema()
	if backup != "" {
		fmt.Printf("Recovery snapshot: %q. Keep the original binary and key.\n", backup)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Vault schema %d verified.\n", to)
	return nil
}
