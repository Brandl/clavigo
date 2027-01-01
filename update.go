package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

const updateUsage = `clavigo update [--channel alpha|stable | --version TAG | --database] [--backup-vault=true|false] [--check [--json] | --yes]`

func reportBackup(enabled bool) {
	if enabled {
		fmt.Println("An encrypted local vault backup will be created before updating.")
	} else {
		fmt.Fprintln(os.Stderr, "Warning: --backup-vault=false skips the local recovery snapshot.")
	}
}

// Never dispatch a schema change to a connected broker.
func updateDatabase(check, asJSON, yes, backupVault bool) error {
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
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": from, "required": to, "backup_vault": from != to && backupVault})
	}
	if from == to {
		fmt.Printf("Vault schema %d is current for this binary.\n", to)
		return nil
	}
	fmt.Printf("Local vault schema %d -> %d. This updates the database, not the executable.\n", from, to)
	reportBackup(backupVault)
	if check {
		return nil
	}
	if !yes {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return errors.New("review the update on a terminal or explicitly pass --yes")
		}
		defer tty.Close()
		fmt.Fprint(tty, "Stop all vault users first. Older binaries cannot open the updated vault. Migrate the local vault? Type update: ")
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
	backup, err := vault.UpdateSchema(backupVault)
	if backup != "" {
		fmt.Printf("Recovery snapshot: %q. Keep the original binary and key.\n", backup)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Vault schema %d verified.\n", to)
	return nil
}
