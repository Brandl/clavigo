package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/migration"
	"golang.org/x/sys/unix"
)

const updateUsage = `clavigo update [--channel alpha|stable | --version TAG | --database] [--backup-vault=true|false] [--check [--json] | --yes]`

func installedSchema() (int, error) {
	if _, connected := os.LookupEnv("CLAVIGO_BROKER"); connected {
		return 0, nil
	}
	if explicitSetting() == "" {
		_, exists, err := setupDir()
		if err != nil || !exists {
			return 0, err
		}
	}
	if err := standalone("vault"); err != nil {
		return 0, err
	}
	from, _, err := migration.SchemaPlan()
	return from, err
}

func reportBackup(enabled bool) {
	if enabled {
		fmt.Println("An encrypted local vault backup will be created before updating.")
	} else {
		fmt.Fprintln(os.Stderr, "Warning: --backup-vault=false skips the local recovery snapshot.")
	}
}

func resetsAuthority(from, to int) bool { return from > 0 && from < 10 && to >= 10 }

func reportAuthority(from, to int) {
	if resetsAuthority(from, to) {
		fmt.Fprintln(os.Stderr, "Warning: migration retires all machine enrollments and clears grants, sessions and pending pairings. Pair new names and review permissions and pinned bindings before use.")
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
	from, to, err := migration.SchemaPlan()
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": from, "required": to, "reset_authority": resetsAuthority(from, to), "backup_vault": from != to && backupVault})
	}
	if from == to {
		fmt.Printf("Vault schema %d is current for this binary.\n", to)
		return nil
	}
	fmt.Printf("Local vault schema %d -> %d. This updates the database, not the executable.\n", from, to)
	reportAuthority(from, to)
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
	backup, err := migration.UpdateSchema(backupVault)
	if backup != "" {
		fmt.Printf("Recovery snapshot: %q. Keep the original binary and key.\n", backup)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Vault schema %d verified.\n", to)
	return nil
}
