package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

const updateUsage = "clavigo update [--channel alpha|stable | --version TAG | --database] [--check [--json] | --yes]"

// Apply only the migrations embedded in this installed executable. Never
// dispatch a schema change to the broker referenced by a connected client.
func updateDatabase(args []string) error {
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
	if from >= 5 {
		fmt.Println("Only on a restore awaiting review, migration removes managed signing seeds and revokes those versions.")
	}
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
