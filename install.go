package main

import (
	"bufio"
	"crypto/rand"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/release"
	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/mod/semver"
	"golang.org/x/sys/unix"
)

func update(args []string) error {
	if len(args) == 3 && args[0] == "--database" && (args[1] == "--owner" || args[1] == "--protect") {
		return updateLegacy(args[1], args[2])
	}
	f := flag.NewFlagSet("update", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	database := f.Bool("database", false, "")
	backup := f.Bool("backup-vault", true, "")
	check := f.Bool("check", false, "")
	asJSON := f.Bool("json", false, "")
	yes := f.Bool("yes", false, "")
	channel := f.String("channel", "", "")
	target := f.String("version", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 || *check && *yes || *asJSON && !*check || *target != "" && *channel != "" || *channel != "" && *channel != "alpha" && *channel != "stable" {
		return errors.New("usage: " + updateUsage)
	}
	if *database {
		if *channel != "" || *target != "" {
			return errors.New("usage: " + updateUsage)
		}
		return updateDatabase(*check, *asJSON, *yes, *backup)
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || !release.Valid(info.Main.Version) {
		return errors.New("self-update requires a tagged release build; use update --database for a local schema update")
	}
	current := info.Main.Version
	if *channel == "" && semver.Prerelease(current) != "" {
		*channel = "alpha"
	}
	m, err := release.Lookup(current, *channel, *target)
	if err != nil {
		return err
	}
	if m.Version == current {
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"current": current, "target": current})
		}
		fmt.Println("Already current:", current)
		return nil
	}
	schema, err := installedSchema()
	if err != nil {
		return err
	}
	if schema != 0 && (schema < m.Minimum || schema > m.Schema) {
		return errors.New("release does not support this vault schema")
	}
	migrate := schema != 0 && schema != m.Schema
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"current": current, "target": m.Version, "schema": schema, "required": m.Schema, "migration": migrate, "backup_vault": schema != 0 && *backup})
	}
	fmt.Printf("Clavigo %s -> %s\n", current, m.Version)
	if migrate {
		fmt.Printf("Local vault schema %d -> %d. Stop all vault users first.\n", schema, m.Schema)
	}
	if schema != 0 {
		reportBackup(*backup)
	}
	if *check {
		return nil
	}
	if !*yes {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return errors.New("review the update on a terminal or explicitly pass --yes")
		}
		defer tty.Close()
		fmt.Fprint(tty, "Install the signed update? Type update: ")
		line, err := bufio.NewReader(tty).ReadString('\n')
		if err != nil || line != "update\n" {
			return errors.New("update cancelled")
		}
	}
	return install(current, m, migrate, schema != 0 && *backup)
}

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
	from, _, err := vault.SchemaPlan()
	return from, err
}

func install(current string, m release.Manifest, migrate, backup bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil || exe != filepath.Join(home, ".local", "bin", "clavigo") || os.Geteuid() == 0 {
		return errors.New("self-install is limited to ~/.local/bin/clavigo as a regular user; use your installation method")
	}
	dir := filepath.Dir(exe)
	guard, err := reserve(dir, unix.LOCK_EX)
	if err != nil {
		return err
	}
	defer guard.Close()
	for _, path := range []string{dir, exe} {
		st, err := os.Lstat(path)
		if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return errors.New("expected an owned installation and directory without group or public write access")
		}
	}
	old, err := buildinfo.ReadFile(exe)
	if err != nil || old.Main.Version != current {
		return errors.New("installation changed; inspect it before updating")
	}
	binary, err := m.Download()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, ".clavigo-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	staged := filepath.Join(tmp, "clavigo")
	if err := credential.WriteNew(staged, binary); err != nil {
		return err
	}
	if err := os.Chmod(staged, 0700); err != nil {
		return err
	}
	if migrate {
		if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
			return errors.New("password descriptors are not forwarded to a new executable")
		}
		plan, err := exec.Command(staged, "update", "--database", "--check", "--json").Output()
		var check struct{ Schema, Required int }
		if err != nil || json.Unmarshal(plan, &check) != nil || check.Required != m.Schema || check.Schema < m.Minimum || check.Schema >= check.Required {
			return errors.New("target executable could not confirm the expected migration")
		}
	}
	previous := exe + "." + current
	if err := os.Link(exe, previous); err != nil {
		a, e1 := os.Lstat(exe)
		b, e2 := os.Lstat(previous)
		if e1 != nil || e2 != nil || !os.SameFile(a, b) {
			return fmt.Errorf("cannot retain previous executable: %w", err)
		}
	}
	if err := guard.Sync(); err != nil {
		return err
	}
	if migrate {
		// Only the authenticated target knows the migrations for its new schema.
		cmd := exec.Command(staged, "update", "--database", "--yes", fmt.Sprintf("--backup-vault=%t", backup))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("schema update failed; original binary retained at %q: %w", previous, err)
		}
	} else if backup {
		path := os.Getenv("CLAVIGO_VAULT") + ".update-" + rand.Text() + ".backup"
		if err := vault.Manage([]string{"vault", "backup", path}); err != nil {
			return fmt.Errorf("vault backup failed; executable unchanged: %w", err)
		}
		if err := syncParent(path); err != nil {
			return err
		}
		fmt.Printf("Recovery snapshot: %q. Keep the original binary and key.\n", path)
	}
	if err := os.Rename(staged, exe); err != nil {
		return fmt.Errorf("installation failed after database check; inspect vault schema before restarting: %w", err)
	}
	if err := guard.Sync(); err != nil {
		return err
	}
	fmt.Printf("Installed %s. Previous binary: %q. Running brokers were not restarted.\n", m.Version, previous)
	return nil
}
