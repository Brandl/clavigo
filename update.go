package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/migration"
	"golang.org/x/sys/unix"
)

const updateUsage = `clavigo update [--channel alpha|stable | --version TAG | --database] [--backup-vault=true|false] [--check [--json] | --yes]
       clavigo update --database --plan-signing SOURCE TRUSTED_ROOT WORKER REVIEWER NEW_PLAN
       clavigo update --database --approve-signing PLAN TRUSTED_ROOT NEW_APPROVAL
       clavigo update --database --convert-signing PLAN TRUSTED_ROOT APPROVAL SOURCE SOURCE_KEY
       clavigo update --database --join-signing HOST:PORT TRUSTED_ROOT PAIRING_DIRECTORY`

func signingUpdate(mode string, args []string) error {
	counts := map[string]int{"--plan-signing": 5, "--approve-signing": 3, "--convert-signing": 5, "--join-signing": 3}
	if len(args) == 0 || len(args) != counts[mode] || os.Getenv("CLAVIGO_PASSWORD_FD") != "" || os.Getenv("CLAVIGO_BROKER") != "" || (mode != "--approve-signing" && os.Getenv("CLAVIGO_KEY_FILE") != "") {
		return errors.New("offline signing conversion only; usage: " + updateUsage)
	}
	anchor, err := credential.ReadFile(args[1])
	if err != nil {
		return err
	}
	switch mode {
	case "--join-signing":
		return migration.JoinSigning(args[0], args[2], anchor)
	case "--plan-signing":
		p, err := migration.ProposeSigning(args[0], args[2], args[3], anchor)
		if err != nil {
			return err
		}
		data, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return credential.WriteNew(args[4], data)
	}
	data, err := credential.ReadPrivate(args[0])
	if err != nil {
		return err
	}
	var p migration.SigningPlan
	if json.Unmarshal(data, &p) != nil {
		return errors.New("invalid signing plan")
	}
	encoded, err := json.Marshal(p)
	if err != nil || !bytes.Equal(bytes.TrimSpace(data), encoded) {
		return errors.New("expected an unmodified signing plan")
	}
	if mode == "--convert-signing" {
		sig, err := credential.ReadPrivate(args[2])
		if err != nil {
			return err
		}
		return p.Exchange(args[3], args[4], anchor, sig)
	}
	return approveSigning(p, anchor, args[2])
}

func approveSigning(p migration.SigningPlan, anchor []byte, output string) error {
	op, err := grant.ReadOperator(os.Getenv("CLAVIGO_OPERATOR_FILE"))
	if err != nil {
		return err
	}
	clear(op.ServerKey)
	clear(op.Executor)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("signing conversion review requires a trusted terminal")
	}
	defer tty.Close()
	password, err := credential.ReadMaster(false)
	if err != nil {
		return err
	}
	defer clear(password)
	sig, err := p.ApproveSigning(op.Authority, password, anchor, func() bool {
		var b bytes.Buffer
		fmt.Fprintf(&b, "Convert signing custody for %q. This does not sign a release.\nSource %x\nDestination %x\nAuthority %x\nTrusted root %x\nRequester %q %x\nReviewer %q %x\n", p.Repository, p.Source, p.Destination, p.Authority, p.Root, p.Worker, p.WorkerCertificate, p.Reviewer, p.ReviewerCertificate)
		for _, r := range p.Roles {
			der, err := x509.MarshalPKIXPublicKey(r.Public)
			if err != nil {
				return false
			}
			fmt.Fprintf(&b, "%q: %q v%d -> %q revision %q\n  SPKI SHA-256 %x\n  Policy %q\n", r.Name, r.Secret, r.Version, r.Resource, r.Revision, sha256.Sum256(der), r.Policy)
		}
		fmt.Fprintf(&b, "Plan %x expires %s. Compare fingerprints independently. Type convert or deny: ", p.Digest(), time.Unix(p.Expires, 0).UTC().Format(time.RFC3339))
		if _, err := b.WriteTo(tty); err != nil {
			return false
		}
		answer, err := bufio.NewReader(tty).ReadString('\n')
		return err == nil && answer == "convert\n"
	})
	if err != nil {
		return err
	}
	return credential.WriteNew(output, sig)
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
