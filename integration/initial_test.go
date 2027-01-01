package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

func TestPairedOwnerMigration(t *testing.T) {
	bin, dir := build(t), socketDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	key, op := dir+"/service", dir+"/operator.json"
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + key}
	legacyService(t, bin, dir, host)
	pair, ca := directTLS(t)
	origin, stop := startDirectAt(t, ctx, bin, host, pair, "127.0.0.1:0")
	desk := pairClient(t, ctx, bin, host, origin, ca, "desk")
	worker := pairClient(t, ctx, bin, host, origin, ca, "worker")
	admin := func(input string, args ...string) { t.Helper(); vaultCommand(t, bin, host, input, args...) }
	admin("fixture-token", "resources", "add", "builds", "https://ci.example.com")
	admin("", "machines", "permissions", "desk", "--operator")
	if out := passwordTerminal(t, ctx, bin, desk, true, false); strings.Contains(out, "New master password:") {
		t.Fatal("ordinary service offered migration")
	}
	stop()
	addr := strings.TrimPrefix(origin, "https://")
	command := func() *exec.Cmd {
		cmd := exec.CommandContext(ctx, bin, "update", "--database", "--owner", "desk")
		cmd.Env = append(host, "CLAVIGO_OPERATOR_FILE="+op, "CLAVIGO_TLS_LISTEN="+addr, "CLAVIGO_TLS_FILE="+pair)
		return cmd
	}
	try := func(mode string) {
		t.Helper()
		cmd := command()
		tty, err := pty.Start(cmd)
		if err != nil {
			t.Fatal(err)
		}
		defer tty.Close()
		if line, err := bufio.NewReader(tty).ReadString('\n'); err != nil || !strings.HasPrefix(line, "Waiting on ") {
			t.Fatal("no migration listener", line)
		}
		if out := passwordTerminal(t, ctx, bin, worker, true, false); strings.Contains(out, "New master password:") {
			t.Fatal("wrong machine offered registration")
		}
		result := passwordTerminal(t, ctx, bin, desk, true, true, password, password)
		digest := regexp.MustCompile(`Operator SHA-256: ([0-9a-f]{64})`).FindStringSubmatch(result)
		if len(digest) != 2 {
			t.Fatal("no independent digest")
		}
		answer := digest[1]
		if mode == "mismatch" {
			answer = strings.Repeat("0", 64)
		}
		if mode == "withdraw" {
			admin("", "machines", "permissions", "desk")
		}
		if _, err = io.WriteString(tty, answer+"\n"); err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, tty)
		err = cmd.Wait()
		if (err == nil) != (mode == "accept") {
			t.Fatal(mode, "unexpected enrollment decision", err)
		}
		if mode != "accept" {
			if _, err = os.Stat(op); !os.IsNotExist(err) {
				t.Fatal("refusal installed a credential")
			}
		}
	}
	try("mismatch")
	try("withdraw")
	admin("", "machines", "permissions", "desk", "--operator")
	try("accept")
	data, err := os.ReadFile(op)
	if err != nil || bytes.Contains(data, []byte(password)) {
		t.Fatal("missing operator or plaintext password")
	}
	if command().Run() == nil {
		t.Fatal("allowed replacing an existing operator")
	}
	cmd := command()
	cmd.Env = append(cmd.Env, "CLAVIGO_OPERATOR_FILE="+dir+"/different")
	master, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	line, _ := bufio.NewReader(master).ReadString('\n')
	if !strings.Contains(line, "legacy vault without an owner") || cmd.Wait() == nil {
		t.Fatal("migration offered after changing the operator path")
	}
	// Recreate the historical paired owner's exact four-field file and audit
	// fingerprint on this disposable database. Do not retain or use old code.
	type previous struct {
		Salt     []byte `json:"salt"`
		Operator []byte `json:"operator_certificate"`
		Server   []byte `json:"broker_certificate"`
		Private  []byte `json:"broker_private_key"`
	}
	var old previous
	if json.Unmarshal(data, &old) != nil {
		t.Fatal("invalid fixture operator")
	}
	original, err := json.Marshal(old)
	if err != nil || os.WriteFile(op, original, 0600) != nil {
		t.Fatal("could not stage old operator")
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(append(bytes.Clone(old.Salt), old.Operator...)))
	db, err := sql.Open("sqlite", dir+"/vault.db")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`UPDATE events SET detail=json_set(detail,'$.sha256',?) WHERE action='owner' AND object='initial'`, fingerprint); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	upgrade := command()
	tty, err := pty.Start(upgrade)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	if line, err := bufio.NewReader(tty).ReadString('\n'); err != nil || !strings.HasPrefix(line, "Waiting on ") {
		t.Fatal("expected owner provisioning window", line)
	}
	passwordTerminal(t, ctx, bin, desk, false, false, "incorrect existing password")
	result := passwordTerminal(t, ctx, bin, desk, false, true, password)
	digest := regexp.MustCompile(`Operator SHA-256: ([0-9a-f]{64})`).FindStringSubmatch(result)
	if len(digest) != 2 {
		t.Fatal("no existing-owner digest")
	}
	if _, err = io.WriteString(tty, digest[1]+"\n"); err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, tty)
	if err = upgrade.Wait(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(op); err != nil || !bytes.Equal(after, original) {
		t.Fatal("replaced original owner")
	}
	staged, err := os.ReadFile(op + ".scoped")
	if err != nil || bytes.Contains(staged, []byte(password)) {
		t.Fatal("bad provisioned owner")
	}
	var kept previous
	if json.Unmarshal(staged, &kept) != nil {
		t.Fatal("invalid upgraded owner")
	}
	if retained, err := json.Marshal(kept); err != nil || !bytes.Equal(retained, original) {
		t.Fatal("existing review credentials changed")
	}
	if err := os.Rename(op+".scoped", op+".reviewed"); err != nil {
		t.Fatal(err)
	}
	retry := command()
	retryTTY, err := pty.Start(retry)
	if err != nil {
		t.Fatal(err)
	}
	defer retryTTY.Close()
	if line, _ := bufio.NewReader(retryTTY).ReadString('\n'); strings.HasPrefix(line, "Waiting on ") || retry.Wait() == nil {
		t.Fatal("accepted duplicate grant authority")
	}
	startDirectAt(t, ctx, bin, append(host, "CLAVIGO_OPERATOR_FILE="+op+".reviewed"), pair, addr, "builds")
	if out, err := runTerminal(t, bin, desk, password, "", "access", "review"); err != nil || !strings.Contains(out, "No pending requests") {
		t.Fatal("new identity could not review")
	}
	if _, err := runTerminal(t, bin, desk, "invalid password", "", "access", "review"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if _, err := runTerminal(t, bin, worker, "", "", "access", "review"); err == nil {
		t.Fatal("worker reviewed")
	}
}
