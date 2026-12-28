package integration

import (
	"bufio"
	"bytes"
	"context"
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
	startDirectAt(t, ctx, bin, append(host, "CLAVIGO_OPERATOR_FILE="+op), pair, addr, "builds")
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
