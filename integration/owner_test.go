package integration

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

func TestOwnerLifecycle(t *testing.T) {
	bin, home := build(t), socketDir(t)
	ctx, stop := context.WithTimeout(t.Context(), 40*time.Second)
	defer stop()
	env := []string{"HOME=" + home}
	run := func(ok bool, pass, input string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader(input)
		if pass != "" {
			withPassword(t, cmd, pass)
		}
		out, err := cmd.CombinedOutput()
		if (err == nil) != ok || bytes.Contains(out, []byte("disposable-value")) {
			t.Fatalf("unexpected result for %q: %v", args, err)
		}
		return out
	}
	run(true, password, "", "init")
	run(true, password, "disposable-value", "secrets", "set", "bakery/key")
	run(true, password, "", "keys", "generate", "bakery/sign", "--type", "ed25519")
	pub := run(true, password, "", "keys", "public", "bakery/sign")
	service := filepath.Join(home, "service.key")
	run(false, "wrong password", "", "vault", "unattended", "enable", service)
	run(true, password, "", "vault", "unattended", "enable", service)
	run(false, password, "", "vault", "unattended", "enable", service)
	dir := filepath.Join(home, ".clavigo")
	run(false, password, "", "vault", "unattended", "disable", filepath.Join(dir, "vault.key"))
	run(false, password, "", "passwd")
	const next = "replacement passphrase"
	change := func(ok bool, answers ...string) { passwordTerminal(t, ctx, bin, env, false, ok, answers...) }
	change(false, "wrong password")
	change(false, password, next, "not the same password")
	run(true, password, "", "vault", "check")
	change(true, password, next, next)
	run(false, password, "", "vault", "check")
	run(true, next, "", "secrets", "inspect", "bakery/key")
	if !bytes.Equal(pub, run(true, next, "", "keys", "public", "bakery/sign")) {
		t.Fatal("managed key changed")
	}
	run(true, next, "", "vault", "unattended", "disable", service)
	if _, err := os.Stat(service); !os.IsNotExist(err) {
		t.Fatal("service key still exists")
	}
	run(true, next, "", "resources", "add", "test", "--secret", "bakery/key", "--borrow")
	run(true, next, "", "unlock", "test")
	defer run(true, "", "", "lock")
	run(false, next, "", "vault", "unattended", "enable", service)
	if out, err := runTerminal(t, bin, env, password, "", "access", "review"); err == nil || !strings.Contains(out, "incorrect operator password") {
		t.Fatal("old operator still works or unexpected refusal")
	}
	if _, err := runTerminal(t, bin, env, next, "", "access", "review"); err != nil {
		t.Fatal("new operator could not authenticate", err)
	}
}

func passwordTerminal(t *testing.T, ctx context.Context, bin string, env []string, remote, ok bool, answers ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "passwd")
	cmd.Env = env
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	normal, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	var transcript strings.Builder
	for i, answer := range answers {
		prompts := []string{"Master password: ", "New master password: ", "Confirm master password: "}
		if remote {
			prompts = prompts[1:]
		}
		prompt := prompts[i]
		var b [1]byte
		for !strings.HasSuffix(transcript.String(), prompt) {
			if _, err = io.ReadFull(master, b[:]); err != nil {
				t.Fatal("missing password prompt", i)
			}
			transcript.WriteByte(b[0])
		}
		for {
			state, err := term.GetState(int(master.Fd()))
			if err != nil || ctx.Err() != nil {
				t.Fatal("password entry unavailable")
			}
			if *state != *normal {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if _, err = io.WriteString(master, answer+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	io.Copy(&transcript, master)
	err = cmd.Wait()
	if ctx.Err() != nil || (err == nil) != ok {
		t.Fatal("wrong password change result", err)
	}
	for _, a := range answers {
		if strings.Contains(transcript.String(), a) {
			t.Fatal("password echoed")
		}
	}
	return transcript.String()
}
