package integration

import (
	"context"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/term"
)

func (d deployment) review(t *testing.T, link, input string) string {
	t.Helper()
	text, err := d.terminal(t, link, password, input)
	if err != nil {
		t.Fatalf("terminal review: %v: %s", err, text)
	}
	return text
}

func (d deployment) terminal(t *testing.T, link, pass, input string) (string, error) {
	t.Helper()
	id := strings.TrimPrefix(strings.TrimPrefix(link, "clavigo access review "), "/approve/")
	if id == link && link != "" {
		t.Fatal("expected terminal review")
	}
	args := []string{"access", "review"}
	if id != "" {
		args = append(args, id)
	}
	env := []string{"CLAVIGO_OPERATOR_FILE=" + filepath.Join(filepath.Dir(d.socket), "operator.json")}
	if d.key == "" {
		env = []string{"HOME=" + d.socket}
	}
	return runTerminal(t, d.binary, env, pass, input, args...)
}

func runTerminal(t *testing.T, binary string, env []string, pass, input string, args ...string) (string, error) {
	t.Helper()
	return answerTerminal(t, binary, env, pass, func() string { return input }, args...)
}

func answerTerminal(t *testing.T, binary string, env []string, pass string, answer func() string, args ...string) (string, error) {
	t.Helper()
	return terminalAtPrompt(t, binary, env, pass, nil, answer, args...)
}

func terminalAtPrompt(t *testing.T, binary string, env []string, pass string, beforePassword func(), answer func() string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	before, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	// Wait for ReadPassword to disable echo before entering the test password.
	for pass != "" {
		current, e := term.GetState(int(master.Fd()))
		if e != nil || *before != *current || ctx.Err() != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if pass != "" {
		if beforePassword != nil {
			beforePassword()
		}
		io.WriteString(master, pass+"\n")
	}
	var output strings.Builder
	buf := make([]byte, 1024)
	sent := false
	for {
		n, e := master.Read(buf)
		output.Write(buf[:n])
		text := output.String()
		if !sent && (strings.Contains(text, "Rule numbers,") || strings.Contains(text, " or deny: ") || strings.Contains(text, "Serve for 30 minutes")) {
			io.WriteString(master, answer()+"\n")
			sent = true
		}
		if e != nil {
			break
		}
	}
	err = cmd.Wait()
	if pass != "" && strings.Contains(output.String(), pass) {
		t.Fatal("operator password echoed")
	}
	return output.String(), err
}
