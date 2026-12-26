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
	id := strings.TrimPrefix(strings.TrimPrefix(link, "clavigo review "), "/approve/")
	if id == link {
		t.Fatal("expected terminal review")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, d.binary, "review", id)
	cmd.Env = []string{"CLAVIGO_OPERATOR_FILE=" + filepath.Join(filepath.Dir(d.socket), "operator.json")}
	if d.key == "" {
		cmd.Env = []string{"HOME=" + d.socket}
	}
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
	for {
		current, e := term.GetState(int(master.Fd()))
		if e != nil || *before != *current || ctx.Err() != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	io.WriteString(master, pass+"\n")
	var output strings.Builder
	buf := make([]byte, 1024)
	sent := false
	for {
		n, e := master.Read(buf)
		output.Write(buf[:n])
		text := output.String()
		if !sent && (strings.Contains(text, "Rule numbers,") || strings.Contains(text, " or deny: ")) {
			io.WriteString(master, input+"\n")
			sent = true
		}
		if e != nil {
			break
		}
	}
	err = cmd.Wait()
	if strings.Contains(output.String(), pass) {
		t.Fatal("operator password echoed")
	}
	return output.String(), err
}
