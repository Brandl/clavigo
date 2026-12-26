package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Brandl/clavigo/internal/broker"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

const leaseName = "unlocked.json"

type localLease struct {
	Resources []string  `json:"resources"`
	Until     time.Time `json:"until"`
}

// A kernel lock, not a possibly stale file or PID, identifies a live owner.
func reserve(dir string, mode int) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), mode|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func running(dir string) (bool, error) {
	f, err := reserve(dir, unix.LOCK_SH)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, f.Close()
}

func selectResources(password []byte) ([]string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("no terminal; specify clavigo unlock NAME [NAME ...]")
	}
	defer tty.Close()
	choices, err := vault.UnlockChoices(password)
	if err != nil {
		return nil, err
	}
	if len(choices) == 0 {
		return nil, errors.New("no resources; register one with clavigo server resources add NAME HTTPS_ORIGIN --unlock")
	}
	for i, c := range choices {
		fmt.Fprintf(tty, "  %d. %s — %s\n", i+1, c.Name, c.Destination)
	}
	fmt.Fprint(tty, "Serve for 30 minutes (numbers separated by commas, Enter cancels): ")
	input := bufio.NewScanner(tty)
	if !input.Scan() || strings.TrimSpace(input.Text()) == "" {
		return nil, errors.New("cancelled; broker remains locked")
	}
	seen := map[int]bool{}
	var names []string
	for _, s := range strings.Split(input.Text(), ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 1 || n > len(choices) || seen[n] {
			return nil, errors.New("invalid selection; broker remains locked")
		}
		seen[n] = true
		names = append(names, choices[n-1].Name)
	}
	return names, nil
}

func unlockLocal(dir string, names []string, newOrigin string) error {
	for _, name := range names {
		if !credential.ValidName(name) {
			return errors.New("usage: clavigo unlock NAME [NAME ...]")
		}
	}
	if active, err := running(dir); err != nil {
		return err
	} else if active {
		return errors.New("already unlocked or starting; check clavigo status, then clavigo lock before changing resources")
	}
	password, err := credential.ReadMaster(false)
	if err != nil {
		return err
	}
	defer clear(password)
	if len(names) == 0 {
		names, err = selectResources(password)
		if err != nil {
			return err
		}
	}
	if newOrigin != "" {
		if err = vault.RegisterForUnlock(password, names[0], newOrigin); err != nil {
			return err
		}
	}
	err = startLocal(names, password)
	if err != nil && newOrigin != "" {
		return fmt.Errorf("API saved but unlock failed: %w; check clavigo status before retrying clavigo unlock %s", err, names[0])
	}
	return err
}

func startLocal(names []string, password []byte) error {
	// The child has no controlling terminal. Only descriptor 3 carries the password.
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	defer r.Close()
	_, err = w.Write(password)
	clear(password)
	w.Close()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, append([]string{"_serve"}, names...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.ExtraFiles = []*os.File{r}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if key != "CLAVIGO_SOCKET" && key != "CLAVIGO_PASSWORD_FD" && key != "CLAVIGO_VAULT" && key != "CLAVIGO_KEY_FILE" {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVIGO_PASSWORD_FD=3")
	ready, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	defer ready.Close()
	if err = cmd.Start(); err != nil {
		return err
	}
	timer := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	line, err := bufio.NewReader(ready).ReadString('\n')
	if !timer.Stop() || err != nil || !strings.HasPrefix(line, "Unlocked ") {
		cmd.Process.Kill()
		cmd.Wait()
		if msg, ok := strings.CutPrefix(line, "Error: "); ok {
			return errors.New(strings.TrimSpace(msg))
		}
		return errors.New("broker startup not confirmed; check clavigo status")
	}
	cmd.Process.Release()
	fmt.Print(line)
	if addr := os.Getenv("CLAVIGO_PROXY_LISTEN"); addr != "" {
		fmt.Println("Loopback HTTP application proxy enabled:", addr)
	}
	fmt.Println("Closing this terminal does not lock the broker. Run clavigo lock to stop it.")
	return nil
}

// The lease contains no key, password or bearer. Removing it requests shutdown
// without exposing a management endpoint to application or session tokens.
func serveLocal(socket string, names []string) error {
	dir := filepath.Dir(socket)
	guard, err := reserve(dir, unix.LOCK_EX)
	if err != nil {
		return fmt.Errorf("cannot reserve standalone broker: %w", err)
	}
	defer guard.Close()
	path := filepath.Join(dir, leaseName)
	for _, p := range []string{socket, os.Getenv("CLAVIGO_OPERATOR_FILE") + ".sock"} {
		if err := removeAbandonedSocket(p); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("unexpected standalone lease file")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Minute)
	defer stop()
	until, _ := ctx.Deadline()
	lease := localLease{names, until.UTC().Truncate(time.Second)}
	defer os.Remove(path)
	return broker.Serve(ctx, socket, names, func() error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		if err := errors.Join(json.NewEncoder(f).Encode(lease), f.Close()); err != nil {
			return err
		}
		go watchLease(ctx, stop, path, lease.Until)
		_, err = fmt.Fprintf(os.Stdout, "Unlocked %s until %s.\n", strings.Join(names, ", "), lease.Until.Format(time.RFC3339))
		os.Stdout.Close()
		return err
	})
}

// A crash can strand both Unix socket names. Only remove refused sockets
// under the standalone directory lock. Never replace a file or live listener.
func removeAbandonedSocket(path string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket %s", path)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		c.Close()
		return fmt.Errorf("socket already in use: %s", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	return os.Remove(path)
}

func watchLease(ctx context.Context, stop context.CancelFunc, path string, until time.Time) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := os.Lstat(path); err != nil || !time.Now().Before(until) {
				stop()
				return
			}
		}
	}
}

func lockLocal(dir string) error {
	active, err := running(dir)
	if err != nil {
		return err
	}
	if !active {
		fmt.Println("Standalone broker already locked.")
		return nil
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if err := os.Remove(filepath.Join(dir, leaseName)); err != nil && !os.IsNotExist(err) {
			return err
		}
		active, err = running(dir)
		if err != nil {
			return err
		}
		if !active {
			fmt.Println("Standalone broker locked. Grants and unexpired sessions are not revoked.")
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("lock not confirmed; check clavigo status and retry clavigo lock")
}

func localStatus(dir string, asJSON bool) error {
	active, err := running(dir)
	if err != nil {
		return err
	}
	state := struct {
		Mode     string      `json:"mode"`
		Vault    string      `json:"vault"`
		Identity string      `json:"identity"`
		Unlocked bool        `json:"unlocked"`
		Lease    *localLease `json:"lease,omitempty"`
	}{"standalone", filepath.Join(dir, "vault.db"), "local", active, nil}
	if active {
		data, err := os.ReadFile(filepath.Join(dir, leaseName))
		if err != nil || json.Unmarshal(data, &state.Lease) != nil || state.Lease == nil || len(state.Lease.Resources) == 0 || state.Lease.Until.IsZero() {
			return errors.New("broker state not confirmed; startup or shutdown may be in progress")
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(state)
	}
	fmt.Printf("Mode: standalone (trusted account, no agent isolation)\nVault: %s\nIdentity: local\n", state.Vault)
	if !active {
		fmt.Println("Broker: locked. You can still manage secrets and run trusted apps with your master password.")
		return nil
	}
	fmt.Printf("Broker: unlocked until %s\nResources: %s\nCheck permissions with clavigo access list. Stop with clavigo lock.\n", state.Lease.Until.Format(time.RFC3339), strings.Join(state.Lease.Resources, ", "))
	return nil
}
