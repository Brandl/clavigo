package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
	"golang.org/x/term"
)

const AgentHint = "Agent guide: clavigo help agents"

func (e Endpoint) control(token, method, path string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := e.send(ctx, token, method, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s: %s", path, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func (e Endpoint) Identity() (scope.Context, error) {
	var c scope.Context
	token, err := clientToken()
	if err != nil {
		return c, err
	}
	return e.identity(token)
}
func (e Endpoint) identity(token string) (scope.Context, error) {
	var c scope.Context
	data, err := e.control(token, "GET", "/status", nil)
	if err != nil {
		return c, err
	}
	if json.Unmarshal(data, &c) != nil || !credential.ValidName(c.Client) {
		return c, errors.New("invalid broker status")
	}
	return c, nil
}

func (e Endpoint) Status(asJSON bool) error {
	c, err := e.Identity()
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(struct {
			Mode string `json:"mode"`
			Endpoint
			scope.Context
		}{"connected", e, c})
	}
	address := "Socket: " + e.Socket
	if e.Broker != "" {
		address = "Broker: " + e.Broker
	}
	fmt.Printf("Mode: connected\n%s\n%s\n", address, contextLine(c))
	return nil
}

func (e Endpoint) permissions() ([]byte, error) {
	token, err := clientToken()
	if err != nil {
		return nil, err
	}
	return e.control(token, "GET", "/access", nil)
}

func (e Endpoint) List(asJSON bool) error {
	data, err := e.permissions()
	if err != nil {
		return err
	}
	return showAccess(bytes.NewReader(data), asJSON, false)
}

// Only the launcher's explicit directory map participates in discovery. Never
// read commands, credentials or grants from a checkout. Nearest ancestor wins.
func discover() (string, error) {
	raw := os.Getenv("CLAVIGO_PROJECTS")
	if raw == "" {
		return "", nil
	}
	var dirs map[string]string
	if json.Unmarshal([]byte(raw), &dirs) != nil || dirs == nil {
		return "", errors.New("expected CLAVIGO_PROJECTS to map absolute directories to project names")
	}
	for dir, name := range dirs {
		if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !credential.ValidName(name) {
			return "", errors.New("invalid project directory or name")
		}
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	for {
		if project := dirs[dir]; project != "" {
			return project, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", nil
		}
		dir = parent
	}
}

func (e Endpoint) Session(args []string, shell bool) error {
	flags := flag.NewFlagSet("run --session", flag.ContinueOnError)
	project := flags.String("project", "", "authorized project")
	isolated := flags.Bool("isolated", false, "suppress all inherited grants")
	duration := flags.Duration("duration", time.Hour, "session lifetime (1s to 24h)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *isolated && *project != "" || *duration < time.Second || *duration > 24*time.Hour {
		return errors.New("choose --project or --isolated and a duration between 1s and 24h")
	}
	command := flags.Args()
	if shell {
		if len(command) != 0 {
			return errors.New("use run --session -- COMMAND to launch a program")
		}
		program := os.Getenv("SHELL")
		if program == "" {
			program = "/bin/sh"
		}
		if !filepath.IsAbs(program) {
			return errors.New("SHELL must be an absolute path")
		}
		command = []string{program}
	} else if len(command) == 0 {
		return errors.New("expected run --session -- COMMAND")
	}
	token, err := clientToken()
	if err != nil {
		return err
	}
	if !*isolated && *project == "" {
		*project, err = discover()
		if err != nil {
			return err
		}
	}
	body, _ := json.Marshal(struct {
		Project  string
		Isolated bool
		Duration string
	}{*project, *isolated, duration.String()})
	session, err := e.control(token, "POST", "/sessions", body)
	if err != nil {
		return err
	}
	if !credential.ValidToken(string(session)) {
		return errors.New("invalid session response")
	}
	end := func() error {
		_, err := e.control(string(session), "DELETE", "/sessions/current", nil)
		return err
	}
	if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) {
		data, err := e.control(string(session), "GET", "/access", nil)
		var state scope.Access
		if err != nil || json.Unmarshal(data, &state) != nil {
			_ = end()
			return errors.New("could not confirm session context")
		}
		fmt.Fprintln(os.Stderr, contextLine(state.Context))
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CLAVIGO_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	destination := "CLAVIGO_SOCKET=" + e.Socket
	if e.Broker != "" {
		destination = "CLAVIGO_BROKER=" + e.Broker
		for _, key := range []string{"CLAVIGO_MACHINE_FILE", "CLAVIGO_SERVER_CERT"} {
			if file := os.Getenv(key); file != "" {
				cmd.Env = append(cmd.Env, key+"="+file)
			}
		}
	}
	cmd.Env = append(cmd.Env, destination, "CLAVIGO_CLIENT_TOKEN="+string(session))
	// Keep the launcher alive long enough to revoke the session on interrupt.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	runErr := cmd.Start()
	if runErr == nil {
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case runErr = <-done:
		case sig := <-signals:
			_ = cmd.Process.Signal(sig)
			_ = end()
			signal.Stop(signals)
			return <-done
		}
	}
	if endErr := end(); endErr != nil {
		fmt.Fprintln(os.Stderr, "Could not confirm session cleanup:", endErr)
		fmt.Fprintln(os.Stderr, AgentHint)
	}
	return runErr
}
