package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

func control(socket, token, method, path string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://clavigo"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := unixTransport(socket).RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s: %s", path, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func List(socket string) error {
	token, err := clientToken()
	if err != nil {
		return err
	}
	data, err := control(socket, token, "GET", "/access", nil)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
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

func Session(socket string, args []string) error {
	flags := flag.NewFlagSet("session run", flag.ContinueOnError)
	project := flags.String("project", "", "authorized project")
	isolated := flags.Bool("isolated", false, "suppress all inherited grants")
	duration := flags.Duration("duration", time.Hour, "session lifetime (1s to 24h)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() == 0 || *isolated && *project != "" || *duration < time.Second || *duration > 24*time.Hour {
		return errors.New("expected session run [--project NAME | --isolated] [--duration 1h] -- COMMAND")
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
	session, err := control(socket, token, "POST", "/sessions", body)
	if err != nil {
		return err
	}
	if !credential.ValidToken(string(session)) {
		return errors.New("invalid session response")
	}
	cmd := exec.Command(flags.Arg(0), flags.Args()[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "CLAVIGO_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "CLAVIGO_SOCKET="+socket, "CLAVIGO_CLIENT_TOKEN="+string(session))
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
			_, _ = control(socket, string(session), "DELETE", "/sessions/current", nil)
			signal.Stop(signals)
			return <-done
		}
	}
	_, endErr := control(socket, string(session), "DELETE", "/sessions/current", nil)
	if endErr != nil {
		fmt.Fprintln(os.Stderr, "Could not confirm session cleanup:", endErr)
	}
	return runErr
}
