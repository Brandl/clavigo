package client

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

// Endpoint is selected once, before reading credentials or starting a session.
type Endpoint struct {
	Socket string `json:"socket,omitempty"`
	Broker string `json:"broker,omitempty"`
}

// One round trip, without environment proxies, redirects or connection reuse.
// A GET can spend the last use of a grant even if its response is lost.
func (e Endpoint) send(ctx context.Context, token, method, route string, body io.Reader) (*http.Response, error) {
	origin := e.Broker
	transport := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second}
	if file := os.Getenv("CLAVIGO_MACHINE_FILE"); file != "" {
		transport.DialTLSContext = machineTLS(file)
	}
	if origin == "" {
		origin = "http://clavigo"
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", e.Socket)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+route, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return transport.RoundTrip(req)
}

func printResponse(body io.Reader) error {
	_, err := io.Copy(os.Stdout, body)
	return err
}

func clientToken() (string, error) {
	token := os.Getenv("CLAVIGO_CLIENT_TOKEN")
	if file := os.Getenv("CLAVIGO_CLIENT_TOKEN_FILE"); file != "" {
		if token != "" {
			return "", errors.New("choose one client token source")
		}
		read := credential.ReadFile
		if os.Getenv("CLAVIGO_BROKER") != "" {
			read = credential.ReadPrivate
		}
		value, err := read(file)
		if err != nil {
			return "", err
		}
		token = strings.TrimSpace(string(value))
		clear(value)
	}
	if !credential.ValidToken(token) {
		return "", errors.New("set CLAVIGO_CLIENT_TOKEN or CLAVIGO_CLIENT_TOKEN_FILE")
	}
	return token, nil
}

func (e Endpoint) Access(name string, args []string) error {
	flags := flag.NewFlagSet("access request", flag.ContinueOnError)
	duration := flags.String("duration", "5m", "grant lifetime or permanent")
	uses := flags.String("uses", "1", "total calls or unlimited")
	reason := flags.String("reason", "", "reason for access")
	asJSON := flags.Bool("json", false, "print the approved grant as JSON")
	var rules []string
	flags.Func("allow", "METHOD /path", func(rule string) error { rules = append(rules, rule); return nil })
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || len(rules) == 0 {
		return errors.New("specify each permission with --allow 'METHOD /path'")
	}
	args = append([]string{*duration, *uses, *reason}, rules...)
	for _, arg := range args {
		if strings.Contains(arg, "\n") {
			return errors.New("expected one line per argument")
		}
	}
	text := strings.Join(args, "\n")
	if _, err := scope.Parse(text); err != nil {
		return err
	}
	return e.exchange("/access/"+name, "/decision/", text, nil, func(body io.Reader) error { return showAccess(body, *asJSON, true) })
}

func (e Endpoint) exchange(create, redeem, reason string, args []string, consume func(io.Reader) error) error {
	token, err := clientToken()
	if err != nil {
		return err
	}
	if len(reason) > 512 && !strings.HasPrefix(create, "/access/") {
		return errors.New("reason exceeds 512 bytes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	post := func(path, body string) (*http.Response, error) {
		return e.send(ctx, token, http.MethodPost, path, strings.NewReader(body))
	}
	created, err := post(create, reason)
	if err != nil {
		return err
	}
	created.Body.Close()
	if created.StatusCode != http.StatusCreated {
		return fmt.Errorf("request failed: %s", created.Status)
	}
	link, err := created.Location()
	if err != nil {
		return err
	}
	if strings.HasPrefix(created.Header.Get("Location"), "/approve/") {
		fmt.Fprintln(os.Stderr, "Waiting for approval: clavigo review")
		fmt.Fprintln(os.Stderr, "Request ID:", path.Base(link.Path))
	} else {
		fmt.Fprintln(os.Stderr, "Waiting for approval:", link)
	}
	// Unix arguments cannot contain NUL. Keep the report out of HTTP headers.
	command := strings.Join(credential.CommandArgs(created.Header.Get("Clavigo-Audit-Commands"), args), "\x00")
	if len(command) > credential.MaxCommand {
		return errors.New("command report exceeds 64 KiB; collection not attempted")
	}
	resp, err := post(redeem+path.Base(link.Path), command)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.Header.Get("Clavigo-Decision") == "rejected" {
		switch resp.StatusCode {
		case http.StatusGone:
			return errors.New("approval expired")
		case http.StatusForbidden:
			return errors.New("operator denied request")
		case http.StatusConflict:
			return errors.New("approval already used")
		}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("request failed: %s", resp.Status)
	}
	return consume(resp.Body)
}
