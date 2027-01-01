package client

import (
	"bytes"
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
	reason := flags.String("reason", "", "reason for access")
	asJSON := flags.Bool("json", false, "print the approved grant as JSON")
	_, text, err := scope.Options(flags, args, reason)
	if err != nil {
		return err
	}
	return e.exchange("/access/"+name, "/decision/", text, nil, nil, func(body io.Reader) error { return showAccess(body, *asJSON, true) })
}

const signatureRoute = "/signature/"

func (e Endpoint) exchange(create, redeem, proposal string, args []string, contribute func(string, io.Reader) ([]byte, error), consume func(io.Reader) error) error {
	token, err := clientToken()
	if err != nil {
		return err
	}
	if len(proposal) > 512 && strings.HasPrefix(create, "/disclosures/") {
		return errors.New("reason exceeds 512 bytes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	post := func(path, body string) (*http.Response, error) {
		return e.send(ctx, token, http.MethodPost, path, strings.NewReader(body))
	}
	created, err := post(create, proposal)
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
	id := path.Base(link.Path)
	if redeem == signatureRoute && (!credential.ValidName(id) || created.Header.Get("Location") != "/approve/"+id) {
		return errors.New("invalid signing review location; collection not attempted")
	}
	if strings.HasPrefix(created.Header.Get("Location"), "/approve/") {
		fmt.Fprintln(os.Stderr, "Waiting for approval: clavigo access review")
		fmt.Fprintln(os.Stderr, "Request ID:", id)
	} else {
		fmt.Fprintln(os.Stderr, "Waiting for approval:", link)
	}
	// Unix arguments cannot contain NUL. Keep the report out of HTTP headers.
	command := strings.Join(credential.CommandArgs(created.Header.Get("Clavigo-Audit-Commands"), args), "\x00")
	if len(command) > credential.MaxCommand {
		return errors.New("command report exceeds 64 KiB; collection not attempted")
	}
	uncertain := func(err error) error {
		if err != nil && redeem == signatureRoute {
			return fmt.Errorf("signature outcome uncertain; check the audit before retrying: %w", err)
		}
		return err
	}
	resp, err := post(redeem+id, command)
	if err != nil {
		return uncertain(err)
	}
	if resp.StatusCode == http.StatusAccepted && redeem == signatureRoute && contribute != nil {
		inner, err := contribute(id, resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		defer clear(inner)
		resp, err = e.send(ctx, token, http.MethodPost, redeem+id+"/complete", bytes.NewReader(inner))
		if err != nil {
			return uncertain(err)
		}
	}
	defer resp.Body.Close()
	if resp.Header.Get("Clavigo-Decision") == "rejected" {
		switch resp.StatusCode {
		case http.StatusGone:
			if redeem == signatureRoute {
				return errors.New("signing approval expired or no longer valid")
			}
			return errors.New("approval expired")
		case http.StatusForbidden:
			return errors.New("operator denied request")
		case http.StatusConflict:
			return errors.New("approval already used")
		}
	}
	if resp.StatusCode != http.StatusOK {
		return uncertain(fmt.Errorf("request failed: %s", resp.Status))
	}
	return uncertain(consume(resp.Body))
}
