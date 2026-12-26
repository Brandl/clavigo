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

func unixTransport(socket string) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
}

func Request(socket, name, reason string) error {
	return exchange(socket, "/requests/"+name, "/redeem/", reason, printResponse)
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
		value, err := credential.ReadFile(file)
		if err != nil {
			return "", err
		}
		token = strings.TrimSpace(string(value))
	}
	if !credential.ValidToken(token) {
		return "", errors.New("set CLAVIGO_CLIENT_TOKEN or CLAVIGO_CLIENT_TOKEN_FILE")
	}
	return token, nil
}

func Access(socket, name string, args []string) error {
	flags := flag.NewFlagSet("access request", flag.ContinueOnError)
	duration := flags.String("duration", "5m", "grant lifetime or permanent")
	uses := flags.String("uses", "1", "total calls or unlimited")
	reason := flags.String("reason", "", "reason for access")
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
	return exchange(socket, "/access/"+name, "/decision/", text, printResponse)
}

func Call(socket, name, method, path string) error {
	if !scope.ValidCall(method, path) {
		return errors.New("invalid API method or path")
	}
	token, err := clientToken()
	if err != nil {
		return err
	}
	var body io.Reader
	if method != "GET" && method != "DELETE" {
		body = io.LimitReader(os.Stdin, scope.MaxBody+1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://clavigo/broker/"+name+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := unixTransport(socket).RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("API call failed: %s", resp.Status)
	}
	return printResponse(resp.Body)
}

func exchange(socket, create, redeem, reason string, consume func(io.Reader) error) error {
	token, err := clientToken()
	if err != nil {
		return err
	}
	if len(reason) > 512 && !strings.HasPrefix(create, "/access/") {
		return errors.New("reason exceeds 512 bytes")
	}
	transport := unixTransport(socket)
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Minute)
	defer cancel()
	post := func(path, body string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://clavigo"+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return transport.RoundTrip(req)
	}
	if create != "" {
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
		fmt.Fprintln(os.Stderr, "Waiting for approval:", link)
		redeem += path.Base(link.Path)
	}
	resp, err := post(redeem, "")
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

func Resume(socket, id string) error { return exchange(socket, "", "/redeem/"+id, "", printResponse) }
