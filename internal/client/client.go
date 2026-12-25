package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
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

func exchange(socket, create, redeem, reason string, consume func(io.Reader) error) error {
	token := os.Getenv("CLAVIGO_CLIENT_TOKEN")
	if file := os.Getenv("CLAVIGO_CLIENT_TOKEN_FILE"); file != "" {
		if token != "" {
			return errors.New("choose one client token source")
		}
		value, err := credential.ReadFile(file)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(value))
	}
	if !credential.ValidToken(token) {
		return errors.New("set CLAVIGO_CLIENT_TOKEN or CLAVIGO_CLIENT_TOKEN_FILE")
	}
	if len(reason) > 512 {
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
