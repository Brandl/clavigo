package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

const CurlUsage = "clavigo curl HTTPS_URL [-X METHOD] [-d JSON | --json JSON]"

// Curl translates one URL to the same registered route an application uses.
// Never dial the supplied URL or invoke an external curl executable.
func (e Endpoint) Curl(args []string) error {
	var raw, method string
	var body io.Reader
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		switch arg {
		case "-X", "--request":
			if method != "" || len(args) == 0 || args[0] == "" {
				return errors.New(CurlUsage)
			}
			method, args = args[0], args[1:]
		case "-d", "--data", "--json":
			if body != nil || len(args) == 0 || args[0] == "" {
				return errors.New(CurlUsage)
			}
			if args[0] == "@-" {
				body = io.LimitReader(os.Stdin, scope.MaxBody+1)
			} else {
				body = strings.NewReader(args[0])
			}
			args = args[1:]
		default:
			if raw != "" || arg == "" || strings.HasPrefix(arg, "-") {
				return errors.New(CurlUsage)
			}
			raw = arg
		}
	}
	if method == "" {
		method = "GET"
		if body != nil {
			method = "POST"
		}
	}
	u, err := credential.HTTPS(raw)
	if err != nil || strings.ContainsAny(raw, "?#%") {
		return errors.New("expected an HTTPS URL without user info, query, fragment or escapes")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	if !scope.ValidCall(method, u.Path) {
		return errors.New("unsupported method or path")
	}
	token, err := clientToken()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var payload []byte
	if body != nil {
		payload, err = io.ReadAll(io.LimitReader(body, scope.MaxBody+1))
		if err != nil || len(payload) > scope.MaxBody {
			return errors.New("cannot read bounded request body")
		}
		body = bytes.NewReader(payload)
	}
	resp, err := e.send(ctx, token, method, "/broker/"+u.Host+u.Path, body)
	if err == nil && e.Broker != "" && os.Getenv("CLAVIGO_SERVER_CERT") != "" && resp.StatusCode == http.StatusPreconditionRequired && resp.Header.Get("Clavigo-Offer") == "broker" && resp.Header.Get("Clavigo-Use") == "" {
		resp, err = e.dispatch(ctx, token, u, method, payload, resp)
		if errors.Is(err, errGrant) {
			return err
		}
	}
	if err != nil {
		return fmt.Errorf("broker connection failed; check the outcome before retrying: %w", err)
	}
	defer resp.Body.Close()
	if e.Broker != "" && resp.Header.Get("Clavigo-Use") != "committed" && resp.StatusCode/100 != 4 {
		return fmt.Errorf("broker gateway: %s; outcome unknown, check before retrying", resp.Status)
	}
	if resp.StatusCode/100 == 2 {
		if err := printResponse(resp.Body); err != nil {
			return fmt.Errorf("incomplete output; use consumed, check the outcome before retrying: %w", err)
		}
		return nil
	}
	if resp.Header.Get("Clavigo-Use") == "committed" {
		if resp.Header.Get("Clavigo-Upstream") == "response" {
			return fmt.Errorf("upstream: %s; use consumed", resp.Status)
		}
		return fmt.Errorf("dispatch failed: %s; use consumed, upstream outcome unknown", resp.Status)
	}
	message := "broker: " + resp.Status
	switch resp.StatusCode {
	case 400:
		message += "; check method, path and JSON body"
	case 401:
		message += "; check client credentials or session expiry"
	case 403:
		message += "; check clavigo access list"
		if name := resp.Header.Get("Clavigo-Resource"); credential.ValidName(name) {
			message += fmt.Sprintf("\nTo request this operation: clavigo access request %s --allow '%s %s'", name, method, u.Path)
		}
	case 404:
		message += "; unknown API route, check the registered host or alias"
	case 409:
		message += "; multiple accounts match, use a confirmed resource alias"
	}
	return errors.New(message)
}
