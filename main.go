package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
)

const usage = `usage: clavigo server NAME HTTPS_URL
       clavigo request NAME`

var resourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 || !resourceName.MatchString(args[1]) {
		return errors.New(usage)
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	token := os.Getenv("CLAVIGO_CLIENT_TOKEN")
	if socket == "" || !bearerToken.MatchString(token) {
		return errors.New("set CLAVIGO_SOCKET and CLAVIGO_CLIENT_TOKEN")
	}
	path := "/resources/" + args[1]
	switch {
	case args[0] == "server" && len(args) == 3:
		handler, err := relay(path, args[2], token, os.Getenv("CLAVIGO_UPSTREAM_TOKEN"))
		if err != nil {
			return err
		}
		return serve(socket, handler)
	case args[0] == "request" && len(args) == 2:
		return request(socket, path, token)
	default:
		return errors.New(usage)
	}
}

func serve(socket string, handler http.Handler) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	context.AfterFunc(ctx, func() { server.Close() })
	fmt.Fprintln(os.Stderr, "Listening on", socket)
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func request(socket, path, token string) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://clavigo"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("request failed: %s", resp.Status)
	}
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}
