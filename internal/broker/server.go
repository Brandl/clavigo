package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func Serve(socket, name string, target []string) error {
	b, err := newBroker(name, target)
	if err != nil {
		return err
	}
	if b.binding != nil {
		defer b.binding.Close()
	}
	addr := os.Getenv("CLAVIGO_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8787"
	}
	if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
		return errors.New("CLAVIGO_LISTEN must be 127.0.0.1:PORT")
	}
	browser, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	defer browser.Close()
	b.origin = "http://" + browser.Addr().String()
	operator, err := b.operatorUI()
	if err != nil {
		return err
	}
	var proxy net.Listener
	if addr := os.Getenv("CLAVIGO_PROXY_LISTEN"); addr != "" {
		if !b.api() {
			return errors.New("CLAVIGO_PROXY_LISTEN requires an API resource")
		}
		if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
			return errors.New("CLAVIGO_PROXY_LISTEN must be 127.0.0.1:PORT")
		}
		proxy, err = net.Listen("tcp4", addr)
		if err != nil {
			return err
		}
		defer proxy.Close()
	}
	client, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 3)
	start := func(l net.Listener, h http.Handler) {
		s := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		context.AfterFunc(ctx, func() { s.Close() })
		go func() { errs <- s.Serve(l) }()
	}
	start(browser, operator)
	start(client, b.clientAPI())
	if proxy != nil {
		call := b.authenticated(b.call)
		host := proxy.Addr().String()
		start(proxy, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The application listener never exposes session issuance, review or management.
			if r.Host != host || !strings.HasPrefix(r.RequestURI, "/broker/") || r.URL.Path != r.RequestURI {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			call(w, r)
		}))
		fmt.Fprintln(os.Stderr, "Application proxy on http://"+host+"/broker/")
	}
	fmt.Fprintln(os.Stderr, "Listening on", socket)
	if err := <-errs; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
