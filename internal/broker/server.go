package broker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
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
	client, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 2)
	start := func(l net.Listener, h http.Handler) {
		s := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		context.AfterFunc(ctx, func() { s.Close() })
		go func() { errs <- s.Serve(l) }()
	}
	start(browser, operator)
	start(client, b.clientAPI())
	fmt.Fprintln(os.Stderr, "Listening on", socket)
	if err := <-errs; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
