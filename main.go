package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
)

const usage = `usage: clavigo init OPERATOR_FILE
       clavigo server NAME --vault
       clavigo server NAME HTTPS_URL
       clavigo server NAME --disclose-file PATH
       clavigo request NAME [--reason TEXT]
       clavigo resume APPROVAL_ID
       clavigo run --secret NAME:VARIABLE -- COMMAND [ARG...]
       clavigo materialize NAME PATH
` + managementUsage

var resourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)
var bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && (args[0] == "vault" || args[0] == "secrets" || args[0] == "resources") {
		return manage(args)
	}
	if len(args) == 2 && args[0] == "init" {
		return initOperator(args[1])
	}
	if len(args) < 2 || (args[0] != "run" && !resourceName.MatchString(args[1])) {
		return errors.New(usage)
	}
	socket := os.Getenv("CLAVIGO_SOCKET")
	if socket == "" {
		return errors.New("set CLAVIGO_SOCKET inside a private directory")
	}
	switch {
	case args[0] == "server":
		return serve(socket, args[1], args[2:])
	case args[0] == "run" && len(args) >= 5 && args[1] == "--secret" && args[3] == "--":
		return runWithSecret(socket, args[2], args[4:])
	case args[0] == "materialize" && len(args) == 3:
		return materialize(socket, args[1], args[2])
	case args[0] == "resume" && len(args) == 2:
		return exchange(socket, "", "/redeem/"+args[1], "", printResponse)
	case args[0] == "request" && len(args) == 2:
		return request(socket, args[1], "")
	case args[0] == "request" && len(args) == 4 && args[2] == "--reason":
		return request(socket, args[1], args[3])
	default:
		return errors.New(usage)
	}
}

func serve(socket, name string, target []string) error {
	b, err := newBroker(name, target)
	if err != nil {
		return err
	}
	if b.binding != nil {
		defer b.binding.db.Close()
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
