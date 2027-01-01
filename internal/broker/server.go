package broker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/storage"
)

func Serve(parent context.Context, socket string, args []string, ready func() error) error {
	lock, err := storage.ServiceLock(false)
	if err != nil {
		return err
	}
	defer lock.Close()
	b, err := newBroker(args)
	if err != nil {
		return err
	}
	defer b.binding.Close()
	var listener net.Listener
	local := os.Getenv("CLAVIGO_OPERATOR_FILE")
	_, tlsFile := os.LookupEnv("CLAVIGO_TLS_FILE")
	if b.direct != tlsFile || b.direct && (socket != "" || os.Getenv("CLAVIGO_PROXY_LISTEN") != "") {
		return errors.New("configure CLAVIGO_TLS_LISTEN and CLAVIGO_TLS_FILE together without a client socket or application proxy")
	}
	if b.api() && len(b.routes.signers) > 0 && local == "" {
		return errors.New("signing requires terminal review with CLAVIGO_OPERATOR_FILE")
	}
	if len(args) == 0 && !b.keyless {
		if local != "" || os.Getenv("CLAVIGO_OIDC_ISSUER") != "" {
			return errors.New("project-only mode uses host grants, not an operator listener")
		}
	} else if (local == "") == (os.Getenv("CLAVIGO_OIDC_ISSUER") == "") {
		return errors.New("set exactly one of CLAVIGO_OPERATOR_FILE or CLAVIGO_OIDC_ISSUER")
	} else if local != "" {
		listener, err = b.localListener(local)
		if err != nil {
			return err
		}
	} else {
		addr := os.Getenv("CLAVIGO_LISTEN")
		if addr == "" {
			addr = "127.0.0.1:8787"
		}
		if host, _, err := net.SplitHostPort(addr); err != nil || host != "127.0.0.1" {
			return errors.New("CLAVIGO_LISTEN must be 127.0.0.1:PORT")
		}
		listener, err = net.Listen("tcp4", addr)
		if err != nil {
			return err
		}
		b.origin = "http://" + listener.Addr().String()
	}
	var operator http.Handler
	if listener != nil {
		defer listener.Close()
		operator, err = b.operatorUI()
		if err != nil {
			return err
		}
	}
	var proxy net.Listener
	if addr := os.Getenv("CLAVIGO_PROXY_LISTEN"); addr != "" {
		if !b.api() || len(b.routes.bindings) == 0 {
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
	var client net.Listener
	if b.direct {
		client, err = b.directListener()
	} else {
		client, err = net.Listen("unix", socket)
	}
	if err != nil {
		return err
	}
	defer client.Close()
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 3)
	start := func(l net.Listener, h http.Handler) {
		s := &http.Server{Handler: h, ReadTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
		if b.direct && l == client {
			s.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){credential.PairingProtocol: b.pair}
		}
		context.AfterFunc(ctx, func() { s.Close() })
		go func() { errs <- s.Serve(l) }()
	}
	if listener != nil {
		start(listener, operator)
	}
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
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(os.Stderr, "Listening on", client.Addr())
	}
	if err := <-errs; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
