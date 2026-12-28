package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

// ProposeOwner is available only against the temporary migration listener.
// A normal broker never offers this route, even to an existing operator.
func ProposeOwner(e client.Endpoint) error {
	transport, salt, err := e.InitialOperator()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Initial operator for", e.Broker, "— confirm this migration with the administrator first.")
	password, err := credential.NewPassword()
	if err != nil {
		return err
	}
	transport.Key = operatorKey(password, salt)
	clear(password)
	defer clear(transport.Key)
	cert, err := certificate(transport.Key, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	proposal := append(bytes.Clone(salt), cert...)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", e.Broker+"/operator/initial", bytes.NewReader(proposal))
	if err != nil {
		return err
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return errors.New("operator proposal outcome unknown; check with the administrator before retrying")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return errors.New("initial operator proposal refused")
	}
	fmt.Printf("Pending administrator verification. Share this fingerprint independently.\nOperator SHA-256: %x\n", sha256.Sum256(proposal))
	return nil
}

type initialOwner struct {
	reviewer *vault.Reviewer
	user     operatorFile
	digest   string
}

// This listener serves only a single public enrollment proposal. It cannot
// pair clients, serve resources or activate an identity over the network.
func (b *broker) initialHandler(name string, offers chan<- initialOwner) http.Handler {
	salt := make([]byte, 16)
	rand.Read(salt)
	mux := http.NewServeMux()
	mux.HandleFunc("/operator/initial", b.authenticated(func(w http.ResponseWriter, r *http.Request, c scope.Context) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "close")
		reviewer := &vault.Reviewer{Device: c.Client, Peer: r.TLS.PeerCertificates[0]}
		if !c.Enrolled || c.Session != "" || c.Client != name || !b.binding.CanReview(reviewer) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == "GET" {
			w.Write(salt)
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if err != nil || !bytes.HasPrefix(data, salt) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		der := data[len(salt):]
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil || !validOperatorProof(r, cert) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		offer := initialOwner{reviewer, operatorFile{Salt: salt, Operator: der}, fmt.Sprintf("%x", sha256.Sum256(data))}
		select {
		case offers <- offer:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusConflict)
		}
	}))
	return mux
}

func MigrateOwner(name, path string) error {
	if !credential.ValidMachineName(name) || os.Getenv("CLAVIGO_TLS_LISTEN") == "" {
		return errors.New("initial enrollment requires a named paired operator device and direct TLS settings")
	}
	for _, file := range []string{path, path + ".pending", path + ".sock"} {
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			return errors.New("operator path in use; never replace an existing identity")
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("initial operator registration requires a trusted host terminal")
	}
	defer tty.Close()
	lock, err := vault.ServiceLock(true)
	if err != nil {
		return err
	}
	defer lock.Close()
	k, err := vault.LegacyOwnerKey()
	if err != nil {
		return err
	}
	k.Clear()
	b, err := newBroker(nil)
	if err != nil {
		return err
	}
	defer b.binding.Close()
	if !b.binding.CanMigrateOwner(name) {
		return errors.New("expected a legacy vault without an owner and an eligible paired --operator machine")
	}
	listener, err := b.directListener(false)
	if err != nil {
		return err
	}
	offers := make(chan initialOwner)
	srv := http.Server{Handler: b.initialHandler(name, offers), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	fmt.Fprintf(tty, "Waiting on %s for %s (5 minutes). Run clavigo passwd on that paired machine.\n", listener.Addr(), name)
	var proposal initialOwner
	select {
	case proposal = <-offers:
	case err = <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
	if err = srv.Shutdown(ctx); err != nil {
		return err
	}
	fmt.Fprintf(tty, "Machine: %s\nCertificate SHA-256: %x\nEnter the operator SHA-256 supplied independently by its owner, or deny: ", name, sha256.Sum256(proposal.reviewer.Peer.Raw))
	deadline, _ := ctx.Deadline()
	for {
		if ctx.Err() != nil || time.Until(deadline) <= 0 {
			return context.DeadlineExceeded
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(tty.Fd()), Events: unix.POLLIN}}, max(0, int(time.Until(deadline).Milliseconds())))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return context.DeadlineExceeded
		}
		break
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 65)).ReadString('\n')
	if err != nil || line != proposal.digest+"\n" || ctx.Err() != nil {
		return errors.New("operator fingerprint missing, expired or mismatched; nothing installed")
	}
	installed := false
	err = b.binding.InitialOwner(proposal.reviewer, proposal.digest, func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := installOperator(path, proposal.user); err != nil {
			return err
		}
		installed = true
		parent, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer parent.Close()
		return parent.Sync()
	})
	if err != nil && installed {
		return errors.Join(err, os.Remove(path))
	}
	if err == nil {
		fmt.Fprintln(tty, "Operator registered. Restart the broker with the reviewed configuration.")
	}
	return err
}
