package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
	"golang.org/x/sys/unix"
)

type ownerProposal struct {
	Certificate []byte
	Authority   grant.Authority
}

// ProposeOwner is available only against the temporary migration listener.
// A normal broker never offers this route, even to an existing operator.
func ProposeOwner(e client.Endpoint) error {
	transport, challenge, err := e.InitialOperator()
	if err != nil {
		return err
	}
	cert := challenge[48:]
	var password []byte
	if len(cert) == 0 {
		fmt.Fprintln(os.Stderr, "Initial operator for", e.Broker, "— confirm this migration with the administrator first.")
		password, err = credential.NewPassword()
	} else {
		fmt.Fprintln(os.Stderr, "Provision grant keys for the existing operator on", e.Broker, "without changing the password.")
		password, err = credential.ReadMaster(false)
	}
	if err != nil {
		return err
	}
	defer clear(password)
	transport.Key = operatorKey(password, challenge[:16])
	defer clear(transport.Key)
	if len(cert) == 0 {
		cert, err = certificate(transport.Key, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return err
		}
	} else {
		old, err := x509.ParseCertificate(cert)
		if err != nil || !transport.Key.Public().(ed25519.PublicKey).Equal(old.PublicKey) {
			return errors.New("existing operator authentication failed")
		}
	}
	authority, err := grant.NewAuthority(grant.Key(challenge[16:48]), password)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(ownerProposal{cert, authority})
	if err != nil {
		return err
	}
	proposal := append(bytes.Clone(challenge), payload...)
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
func (b *broker) initialHandler(name string, offers chan<- initialOwner, executor grant.Key, salt, prior []byte) http.Handler {
	challenge := make([]byte, 16+len(executor))
	if len(prior) == 0 {
		rand.Read(challenge[:16])
	} else {
		copy(challenge, salt)
	}
	copy(challenge[16:], executor[:])
	challenge = append(challenge, prior...)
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
			w.Write(challenge)
			return
		}
		if r.Method != "POST" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
		if err != nil || !bytes.HasPrefix(data, challenge) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var proposal ownerProposal
		payload := data[len(challenge):]
		if json.Unmarshal(payload, &proposal) != nil || !proposal.Authority.Valid(executor) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := json.Marshal(proposal)
		if err != nil || !bytes.Equal(canonical, payload) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		der := proposal.Certificate
		if len(prior) != 0 && !bytes.Equal(der, prior) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.IsCA || cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil || !validOperatorProof(r, cert) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		offer := initialOwner{reviewer, operatorFile{Salt: challenge[:16], Operator: der, Authority: proposal.Authority}, fmt.Sprintf("%x", sha256.Sum256(data))}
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
	old, err := priorOperator(path)
	if err != nil {
		return err
	}
	defer clear(old.ServerKey)
	dest := path
	if old.digest() != "" {
		dest = path + ".scoped"
	}
	for _, file := range []string{dest, path + ".pending", path + ".sock", dest + ".pending", dest + ".sock"} {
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
	if err := directSettings(); err != nil {
		return err
	}
	binding, err := vault.OwnerRegistration()
	if err != nil {
		return err
	}
	defer binding.Close()
	b := &broker{direct: true, binding: binding, routes: &apiRoutes{}}
	if !b.binding.CanMigrateOwner(name, old.digest()) {
		return errors.New("expected a legacy vault without an owner and an eligible paired --operator machine")
	}
	executor, err := grant.Generate()
	if err != nil {
		return err
	}
	listener, err := b.directListener(false)
	if err != nil {
		return err
	}
	offers := make(chan initialOwner)
	srv := http.Server{Handler: b.initialHandler(name, offers, grant.Public(executor), old.Salt, old.Operator), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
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
	proposal.user.Executor, err = executor.Bytes()
	if err != nil {
		return err
	}
	defer clear(proposal.user.Executor)
	installed := false
	err = b.binding.ProvisionOwner(proposal.reviewer, old.digest(), proposal.digest, func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if old.digest() == "" {
			if err := installOperator(dest, proposal.user); err != nil {
				return err
			}
		} else {
			proposal.user.Server, proposal.user.ServerKey = old.Server, old.ServerKey
			if err := saveOperator(dest, proposal.user); err != nil {
				return err
			}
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
		return errors.Join(err, os.Remove(dest))
	}
	if err == nil {
		fmt.Fprintf(tty, "Operator provisioned at %q. Preserve the original configuration and verify before activation.\n", dest)
	}
	return err
}
