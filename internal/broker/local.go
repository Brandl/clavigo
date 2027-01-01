package broker

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"golang.org/x/crypto/argon2"
)

const reviewHost = "review.clavigo.invalid"

func operatorKey(password, salt []byte) ed25519.PrivateKey {
	seed := argon2.IDKey(password, append([]byte("clavigo/v1/operator/"), salt...), 3, 64*1024, 4, ed25519.SeedSize)
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed)
}

// CheckTransition rejects a valid but unrelated pending operator bundle.
// A password change must preserve the stable issuer, recovery and executor keys.
func CheckTransition(path, pending string) error {
	var pin grant.Digest
	for n, file := range []string{path, pending} {
		user, err := grant.LoadOperator(file)
		if err != nil {
			return err
		}
		defer clear(user.ServerKey)
		defer clear(user.Executor)
		if _, err = reviewTLS(user.Server, user.ServerKey, user.Operator, true); err != nil {
			return err
		}
		current := user.Authority.Identity.Pin()
		if n != 0 && current != pin {
			return errors.New("pending owner authority does not match")
		}
		pin = current
	}
	return nil
}

// CheckOperator proves the password controls this identity before replacing it.
func CheckOperator(path string, password []byte) error {
	user, err := grant.LoadOperator(path)
	if err != nil {
		return err
	}
	defer clear(user.ServerKey)
	defer clear(user.Executor)
	key := operatorKey(password, user.Salt)
	defer clear(key)
	if _, err = reviewTLS(user.Server, user.ServerKey, user.Operator, true); err != nil {
		return err
	}
	if _, err = reviewTLS(user.Operator, key, user.Server, false); err != nil {
		return err
	}
	return user.Authority.Check(password)
}

func certificate(key ed25519.PrivateKey, usage x509.ExtKeyUsage) ([]byte, error) {
	now := time.Now()
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "Clavigo operator"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	if usage == x509.ExtKeyUsageServerAuth {
		cert.Subject.CommonName = reviewHost
		cert.DNSNames = []string{reviewHost}
	}
	return x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
}

func WriteOperator(path string, password []byte) error {
	executor, err := grant.Generate()
	if err != nil {
		return err
	}
	raw, err := executor.Bytes()
	if err != nil {
		return err
	}
	defer clear(raw)
	authority, err := grant.NewAuthority(grant.Public(executor), password)
	if err != nil {
		return err
	}
	return writeOwner(path, password, raw, authority)
}

// A password change replaces the login proof, not either participant's
// long-lived grant identity. Publish the entire bundle via the pending file.
func RewrapOperator(path, dest string, old, next []byte) error {
	user, err := grant.ReadOperator(path)
	if err != nil {
		return err
	}
	defer clear(user.ServerKey)
	defer clear(user.Executor)
	authority, err := user.Authority.Rewrap(old, next)
	if err != nil {
		return errors.New("cannot rewrap owner keys; original files unchanged")
	}
	return writeOwner(dest, next, user.Executor, authority)
}

func writeOwner(path string, password, executor []byte, authority grant.Authority) error {
	user := grant.Operator{Salt: make([]byte, 16), Executor: executor, Authority: authority}
	rand.Read(user.Salt)
	client := operatorKey(password, user.Salt)
	defer clear(client)
	var err error
	user.Operator, err = certificate(client, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	return installOperator(path, user)
}

// The review listener's private TLS key is generated only on its own host.
func installOperator(path string, user grant.Operator) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(key)
	user.ServerKey = key
	user.Server, err = certificate(key, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	return saveOperator(path, user)
}

func saveOperator(path string, user grant.Operator) error {
	if !user.ValidAuthority() {
		return errors.New("invalid owner or executor identity")
	}
	data, err := json.Marshal(user)
	if err != nil {
		return err
	}
	defer clear(data)
	return credential.WriteNew(path, data)
}

// Only the two locally provisioned leaf certificates are trusted. No system
// roots, password exchange, certificate issuance service or session resumption.
func reviewTLS(cert []byte, key ed25519.PrivateKey, peer []byte, server bool) (*tls.Config, error) {
	own, err := x509.ParseCertificate(cert)
	if err != nil {
		return nil, err
	}
	pub, ok := own.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, key.Public().(ed25519.PublicKey)) {
		return nil, errors.New("incorrect operator password or mismatched certificate")
	}
	trusted, err := x509.ParseCertificate(peer)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(trusted)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key, Leaf: own}}}
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
	} else {
		cfg.ServerName = reviewHost
		cfg.RootCAs = roots
	}
	return cfg, nil
}

func (b *broker) localListener(path string) (net.Listener, error) {
	user, err := grant.ReadOperator(path)
	if err != nil {
		return nil, err
	}
	defer clear(user.Executor)
	cfg, err := reviewTLS(user.Server, user.ServerKey, user.Operator, true)
	if err != nil {
		return nil, err
	}
	if b.direct {
		b.operator, err = x509.ParseCertificate(user.Operator)
		if err != nil {
			return nil, err
		}
		b.operatorSalt = user.Salt
		b.authority = user.Authority
		if b.keyless {
			// These bindings require an independent paired reviewer. Do not
			// expose a second, host-only review path or create its socket.
			clear(user.ServerKey)
			b.executor, err = grant.Private(user.Executor, b.authority.Identity.Executor)
			return nil, err
		}
	}
	socket := path + ".sock"
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(socket, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	return tls.NewListener(listener, cfg), nil
}
