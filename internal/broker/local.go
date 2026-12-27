package broker

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/term"
)

// The broker holds its own TLS identity and trusts one operator certificate.
// The corresponding operator private key is never written to disk.
type operatorFile struct {
	Salt      []byte             `json:"salt"`
	Operator  []byte             `json:"operator_certificate"`
	Server    []byte             `json:"broker_certificate"`
	ServerKey ed25519.PrivateKey `json:"broker_private_key"`
}

const reviewHost = "review.clavigo.invalid"

func operatorKey(password, salt []byte) ed25519.PrivateKey {
	seed := argon2.IDKey(password, append([]byte("clavigo/v1/operator/"), salt...), 3, 64*1024, 4, ed25519.SeedSize)
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed)
}

func InitOperator(path string) error {
	var password []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "New operator password: ")
		p, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		password = p
	} else {
		input := bufio.NewScanner(os.Stdin)
		if input.Scan() {
			password = input.Bytes()
		}
		if err := input.Err(); err != nil {
			return err
		}
	}
	defer clear(password)
	return WriteOperator(path, password)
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
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("use an operator password of 12 to 1024 bytes")
	}
	user := operatorFile{Salt: make([]byte, 16)}
	rand.Read(user.Salt)
	client := operatorKey(password, user.Salt)
	defer clear(client)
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
	user.Operator, err = certificate(client, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return errors.Join(json.NewEncoder(f).Encode(user), f.Close())
}

func readOperator(path string) (operatorFile, error) {
	var user operatorFile
	info, err := os.Lstat(path)
	if err != nil {
		return user, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return user, errors.New("operator file must be an owner-only regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return user, err
	}
	defer clear(data)
	if json.Unmarshal(data, &user) != nil || len(user.Salt) != 16 || len(user.ServerKey) != ed25519.PrivateKeySize {
		return user, errors.New("invalid operator file")
	}
	return user, nil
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
	user, err := readOperator(path)
	if err != nil {
		return nil, err
	}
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
