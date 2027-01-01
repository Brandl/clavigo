package client

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

func dialPairing(origin string, machine tls.Certificate) (*tls.Conn, error) {
	u, err := credential.HTTPS(origin)
	if err != nil || !credential.ValidOrigin(origin) {
		return nil, errors.New("expected an HTTPS broker origin without a path")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{credential.PairingProtocol}, Certificates: []tls.Certificate{machine}}
	// Use an explicit CA bundle exclusively, including on macOS where the
	// system verifier would otherwise ignore SSL_CERT_FILE.
	if file, ok := os.LookupEnv("SSL_CERT_FILE"); ok {
		if !filepath.IsAbs(file) {
			return nil, errors.New("SSL_CERT_FILE must be an absolute path")
		}
		roots, err := os.ReadFile(file)
		cfg.RootCAs = x509.NewCertPool()
		if err != nil || !cfg.RootCAs.AppendCertsFromPEM(roots) {
			return nil, errors.New("cannot load trusted certificates from SSL_CERT_FILE")
		}
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(u.Hostname(), port), cfg)
}

type MachineFiles struct {
	MachinePEM, ServerCert, Token, RecipientKey, AuthorityPin []byte
}

// Pair authenticates the broker before presenting a newly generated public
// leaf. Only a digest of the local bearer crosses the pairing connection.
func Pair(origin, name string) (*MachineFiles, error) {
	if !credential.ValidMachineName(name) {
		return nil, errors.New("invalid machine name; use --name NAME with up to 63 letters, digits, hyphens or underscores, starting with a letter or digit")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	recipient, err := grant.Generate()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		URIs: []*url.URL{grant.Public(recipient).URI()}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		return nil, err
	}
	conn, err := dialPairing(origin, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	peer := state.PeerCertificates[0]
	if state.NegotiatedProtocol != credential.PairingProtocol || peer.IsCA || !slices.Contains(peer.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return nil, errors.New("expected a direct pairing broker with a serverAuth leaf")
	}
	if err := conn.SetDeadline(time.Now().Add(credential.PairingWindow)); err != nil {
		return nil, err
	}
	if err := grant.ProveMachine(conn, recipient); err != nil {
		return nil, errors.New("machine recipient verification failed; check both pairing versions and broker availability")
	}
	in := bufio.NewScanner(io.LimitReader(conn, 128))
	if !in.Scan() || !credential.ValidPairingCode(in.Text()) {
		return nil, errors.New("pairing unavailable; check the machine name and broker capacity")
	}
	fmt.Fprintf(os.Stderr, "Machine: %s\nCertificate SHA-256: %x\nPairing code: %s\nWaiting for administrator approval (5 minutes)...\n", name, sha256.Sum256(der), in.Text())
	if !in.Scan() || in.Text() != "approved" {
		return nil, errors.New("pairing expired or interrupted before approval")
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	recipientKey, err := recipient.Bytes()
	if err != nil {
		return nil, err
	}
	token := []byte(rand.Text() + rand.Text())
	digest := sha256.Sum256(token)
	if _, err := conn.Write(digest[:]); err != nil || !in.Scan() || !strings.HasPrefix(in.Text(), "paired ") {
		clear(token)
		clear(recipientKey)
		return nil, errors.New("pairing outcome unknown; check clavigo machines list before retrying")
	}
	pin, err := hex.DecodeString(strings.TrimPrefix(in.Text(), "paired "))
	if err != nil || len(pin) != sha256.Size {
		clear(token)
		clear(recipientKey)
		return nil, errors.New("invalid pairing authority; check machine enrollment")
	}
	machine := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	machine = append(machine, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})...)
	server := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Raw})
	return &MachineFiles{MachinePEM: machine, ServerCert: server, Token: token, RecipientKey: recipientKey, AuthorityPin: pin}, nil
}
