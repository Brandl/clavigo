package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

func TestPairingProof(t *testing.T) {
	secret, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	uri := Public(secret).URI()
	for _, uris := range [][]*url.URL{nil, {nil}, {uri, uri}, {(Key{}).URI()}, {{Scheme: "urn", Opaque: "clavigo:recipient:v1:bad"}}} {
		if _, err := MachineKey(&x509.Certificate{URIs: uris}); err == nil {
			t.Fatal("accepted missing, invalid or ambiguous key")
		}
	}
	cert := func(client bool) tls.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if client {
			leaf.URIs = []*url.URL{uri}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			leaf.DNSNames = []string{"bakery.example"}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: parsed}
	}
	s, c := cert(false), cert(true)
	roots := x509.NewCertPool()
	roots.AddCert(s.Leaf)
	roots.AddCert(c.Leaf)
	proto := []string{credential.PairingProtocol}
	srv := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: proto, Certificates: []tls.Certificate{s}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert}
	cli := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: proto, Certificates: []tls.Certificate{c}, RootCAs: roots, ServerName: "bakery.example"}
	var captured [sealedSize]byte
	for _, mode := range []string{"valid", "wrong-key", "capture", "replay", "invalid-response"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			until := time.Now().Add(4 * time.Second)
			a.SetDeadline(until)
			b.SetDeadline(until)
			server := tls.Server(a, srv)
			client := tls.Client(b, cli)
			done := make(chan error, 1)
			go func() {
				defer a.Close()
				if err := server.Handshake(); err != nil {
					done <- err
					return
				}
				if mode == "replay" {
					_, err := server.Write(captured[:])
					done <- err
					return
				}
				done <- VerifyMachine(server)
			}()
			if err := client.Handshake(); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "valid":
				if err := ProveMachine(client, secret); err != nil {
					t.Fatal(err)
				}
			case "wrong-key":
				if ProveMachine(client, other) == nil {
					t.Fatal("accepted other private key")
				}
			case "replay":
				if ProveMachine(client, secret) == nil {
					t.Fatal("challenge accepted on another TLS connection")
				}
			default:
				if _, err := io.ReadFull(client, captured[:]); err != nil {
					t.Fatal(err)
				}
				if mode == "invalid-response" {
					if _, err := client.Write(make([]byte, challengeSize)); err != nil {
						t.Fatal(err)
					}
				}
			}
			b.Close()
			if err := <-done; (err == nil) != (mode == "valid" || mode == "replay") {
				t.Fatalf("unexpected verification: %v", err)
			}
		})
	}
}
