package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

// A private parent pipe simulates the out-of-band public certificate exchange.
// TLS authenticates the two subprocess endpoints. This is not a public route.
type fixtureWorker struct {
	cert *x509.Certificate
	conn net.Conn
	enc  *json.Encoder
	dec  *json.Decoder
}
type fixturePacket struct{ Label, Sealed []byte }

func (w *fixtureWorker) contribute(info, sealed []byte) ([]byte, error) {
	if err := w.enc.Encode(fixturePacket{info, sealed}); err != nil {
		return nil, err
	}
	var inner []byte
	if err := w.dec.Decode(&inner); err != nil {
		return nil, err
	}
	if len(inner) == 0 {
		return nil, ErrPermission
	}
	return inner, nil
}

func fixtureLeaf(t *testing.T, recipient *url.URL) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	if recipient != nil {
		leaf.Subject = pkix.Name{CommonName: "worker"}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		leaf.URIs = []*url.URL{recipient}
	} else {
		leaf.DNSNames = []string{"broker.example"}
		leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: priv, Leaf: parsed}
}

func fixtureRoots(t *testing.T, raw []byte) *x509.CertPool {
	t.Helper()
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}

func TestCustodyWorker(t *testing.T) {
	if os.Getenv("CLAVIGO_FIXTURE_WORKER") != "yes" {
		t.Skip("subprocess only")
	}
	var server []byte
	if err := json.NewDecoder(os.Stdin).Decode(&server); err != nil {
		t.Fatal(err)
	}
	key, err := grant.Generate()
	if err != nil {
		t.Fatal(err)
	}
	client := fixtureLeaf(t, grant.Public(key).URI())
	if err = json.NewEncoder(os.Stdout).Encode(client.Leaf.Raw); err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{credential.PairingProtocol}, RootCAs: fixtureRoots(t, server), Certificates: []tls.Certificate{client}, ServerName: "broker.example"}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", os.Getenv("CLAVIGO_FIXTURE_ADDR"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(40 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err = grant.ProveMachine(conn, key); err != nil {
		t.Fatal(err)
	}
	in, out := json.NewDecoder(conn), json.NewEncoder(conn)
	for {
		var req fixturePacket
		if err = in.Decode(&req); err != nil {
			t.Fatal(err)
		}
		if req.Label == nil {
			return
		}
		if !bytes.HasPrefix(req.Label, []byte("clavigo/disposable-custody/v1/")) {
			t.Fatal("wrong fixture purpose")
		}
		inner, err := hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), req.Label, req.Sealed)
		// Only nested X25519 envelopes, never a seed, may leave this process.
		if err != nil || len(inner) != 32+ed25519.SeedSize+16 {
			clear(inner)
			inner = nil
		}
		err = out.Encode(inner)
		clear(inner)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func startFixtureWorker(t *testing.T) *fixtureWorker {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer ln.Close()
	must(ln.SetDeadline(time.Now().Add(8 * time.Second)))
	server := fixtureLeaf(t, nil)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCustodyWorker$")
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"CLAVIGO_FIXTURE_WORKER=yes", "CLAVIGO_FIXTURE_ADDR=" + ln.Addr().String()}
	raw, err := json.Marshal(server.Leaf.Raw)
	must(err)
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.StdoutPipe()
	must(err)
	must(cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	var client []byte
	must(json.NewDecoder(out).Decode(&client))
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{credential.PairingProtocol}, ClientCAs: fixtureRoots(t, client), ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{server}}
	socket, err := ln.Accept()
	must(err)
	conn := tls.Server(socket, cfg)
	must(conn.SetDeadline(time.Now().Add(40 * time.Second)))
	must(conn.Handshake())
	must(grant.VerifyMachine(conn))
	peer := conn.ConnectionState().PeerCertificates[0]
	if !bytes.Equal(peer.Raw, client) {
		t.Fatal("unexpected requester certificate")
	}
	w := &fixtureWorker{peer, conn, json.NewEncoder(conn), json.NewDecoder(conn)}
	t.Cleanup(func() {
		if err := w.enc.Encode(fixturePacket{}); err != nil {
			t.Error(err)
		}
		w.conn.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	return w
}
