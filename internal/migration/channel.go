package migration

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
)

// A one-shot offline update channel, not a broker route. The caller owns the
// connection and closes it on any error. Never resume or retry an exchange.
const migrationProtocol = "clavigo-offline-signing/1"
const maxOffer = 64 << 10

func handshake(conn *tls.Conn) error {
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	if err := conn.Handshake(); err != nil {
		return err
	}
	s := conn.ConnectionState()
	if s.NegotiatedProtocol != migrationProtocol || s.DidResume || len(s.PeerCertificates) == 0 {
		return errCustody
	}
	return nil
}

// Coordinator authenticates the exact paired machine before disclosing the plan.
func (p SigningPlan) Coordinator(raw net.Conn, server tls.Certificate) (func(StagedOffer) ([]byte, error), error) {
	conn := tls.Server(raw, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{migrationProtocol}, SessionTicketsDisabled: true, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAnyClientCert})
	if err := handshake(conn); err != nil {
		return nil, err
	}
	peer := conn.ConnectionState().PeerCertificates[0]
	if _, err := grant.VerifyCertificate(peer); err != nil || peer.Subject.CommonName != p.Worker || sha256.Sum256(peer.Raw) != p.WorkerCertificate {
		return nil, errCustody
	}
	return func(o StagedOffer) ([]byte, error) {
		b, err := json.Marshal(o)
		if err != nil || len(b) > maxOffer {
			return nil, errCustody
		}
		if _, err = conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)); err != nil {
			return nil, err
		}
		inner := make([]byte, grant.SigningContributionSize)
		if _, err = io.ReadFull(conn, inner); err != nil {
			clear(inner)
			return nil, err
		}
		return inner, nil
	}, nil
}

// Participate accepts exactly one ordered set of roles from the pinned server.
// Machine, recipient, pin, hostname and root come from local trusted files.
func Participate(raw net.Conn, host string, server *x509.Certificate, machine tls.Certificate, worker hpke.PrivateKey, pin grant.Digest, anchor []byte) error {
	if server == nil || machine.Leaf == nil {
		return errCustody
	}
	roots := x509.NewCertPool()
	roots.AddCert(server)
	conn := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{migrationProtocol}, ServerName: host, RootCAs: roots, Certificates: []tls.Certificate{machine}})
	if err := handshake(conn); err != nil {
		return err
	}
	if !bytes.Equal(conn.ConnectionState().PeerCertificates[0].Raw, server.Raw) {
		return errCustody
	}
	var digest grant.Digest
	for j := range 3 {
		var n uint32
		if binary.Read(conn, binary.BigEndian, &n) != nil || n == 0 || n > maxOffer {
			return errCustody
		}
		data := make([]byte, n)
		var o StagedOffer
		if _, err := io.ReadFull(conn, data); err != nil || json.Unmarshal(data, &o) != nil || len(o.Plan.Roles) != 3 || o.Plan.Roles[j].Resource != o.Resource {
			return errCustody
		}
		if j == 0 {
			digest = o.Plan.Digest()
		} else if digest != o.Plan.Digest() {
			return errCustody
		}
		inner, err := o.Contribute(pin, machine.Leaf, worker, anchor)
		if err != nil {
			return err
		}
		_, err = conn.Write(inner)
		clear(inner)
		if err != nil {
			return err
		}
	}
	return nil
}
