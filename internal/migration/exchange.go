package migration

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

func localPair(path string) (tls.Certificate, error) {
	raw, err := credential.ReadPrivate(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(raw)
	return tls.X509KeyPair(raw, raw)
}

// Exchange accepts one connection on the stopped service's explicit address.
// Never start a broker, accept a second peer, or read the destination key.
func (p SigningPlan) Exchange(source, key string, anchor, sig []byte) error {
	op, err := grant.ReadOperator(os.Getenv("CLAVIGO_OPERATOR_FILE"))
	if err != nil {
		return err
	}
	clear(op.ServerKey)
	clear(op.Executor)
	if !p.approved(op.Authority.Identity, anchor, sig) {
		return errCustody
	}
	server, err := localPair(os.Getenv("CLAVIGO_TLS_FILE"))
	if err != nil {
		return err
	}
	addr, err := net.ResolveTCPAddr("tcp", os.Getenv("CLAVIGO_TLS_LISTEN"))
	if err != nil || addr.IP.IsUnspecified() || len(addr.IP) == 0 || (!addr.IP.IsPrivate() && !addr.IP.IsLoopback() && !tailnet.Contains(addr.IP)) {
		return errCustody
	}
	listener, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = listener.SetDeadline(time.Unix(p.Expires, 0)); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Waiting for approved requester at", listener.Addr())
	raw, err := listener.Accept()
	if err != nil {
		return err
	}
	defer raw.Close()
	listener.Close()
	send, err := p.Coordinator(raw, server)
	if err != nil {
		return err
	}
	return p.ConvertSigning(source, key, anchor, sig, func(k grant.SigningKey, outer []byte) ([]byte, error) {
		return send(StagedOffer{Plan: p, Identity: op.Authority.Identity, Signature: sig, Resource: k.Resource, Outer: outer})
	})
}

var _, tailnet, _ = net.ParseCIDR("100.64.0.0/10")

// JoinSigning uses the local pairing files, never a remote-supplied certificate
// or key. No bearer or password is sent to the offline conversion process.
func JoinSigning(address, dir string, anchor []byte) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil || host == "" || !filepath.IsAbs(dir) {
		return errCustody
	}
	machine, err := localPair(filepath.Join(dir, "machine.pem"))
	if err != nil {
		return err
	}
	client, err := grant.VerifyCertificate(machine.Leaf)
	if err != nil {
		return err
	}
	raw, err := credential.ReadPrivate(filepath.Join(dir, "recipient.key"))
	if err != nil {
		return err
	}
	worker, err := grant.Private(raw, client)
	clear(raw)
	if err != nil {
		return err
	}
	pin, err := credential.ReadPrivate(filepath.Join(dir, "authority.pin"))
	if err != nil || len(pin) != 32 {
		return errCustody
	}
	data, err := credential.ReadPrivate(filepath.Join(dir, "server.crt"))
	if err != nil {
		return err
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return errCustody
	}
	server, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	return Participate(conn, host, server, machine, worker, grant.Digest(pin), anchor)
}
