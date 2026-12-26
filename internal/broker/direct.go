package broker

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/Brandl/clavigo/internal/credential"
)

// A native listener replaces the client socket. The proxy cannot terminate
// this connection, and enrollment is checked again for each HTTP request.
func (b *broker) directListener() (net.Listener, error) {
	addr, err := netip.ParseAddrPort(os.Getenv("CLAVIGO_TLS_LISTEN"))
	file := os.Getenv("CLAVIGO_TLS_FILE")
	if err != nil || !filepath.IsAbs(file) || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() {
		return nil, errors.New("set CLAVIGO_TLS_LISTEN to a specific IP:PORT and CLAVIGO_TLS_FILE to an absolute server PEM path")
	}
	ip := addr.Addr().Unmap()
	if !ip.IsPrivate() && !ip.IsLoopback() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return nil, errors.New("direct TLS requires a private, tailnet or loopback address")
	}
	data, err := credential.ReadPrivate(file)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{pair}}
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		roots, err := b.binding.MachineRoots()
		if err != nil {
			return nil, err
		}
		next := cfg.Clone()
		next.ClientCAs = roots
		return next, nil
	}
	return tls.Listen("tcp", addr.String(), cfg)
}
