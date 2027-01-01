package broker

import (
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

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
	// Apply the same current certificate profile to enrollment and every
	// reconnect. A matching historical certificate and token are insufficient.
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{pair}, VerifyConnection: verifyMachinePeer}
	// Only the pairing protocol accepts an as-yet unregistered leaf. TLS
	// verifies possession; this connection can never carry an HTTP request.
	pairing := cfg.Clone()
	pairing.NextProtos = []string{credential.PairingProtocol}
	pairing.ClientAuth = tls.RequireAnyClientCert
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Equal(hello.SupportedProtos, pairing.NextProtos) {
			return pairing, nil
		}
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
