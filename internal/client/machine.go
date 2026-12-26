package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// A server can complete ordinary TLS without asking for the configured client
// certificate. Refuse that connection before net/http writes the bearer.
func machineTLS(file string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		data, err := credential.ReadPrivate(file)
		if err != nil {
			return nil, err
		}
		defer clear(data)
		pair, err := tls.X509KeyPair(data, data)
		if err != nil || pair.Leaf == nil {
			return nil, errors.New("expected a machine certificate and matching private key in one PEM file")
		}
		now := time.Now()
		if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
			return nil, errors.New("machine certificate expired or not yet valid")
		}
		presented := false
		dialer := tls.Dialer{Config: &tls.Config{
			MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
				if err := req.SupportsCertificate(&pair); err != nil {
					return nil, err
				}
				presented = true
				return &pair, nil
			},
		}}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		conn, err := dialer.DialContext(ctx, network, address)
		if err == nil && !presented {
			conn.Close()
			return nil, errors.New("gateway did not request the machine certificate; bearer not sent")
		}
		return conn, err
	}
}
