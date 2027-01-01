package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/Brandl/clavigo/internal/grant"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

func AuthorityPin() (grant.Digest, error) {
	file := os.Getenv("CLAVIGO_MACHINE_FILE")
	if !filepath.IsAbs(file) || os.Getenv("CLAVIGO_SERVER_CERT") == "" {
		return grant.Digest{}, errors.New("expected a paired machine")
	}
	raw, err := credential.ReadPrivate(filepath.Join(filepath.Dir(file), "authority.pin"))
	if err != nil || len(raw) != 32 || grant.Digest(raw) == (grant.Digest{}) {
		return grant.Digest{}, errors.New("machine not paired with an operator authority")
	}
	return grant.Digest(raw), nil
}

func machineCertificate(file string) (tls.Certificate, error) {
	data, err := credential.ReadPrivate(file)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(data)
	pair, err := tls.X509KeyPair(data, data)
	if err != nil || pair.Leaf == nil {
		return tls.Certificate{}, errors.New("expected a machine certificate and matching private key in one PEM file")
	}
	return pair, nil
}

// A server can complete ordinary TLS without asking for the configured client
// certificate. Refuse that connection before net/http writes the bearer.
func machineTLS(file string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		pair, err := machineCertificate(file)
		if err != nil {
			return nil, err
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
		if path, pinned := os.LookupEnv("CLAVIGO_SERVER_CERT"); pinned {
			leaf, err := credential.PublicCertificate(path, x509.ExtKeyUsageServerAuth)
			if err != nil {
				return nil, err
			}
			dialer.Config.RootCAs = x509.NewCertPool()
			dialer.Config.RootCAs.AddCert(leaf)
			dialer.Config.VerifyConnection = func(state tls.ConnectionState) error {
				if !state.PeerCertificates[0].Equal(leaf) {
					return errors.New("unexpected broker certificate")
				}
				return nil
			}
		}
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
