package credential

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"time"
)

// PublicCertificate accepts an exact leaf, never a CA, chain or private key.
func PublicCertificate(file string, usage x509.ExtKeyUsage) (*x509.Certificate, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := Read(f)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	invalid := errors.New("expected one currently valid public leaf certificate with the required TLS usage")
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || cert.IsCA || !slices.Contains(cert.ExtKeyUsage, usage) || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		return nil, invalid
	}
	return cert, nil
}
