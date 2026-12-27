// The macOS platform verifier ignores SSL_CERT_FILE. Only the integration
// build includes this file. Use Go's verifier with the test server certificates
// instead of installing them in the system trust store.
//go:debug x509usefallbackroots=1

package main

import (
	"crypto/x509"
	"os"
)

func init() {
	file, ok := os.LookupEnv("TEST_HTTPS_ROOTS")
	if !ok {
		return
	}
	roots := x509.NewCertPool()
	data, err := os.ReadFile(file)
	if err != nil || !roots.AppendCertsFromPEM(data) {
		panic("cannot load HTTPS fixture certificates")
	}
	x509.SetFallbackRoots(roots)
}
