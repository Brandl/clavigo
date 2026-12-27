package credential

import (
	"crypto/tls"
	"errors"
)

// ReviewChallenge is specific to one TLS connection. Both endpoints require
// one HTTP request per connection. Never sign a challenge supplied by a peer.
func ReviewChallenge(state *tls.ConnectionState) ([]byte, error) {
	if state == nil || state.Version != tls.VersionTLS13 || state.DidResume {
		return nil, errors.New("operator review requires fresh TLS 1.3")
	}
	return state.ExportKeyingMaterial("EXPORTER-Clavigo-operator-review-v1", nil, 32)
}
