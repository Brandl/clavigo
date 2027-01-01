package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// ReviewTransport holds the parent bearer for one terminal invocation only.
type ReviewTransport struct {
	origin, token, machine string
	Key                    ed25519.PrivateKey
}

func (e Endpoint) Operator() (*ReviewTransport, []byte, error) {
	return e.operatorChallenge("/operator/salt", 16, 16, "operator review unavailable; use a paired parent with --operator and a terminal review broker")
}

func (e Endpoint) InitialOperator() (*ReviewTransport, []byte, error) {
	return e.operatorChallenge("/operator/initial", 16+32, 1024, "no initial owner migration offered to this machine; change an existing password on the vault host")
}

func (e Endpoint) operatorChallenge(route string, minSize, maxSize int, refusal string) (*ReviewTransport, []byte, error) {
	machine := os.Getenv("CLAVIGO_MACHINE_FILE")
	if e.Broker == "" || machine == "" || os.Getenv("CLAVIGO_SERVER_CERT") == "" {
		return nil, nil, errors.New("operator review requires a pinned direct connection")
	}
	token, err := clientToken()
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := e.send(ctx, token, "GET", route, nil)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	salt, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxSize)+1))
	if resp.StatusCode != http.StatusOK || err != nil || len(salt) < minSize || len(salt) > maxSize {
		return nil, nil, errors.New(refusal)
	}
	return &ReviewTransport{origin: e.Broker, token: token, machine: machine}, salt, nil
}

func (t *ReviewTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Preconnect so the proof can be placed in the headers before net/http
	// writes them. The transport must neither redial nor reuse this connection.
	var conn net.Conn
	handedOff := false
	defer func() {
		if !handedOff {
			if req.Body != nil {
				req.Body.Close()
			}
			if conn != nil {
				conn.Close()
			}
		}
	}()
	if req.URL.Scheme+"://"+req.URL.Host != t.origin || len(t.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid operator request")
	}
	conn, err := machineTLS(t.machine)(req.Context(), "tcp", net.JoinHostPort(req.URL.Hostname(), port(req.URL.Port())))
	if err != nil {
		return nil, err
	}
	state := conn.(*tls.Conn).ConnectionState()
	challenge, err := credential.ReviewChallenge(&state)
	if err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+t.token)
	r.Header.Set("Clavigo-Operator", hex.EncodeToString(ed25519.Sign(t.Key, challenge)))
	transport := &http.Transport{DisableKeepAlives: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	handedOff = true
	return transport.RoundTrip(r)
}

func port(value string) string {
	if value == "" {
		return "443"
	}
	return value
}
