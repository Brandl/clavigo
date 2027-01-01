package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// The full certificate fingerprint reviewed during pairing covers the HPKE
// recipient. The TLS signing key never doubles as the decryption key.
const machineURI = "urn:clavigo:recipient:v1:"

func (k Key) URI() *url.URL {
	return &url.URL{Scheme: "urn", Opaque: strings.TrimPrefix(machineURI, "urn:") + hex.EncodeToString(k[:])}
}

func MachineKey(cert *x509.Certificate) (Key, error) {
	var k Key
	if cert == nil || len(cert.URIs) != 1 || cert.URIs[0] == nil {
		return k, errDenied
	}
	raw := cert.URIs[0].String()
	suffix, ok := strings.CutPrefix(raw, machineURI)
	if !ok || len(suffix) != hex.EncodedLen(len(k)) {
		return k, errDenied
	}
	if _, err := hex.Decode(k[:], []byte(suffix)); err != nil || k == (Key{}) || raw != k.URI().String() {
		return Key{}, errDenied
	}
	return k, nil
}

// VerifyCertificate checks the current machine profile. Enrollment and
// proof of private key possession are separate requirements.
func VerifyCertificate(peer *x509.Certificate) (Key, error) {
	key, err := MachineKey(peer)
	if err != nil {
		return Key{}, errDenied
	}
	if _, ok := peer.PublicKey.(ed25519.PublicKey); !ok || len(peer.Raw) > 2048 || peer.IsCA ||
		!bytes.Equal(peer.RawIssuer, peer.RawSubject) || !credential.ValidMachineName(peer.Subject.CommonName) ||
		peer.NotAfter.Sub(peer.NotBefore) > 367*24*time.Hour || peer.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(peer.ExtKeyUsage) != 1 || peer.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		peer.CheckSignature(peer.SignatureAlgorithm, peer.RawTBSCertificate, peer.Signature) != nil {
		return Key{}, errDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	if _, err = peer.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return Key{}, err
	}
	return key, nil
}

// Pairing uses a fixed-size HPKE challenge on the original authenticated TLS
// stream. Bind it to that connection so neither a new connection nor an outer
// grant envelope can be submitted to the client as a pairing challenge.
const challengeSize = 32
const sealedSize = 32 + challengeSize + 16 // X25519 encapsulation + plaintext + GCM tag

func pairingContext(state tls.ConnectionState) ([]byte, error) {
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != credential.PairingProtocol || state.DidResume || !state.HandshakeComplete {
		return nil, errDenied
	}
	return state.ExportKeyingMaterial("EXPORTER-Clavigo-recipient-pairing-v3", nil, 32)
}

func VerifyMachine(conn *tls.Conn) error {
	state := conn.ConnectionState()
	info, err := pairingContext(state)
	if err != nil || len(state.PeerCertificates) != 1 {
		return errDenied
	}
	k, err := MachineKey(state.PeerCertificates[0])
	if err != nil {
		return errDenied
	}
	var challenge, reply [challengeSize]byte
	rand.Read(challenge[:])
	defer clear(challenge[:])
	defer clear(reply[:])
	data, err := seal(k, info, challenge[:])
	if err != nil || len(data) != sealedSize {
		return errDenied
	}
	if _, err = conn.Write(data); err != nil {
		return err
	}
	if _, err = io.ReadFull(conn, reply[:]); err != nil || subtle.ConstantTimeCompare(challenge[:], reply[:]) != 1 {
		return errDenied
	}
	return nil
}

func ProveMachine(conn *tls.Conn, k hpke.PrivateKey) error {
	info, err := pairingContext(conn.ConnectionState())
	if err != nil {
		return errDenied
	}
	var data [sealedSize]byte
	if _, err = io.ReadFull(conn, data[:]); err != nil {
		return err
	}
	answer, err := open(k, info, data[:])
	defer clear(answer)
	if err != nil || len(answer) != challengeSize {
		return errDenied
	}
	_, err = conn.Write(answer)
	return err
}
