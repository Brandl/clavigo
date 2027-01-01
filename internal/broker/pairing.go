package broker

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
)

// Both pairing and enrolled connections require the current machine profile.
// Direct HTTP additionally requires a verified chain to an enrolled leaf.
func verifyMachinePeer(state tls.ConnectionState) error {
	invalid := errors.New("expected a self-signed Ed25519 machine certificate")
	if len(state.PeerCertificates) != 1 {
		return invalid
	}
	if _, err := grant.VerifyCertificate(state.PeerCertificates[0]); err != nil {
		return invalid
	}
	return nil
}

func (b *broker) pair(_ *http.Server, conn *tls.Conn, _ http.Handler) {
	defer conn.Close()
	if conn.ConnectionState().NegotiatedProtocol != credential.PairingProtocol {
		return
	}
	p, err := b.binding.BeginPairing(conn.ConnectionState().PeerCertificates[0])
	if err != nil {
		return
	}
	defer b.binding.CancelPairing(p)
	if conn.SetDeadline(time.Now().Add(10*time.Second)) != nil || grant.VerifyMachine(conn) != nil || conn.SetDeadline(p.Expires) != nil {
		return
	}
	if _, err := fmt.Fprintln(conn, p.Code); err != nil {
		return
	}
	// Close abandoned requests promptly. Only the original connection can
	// finish, by returning the digest of its new bearer after host approval.
	var digest [sha256.Size]byte
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, digest[:])
		read <- err
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-read:
			return
		case <-tick.C:
			approved, err := b.binding.PairingApproved(p)
			if err != nil {
				return
			}
			if !approved {
				continue
			}
			if _, err := fmt.Fprintln(conn, "approved"); err != nil || <-read != nil {
				return
			}
			var pin grant.Digest
			if b.operator != nil {
				pin = b.authority.Identity.Pin()
			}
			if b.binding.FinishPairing(p, digest[:], pin) == nil {
				fmt.Fprintf(conn, "paired %x\n", pin)
			}
			return
		}
	}
}
