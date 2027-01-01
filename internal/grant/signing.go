package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/scope"
)

// X25519 encapsulation plus GCM tag at each of the two layers.
const SigningEnvelopeSize = ed25519.SeedSize + 2*(32+16)
const SigningContributionSize = ed25519.SeedSize + 32 + 16

// SigningKey describes a single certificate-bound managed key. Label commits
// to the original policy, public identity, stable secret ID and exact version.
// A managed key has no owner recovery envelope or plaintext delivery method.
type SigningKey struct {
	Authority, Label            Digest
	Resource, Revision, Machine string
	Client, Server              Key
	Public                      ed25519.PublicKey
}

func (k SigningKey) valid() bool {
	return credential.ValidName(k.Resource) && credential.ValidName(k.Revision) && credential.ValidMachineName(k.Machine) && len(k.Public) == ed25519.PublicKeySize && k.Authority != (Digest{}) && k.Label != (Digest{}) && k.Client != (Key{}) && k.Server != (Key{}) && k.Client != k.Server
}

func (k SigningKey) Seal(seed []byte) ([]byte, error) {
	if !k.valid() || len(seed) != ed25519.SeedSize {
		return nil, errDenied
	}
	private := ed25519.NewKeyFromSeed(seed)
	defer clear(private)
	if !bytes.Equal(private[ed25519.SeedSize:], k.Public) {
		return nil, errDenied
	}
	inner, err := seal(k.Server, message("sign/inner", k), seed)
	if err != nil {
		return nil, err
	}
	defer clear(inner)
	return seal(k.Client, k.RequesterContext(), inner)
}

// RequesterContext is public authenticated data, not a decryption key.
func (k SigningKey) RequesterContext() []byte { return message("sign/outer", k) }

func (k SigningKey) private(executor hpke.PrivateKey, inner []byte) (ed25519.PrivateKey, error) {
	if !k.valid() || executor == nil || Public(executor) != k.Server || len(inner) != SigningContributionSize {
		return nil, errDenied
	}
	seed, err := open(executor, message("sign/inner", k), inner)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errDenied
	}
	private := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(private[ed25519.SeedSize:], k.Public) {
		clear(private)
		return nil, errDenied
	}
	return private, nil
}

// VerifyStaged checks the original public identity without issuing a signature.
func (k SigningKey) VerifyStaged(executor hpke.PrivateKey, inner []byte) error {
	private, err := k.private(executor, inner)
	clear(private)
	return err
}

func (k SigningKey) Sign(executor hpke.PrivateKey, inner, payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > credential.MaxSignBytes {
		return nil, errDenied
	}
	private, err := k.private(executor, inner)
	if err != nil {
		return nil, err
	}
	defer clear(private)
	return ed25519.Sign(private, payload), nil
}

// Review is the exact snapshot displayed by the terminal and reconstructed
// under the pending-request lock. Only signing binds a payload digest.
type Review struct {
	Actor                                              scope.Context
	ReviewDevice                                       string `json:",omitempty"`
	Proposal                                           *scope.Proposal
	Signing                                            *SignatureReview
	ID, Proof, Client, Name, Endpoint, Expires, Reason string
	Path, Field, DecideBy                              string
	Version                                            int
}

type SignatureReview struct {
	PublicKey, SHA256 string
	Purpose           string `json:",omitempty"`
	Bytes             int
	Custody           *SigningKey `json:",omitempty"`
	Envelope          Digest
}

func (v Review) Digest(action, duration, uses string, rules []string, follow bool) Digest {
	return sha256.Sum256(message("decision", struct {
		View                   Review
		Action, Duration, Uses string
		Rules                  []string
		Follow                 bool
	}{v, action, duration, uses, rules, follow}))
}

type SignOffer struct {
	Review              Review
	Identity            Identity
	Signature, Envelope []byte
}

// Contribute checks the caller's own operation and pairing pin, not a
// broker-selected public key or message. No generic decryption endpoint.
func (o SignOffer) Contribute(pin Digest, recipient hpke.PrivateKey, machine, id, resource string, public ed25519.PublicKey, payload []byte, now time.Time) ([]byte, error) {
	v := o.Review
	if pin == (Digest{}) || o.Identity.Pin() != pin || !o.Identity.VerifyReview(v.Digest("sign", "", "", nil, false), o.Signature) || v.Signing == nil || v.Signing.Custody == nil || v.Proposal != nil || v.Proof == "" || v.ID != id || v.Name != resource || v.Client != machine || v.Actor.Client != machine || v.Actor.Machine != machine || !v.Actor.Enrolled || v.Actor.Session != "" || v.ReviewDevice == "" || v.ReviewDevice == machine {
		return nil, errDenied
	}
	for _, s := range []string{v.Expires, v.DecideBy} {
		until, err := time.Parse(time.RFC3339, s)
		if err != nil || !now.Before(until) {
			return nil, errDenied
		}
	}
	k := v.Signing.Custody
	if !k.valid() || k.Authority != pin || k.Server != o.Identity.Executor || k.Machine != machine || k.Resource != resource || recipient == nil || Public(recipient) != k.Client || !bytes.Equal(k.Public, public) || v.Signing.Envelope != sha256.Sum256(o.Envelope) {
		return nil, errDenied
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	sum := sha256.Sum256(payload)
	if err != nil || v.Signing.PublicKey != base64.StdEncoding.EncodeToString(der) || v.Signing.SHA256 != hex.EncodeToString(sum[:]) || v.Signing.Bytes != len(payload) {
		return nil, errDenied
	}
	return open(recipient, k.RequesterContext(), o.Envelope)
}
