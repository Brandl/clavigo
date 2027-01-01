package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
)

// Identity contains only public keys. Its pin must come from outside the
// mutable inventory. It is stable across changes of the owner's password.
type Identity struct {
	Recovery Key
	Issuer   ed25519.PublicKey
	Executor Key
}

func (i Identity) Pin() Digest { return sha256.Sum256(message("authority", i)) }

// The three public keys are authenticated as part of the envelope header.
func (i Identity) envelope() credential.Envelope {
	pin := i.Pin()
	return credential.Envelope{Domain: "clavigo/v1/owner-keys\x00" + string(pin[:]), Size: 32 + ed25519.SeedSize}
}

type Authority struct {
	Identity  Identity
	Protected []byte
}

func (a Authority) Valid(executor Key) bool {
	i := a.Identity
	return executor != (Key{}) && executor == i.Executor && i.Recovery != (Key{}) && i.Recovery != executor && len(i.Issuer) == ed25519.PublicKeySize && i.envelope().Valid(a.Protected)
}

// Private restores only a matching recipient key. Never generate a replacement
// on missing, malformed or mismatched local data.
func Private(raw []byte, expected Key) (hpke.PrivateKey, error) {
	k, err := kem.NewPrivateKey(raw)
	if err != nil || Public(k) != expected || expected == (Key{}) {
		return nil, errDenied
	}
	return k, nil
}

// NewAuthority runs at the owner, not the unattended executor. Only the
// password-wrapped material and public keys may be transmitted to the host.
func NewAuthority(executor Key, password []byte) (Authority, error) {
	recovery, err := Generate()
	if err != nil {
		return Authority{}, err
	}
	pub, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Authority{}, err
	}
	defer clear(issuer)
	i := Identity{Public(recovery), pub, executor}
	raw, err := recovery.Bytes()
	if err != nil {
		return Authority{}, err
	}
	defer clear(raw)
	material := append(raw, issuer[:ed25519.SeedSize]...)
	defer clear(material)
	sealed, err := i.envelope().Wrap(password, material)
	if err != nil {
		return Authority{}, err
	}
	a := Authority{i, sealed}
	if !a.Valid(executor) {
		return Authority{}, errDenied
	}
	return a, nil
}

func (a Authority) unlock(pin Digest, password []byte) ([]byte, error) {
	i := a.Identity
	if !a.Valid(i.Executor) || i.Pin() != pin {
		return nil, errDenied
	}
	raw, err := i.envelope().Unwrap(a.Protected, password)
	if err != nil {
		return nil, errDenied
	}
	return raw, nil
}

func (a Authority) Check(password []byte) error {
	raw, err := a.unlock(a.Identity.Pin(), password)
	clear(raw)
	return err
}

func (a Authority) Rewrap(old, next []byte) (Authority, error) {
	raw, err := a.unlock(a.Identity.Pin(), old)
	if err != nil {
		return Authority{}, err
	}
	defer clear(raw)
	sealed, err := a.Identity.envelope().Wrap(next, raw)
	if err != nil {
		return Authority{}, err
	}
	return Authority{a.Identity, sealed}, nil
}

// Delegate requires both the operator's authority pin and an independently
// reviewed catalog pin. Do not accept an executor substituted by the server.
func (a Authority) Delegate(pin Digest, password []byte, c Catalog, catalogPin Digest, q Request, records map[Ref]Record, now time.Time) ([]Ticket, error) {
	if c.Owner != a.Identity.Recovery || c.Recipient.Server != a.Identity.Executor || c.Pin() != catalogPin {
		return nil, errDenied
	}
	raw, err := a.unlock(pin, password)
	if err != nil {
		return nil, errDenied
	}
	defer clear(raw)
	recovery, err := Private(raw[:32], c.Owner)
	if err != nil {
		return nil, errDenied
	}
	sign, err := a.issuer(raw)
	if err != nil {
		return nil, err
	}
	defer clear(sign)
	return c.Issue(catalogPin, recovery, sign, q, records, now)
}

func (a Authority) issuer(raw []byte) (ed25519.PrivateKey, error) {
	sign := ed25519.NewKeyFromSeed(raw[32:])
	if !bytes.Equal(sign[ed25519.SeedSize:], a.Identity.Issuer) {
		clear(sign)
		return nil, errDenied
	}
	return sign, nil
}

// A decision authenticates the reviewed request and selected limits. It is
// deliberately not a ticket and cannot open any credential envelope.
func (i Identity) decision(review Digest) []byte {
	return message("review", [2]Digest{i.Pin(), review})
}

func (a Authority) SignReview(password []byte, review Digest) ([]byte, error) {
	raw, err := a.unlock(a.Identity.Pin(), password)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	sign, err := a.issuer(raw)
	if err != nil {
		return nil, err
	}
	defer clear(sign)
	return ed25519.Sign(sign, a.Identity.decision(review)), nil
}

func (i Identity) VerifyReview(review Digest, signature []byte) bool {
	return len(i.Issuer) == ed25519.PublicKeySize && ed25519.Verify(i.Issuer, i.decision(review), signature)
}
