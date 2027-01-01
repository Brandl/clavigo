package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

func TestSigningCustody(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	worker, err := Generate()
	must(err)
	broker, err := Generate()
	must(err)
	password := []byte("disposable bakery passphrase")
	owner, err := NewAuthority(Public(broker), password)
	must(err)
	pin := owner.Identity.Pin()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(err)
	k := SigningKey{Authority: pin, Label: sha256.Sum256([]byte("bakery/store targets v1")), Resource: "updates", Revision: rand.Text(), Machine: "worker", Client: Public(worker), Server: Public(broker), Public: pub}
	outer, err := k.Seal(key.Seed())
	must(err)
	payload := []byte("disposable reviewed bytes")
	sum := sha256.Sum256(payload)
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(time.Minute).Format(time.RFC3339)
	s := SignatureReview{Custody: &k, PublicKey: base64.StdEncoding.EncodeToString(der), SHA256: hex.EncodeToString(sum[:]), Bytes: len(payload), Envelope: sha256.Sum256(outer)}
	v := Review{Actor: scope.Context{Machine: "worker", Client: "worker", Enrolled: true}, Client: "worker", Signing: &s, ReviewDevice: "desk", ID: rand.Text(), Proof: rand.Text(), Name: k.Resource, Expires: until, DecideBy: until}
	sig, err := owner.SignReview(password, v.Digest("sign", "", "", nil, false))
	must(err)
	offer := SignOffer{v, owner.Identity, sig, outer}
	inner, err := offer.Contribute(pin, worker, "worker", v.ID, v.Name, pub, payload, now)
	must(err)
	must(k.VerifyStaged(broker, inner))
	signed, err := k.Sign(broker, inner, payload)
	must(err)
	if !ed25519.Verify(pub, payload, signed) {
		t.Fatal("wrong identity")
	}
	if k.VerifyStaged(broker, outer) == nil || k.VerifyStaged(worker, inner) == nil {
		t.Fatal("single participant succeeded")
	}
	other := k
	other.Revision = rand.Text()
	if other.VerifyStaged(broker, inner) == nil {
		t.Fatal("rebound resource")
	}
	for _, change := range []string{"pin", "payload", "request", "expiry", "review", "envelope", "recipient", "self"} {
		t.Run(change, func(t *testing.T) {
			o, p, msg, id, at, recipient := offer, pin, payload, v.ID, now, worker
			switch change {
			case "pin":
				p[0] ^= 1
			case "payload":
				msg = []byte("different reviewed bytes")
			case "request":
				id = rand.Text()
			case "expiry":
				at = now.Add(time.Minute)
			case "review":
				o.Review.Version++
			case "envelope":
				o.Envelope = inner
			case "recipient":
				recipient = broker
			case "self":
				o.Review.ReviewDevice = "worker"
				o.Signature, err = owner.SignReview(password, o.Review.Digest("sign", "", "", nil, false))
				must(err)
			}
			if b, err := o.Contribute(p, recipient, "worker", id, v.Name, pub, msg, at); err == nil || b != nil {
				t.Fatal("released contribution")
			}
		})
	}
}
