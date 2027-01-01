package vault

import (
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// The parent pins public identities before launching the disposable converter.
// Only outer envelopes and acknowledgments travel over the test pipes. This
// private test channel is not a network authentication protocol.
type stagedIdentity struct {
	Role   string
	Sealed []byte
}
type pinnedSigner struct {
	id     string
	public []byte
	policy tufPolicy
}

func (p pinnedSigner) label() []byte { return p.policy.label(p.id, 1, p.public) }

func verifyStaged(t *testing.T, cmd *exec.Cmd, plan custodyPlan, pins map[string]pinnedSigner, worker, broker hpke.PrivateKey) {
	t.Helper()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	send := json.NewEncoder(in)
	recv := json.NewDecoder(out)
	if err = send.Encode(plan); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for {
		var stage stagedIdentity
		if err = recv.Decode(&stage); err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		pin, ok := pins[stage.Role]
		if !ok || seen[stage.Role] {
			t.Fatal("unexpected staged identity")
		}
		seen[stage.Role] = true
		label := pin.label()
		info := custodyLabel(plan, label)
		inner, err := hpke.Open(worker, hpke.HKDFSHA256(), hpke.AES256GCM(), info, stage.Sealed)
		if err != nil {
			t.Fatal("requester cannot open staged key")
		}
		seed, err := hpke.Open(broker, hpke.HKDFSHA256(), hpke.AES256GCM(), info, inner)
		clear(inner)
		valid := err == nil && custodySeedMatches(seed, pin.public)
		clear(seed)
		if !valid {
			t.Fatal("executor did not recover pinned identity")
		}
		if err = send.Encode(sha256.Sum256(stage.Sealed)); err != nil {
			t.Fatal(err)
		}
	}
}

// Test-only adapter for the existing signer's one authenticated seed open.
// No legacy cipher, worker key, general-purpose encryption or recovery key.
type fixtureOpener struct {
	cipher.AEAD
	plan   custodyPlan
	broker hpke.PrivateKey
	outer  [32]byte
	inner  []byte
}

func (f *fixtureOpener) Open(dst, nonce, sealed, label []byte) ([]byte, error) {
	if len(dst) != 0 || len(nonce) != 0 || sha256.Sum256(sealed) != f.outer {
		return nil, ErrPermission
	}
	return hpke.Open(f.broker, hpke.HKDFSHA256(), hpke.AES256GCM(), custodyLabel(f.plan, label), f.inner)
}

func testConvertedSigner(t *testing.T, v *vault, plan custodyPlan, pin pinnedSigner, sealed []byte, worker, broker hpke.PrivateKey, desk *x509.Certificate) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := pin.policy
	var previous int64
	check(v.db.QueryRow(`SELECT version FROM tuf_versions WHERE repository=? AND role=?`, p.Repository, p.Role).Scan(&previous))
	doc := tufDocument{Repository: p.Repository, Role: p.Role, Spec: metadata.SPECIFICATION_VERSION, Version: previous + 1, Expires: time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)}
	file := tufFile{Length: 1, Hashes: map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256([]byte("x")))}}
	if p.Role == "targets" {
		doc.Targets = map[string]tufFile{"store_fixture": file}
	} else {
		name := "targets.json"
		if p.Role == "timestamp" {
			name = "snapshot.json"
		}
		file.Version = 1
		doc.Meta = map[string]tufFile{name: file}
	}
	message, err := cjson.EncodeCanonical(doc)
	check(err)
	opener := &fixtureOpener{plan: plan, broker: broker, outer: sha256.Sum256(sealed)}
	signer := &vault{db: v.db, box: opener}
	binding, err := signer.binding(p.Role)
	check(err)
	actor := scope.Context{Client: "worker", Machine: "worker", Enrolled: true}
	if _, err = binding.RequestSignature(actor, pin.public, []byte("not metadata")); err == nil {
		t.Fatal("accepted unrestricted bytes")
	}
	q, err := binding.RequestSignature(actor, pin.public, message)
	check(err)
	until := time.Now().Add(time.Minute)
	if _, err = q.Decide(&Reviewer{Device: "worker", Peer: desk}, rand.Text(), true, until); err == nil {
		t.Fatal("worker approved itself")
	}
	approve := func() *SignatureGrant {
		g, err := q.Decide(&Reviewer{Device: "desk", Peer: desk}, rand.Text(), true, until)
		check(err)
		return g
	}
	if sig, err := approve().Sign(t.Context(), actor); err == nil || len(sig) != 0 {
		t.Fatal("signed without requester contribution")
	}
	opener.inner, err = hpke.Open(worker, hpke.HKDFSHA256(), hpke.AES256GCM(), custodyLabel(plan, pin.label()), sealed)
	check(err)
	defer clear(opener.inner)
	g := approve()
	sig, err := g.Sign(t.Context(), actor)
	check(err)
	if !ed25519.Verify(pin.public, message, sig) || ed25519.Verify(pin.public, message[:len(message)-1], sig) {
		t.Fatal("signature did not match exactly the original identity and reviewed bytes")
	}
	if _, err = g.Sign(t.Context(), actor); err == nil {
		t.Fatal("reused signing approval")
	}
	if _, err = binding.RequestSignature(actor, pin.public, message); err == nil {
		t.Fatal("reused role version")
	}
	var current int64
	check(v.db.QueryRow(`SELECT version FROM tuf_versions WHERE repository=? AND role=?`, p.Repository, p.Role).Scan(&current))
	if current != previous+1 {
		t.Fatal("role counter did not advance exactly once")
	}
}
