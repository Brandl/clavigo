package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Construct historical certificate-bound rows without invoking current custody transfer.
func legacyBinding(v *vault, name, path string) error {
	field, err := requesterField(v.db, "worker")
	if err != nil {
		return err
	}
	_, err = v.db.Exec(`INSERT INTO resources(name,revision,secret,field,target) SELECT ?,?,id,?,'ed25519:1' FROM secrets WHERE path=?`, name, rand.Text(), field, path)
	return err
}

func TestTUFSigning(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(InitProtected(fixturePassword))
	v, err := openForUnlock(fixturePassword)
	check(err)
	defer v.db.Close()
	const path = "bakery/targets"
	policyFile := filepath.Join(dir, "policy.json")
	until := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	policy := tufPolicy{Repository: "bakery/store", Role: "targets", Prefix: "store_", Until: until}
	check(os.WriteFile(policyFile, []byte(policy.encoded()), 0600))
	args := []string{path, "--type", "ed25519", "--tuf", policyFile}
	setup := &signerSetup{resource: "updates", worker: "absent"}
	if v.writeKey("generate", args, setup) == nil {
		t.Fatal("created a signer for an absent requester")
	}
	// Failed joint generation must not reserve the path or retain a local key.
	check(v.manageKey("generate", args))
	if v.writeKey("generate", args, setup) == nil || v.writeKey("rotate", []string{path, "--tuf", policyFile}, setup) == nil {
		t.Fatal("changed custody of an existing key")
	}
	if v.addResource([]string{"updates", "--key", path, "--version", "1", "--tuf", "--requester", "worker", "--seal"}) == nil {
		t.Fatal("registration accepted custody conversion")
	}
	if v.bindSigner("raw", path, "1", false) == nil || v.manageKey("rotate", []string{path}) == nil {
		t.Fatal("removed policy")
	}
	bind := func(version string) (*Binding, ed25519.PublicKey) {
		check(v.bindSigner("packages", path, version, true))
		r, err := v.binding("packages")
		check(err)
		var public []byte
		check(v.db.QueryRow(`SELECT public FROM managed_keys WHERE state='active'`).Scan(&public))
		return r, public
	}
	r, public := bind("1")
	actor := scope.Context{Client: "worker"}
	file := tufFile{Length: 32, Hashes: map[string]string{"sha256": strings.Repeat("a", 64)}}
	doc := tufDocument{Role: "targets", Repository: policy.Repository, Version: 1, Spec: metadata.SPECIFICATION_VERSION, Targets: map[string]tufFile{"store_app": file}, Expires: until}
	message, err := cjson.EncodeCanonical(doc)
	check(err)
	if _, err := r.RequestSignature(scope.Context{Client: "worker", Machine: "worker", Enrolled: true}, public, message); err == nil {
		t.Fatal("unscoped binding accepted a remote requester")
	}
	if _, err := requesterField(v.db, "absent"); err == nil {
		t.Fatal("bound a nonexistent machine")
	}
	reject := func(b []byte) {
		t.Helper()
		if _, err := r.RequestSignature(actor, public, b); err == nil {
			t.Fatal("accepted out-of-policy message")
		}
	}
	// Pin the worker across request creation, review and collection.
	{
		cert := func(serial int64) []byte {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			check(err)
			x := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
			der, err := x509.CreateCertificate(rand.Reader, x, x, pub, key)
			check(err)
			return der
		}
		worker, desk := cert(1), cert(2)
		_, err := v.db.Exec(`INSERT INTO machines VALUES ('worker',?,'',0,0),('desk',?,'',0,0)`, worker, desk)
		check(err)
		_, err = v.db.Exec(`INSERT INTO machine_tokens VALUES ('worker',randomblob(32))`)
		check(err)
		_, err = v.db.Exec(`INSERT INTO operator_devices VALUES ('owner','desk'),('owner','worker')`)
		check(err)
		check(legacyBinding(v, "paired", path))
		binding, err := v.binding("paired")
		check(err)
		if _, err = binding.RequestSignature(actor, public, message); err == nil {
			t.Fatal("accepted local namesake")
		}
		paired := scope.Context{Client: "worker", Machine: "worker", Enrolled: true}
		q, err := binding.RequestSignature(paired, public, message)
		check(err)
		until := time.Now().Add(time.Minute)
		for _, rev := range []*Reviewer{nil, {Device: "worker", Peer: &x509.Certificate{Raw: worker, NotAfter: until}}} {
			if _, err := q.Decide(rev, "self", true, until); err == nil {
				t.Fatal("accepted approval without a separate device")
			}
		}
		rev := &Reviewer{Device: "desk", Peer: &x509.Certificate{Raw: desk, NotAfter: until}}
		g, err := q.Decide(rev, "paired", true, until)
		check(err)
		_, err = v.db.Exec(`UPDATE machines SET certificate=? WHERE name='worker'`, cert(3))
		check(err)
		if _, err := binding.RequestSignature(paired, public, message); err == nil {
			t.Fatal("accepted replacement certificate")
		}
		if _, err := q.Decide(rev, "changed", true, until); err == nil {
			t.Fatal("approved after replacement")
		}
		if sig, err := g.Sign(t.Context(), paired); err == nil || sig != nil {
			t.Fatal("signed after replacement")
		}
		if v.unbind("paired") == nil {
			t.Fatal("removed an active requester binding")
		}
		if err := v.manageKey("rotate", []string{path, "--tuf", policyFile}); err == nil || !strings.Contains(err.Error(), "local custody") {
			t.Fatal("allowed local rotation of a requester-bound signer", err)
		}
		// Remove only the synthetic historical row before testing local rotation.
		_, err = v.db.Exec(`DELETE FROM resources WHERE name='paired'`)
		check(err)
	}
	reject([]byte("arbitrary bytes"))
	reject(append(bytes.Clone(message), '\n'))
	for _, change := range [][2]string{{"targets", "root"}, {"bakery/store", "bakery/test"}, {"store_app", "other_app"}, {"store_app", "store_../other"}, {until, "2000-01-01T00:00:00Z"}, {"\"expires\":", "\"delegations\":{},\"expires\":"}} {
		reject(bytes.ReplaceAll(message, []byte(change[0]), []byte(change[1])))
	}
	grant := func(id string) *SignatureGrant {
		q, err := r.RequestSignature(actor, public, message)
		check(err)
		if !strings.Contains(q.Review().Purpose, policy.Repository) {
			t.Fatal("missing purpose")
		}
		g, err := q.Decide(nil, id, true, time.Now().Add(time.Minute))
		check(err)
		return g
	}
	a, b := grant("first"), grant("second")
	sig, err := a.Sign(t.Context(), actor)
	check(err)
	if !ed25519.Verify(public, message, sig) {
		t.Fatal("invalid role signature")
	}
	if sig, err := b.Sign(t.Context(), actor); err == nil || sig != nil {
		t.Fatal("duplicate version signed")
	}
	reject(message)
	check(v.manageKey("rotate", []string{path, "--tuf", policyFile}))
	check(v.unbind("packages"))
	r, public = bind("2")
	reject(message)
	doc.Version++
	message, err = cjson.EncodeCanonical(doc)
	check(err)
	g := grant("audit")
	_, err = v.db.Exec(`CREATE TRIGGER fail_sign BEFORE INSERT ON events WHEN NEW.action='sign' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)
	check(err)
	if sig, err := g.Sign(t.Context(), actor); err == nil || sig != nil {
		t.Fatal("uncommitted signature")
	}
	_, err = v.db.Exec(`DROP TRIGGER fail_sign`)
	check(err)
	_, err = grant("retry").Sign(t.Context(), actor)
	check(err)
	// Removing the policy from storage must not make the ciphertext usable.
	check(v.unbind("packages"))
	_, err = v.db.Exec(`DELETE FROM tuf_keys`)
	check(err)
	check(v.bindSigner("raw", path, "2", false))
	r, err = v.binding("raw")
	check(err)
	q, err := r.RequestSignature(actor, public, []byte("raw"))
	check(err)
	g, err = q.Decide(nil, "raw", true, time.Now().Add(time.Minute))
	check(err)
	if sig, err := g.Sign(t.Context(), actor); err == nil || sig != nil {
		t.Fatal("policy stripping released signature")
	}
}

func TestTUFDeadline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	q := SignatureRequest{policy: tufPolicy{Role: "timestamp", Until: now.Format(time.RFC3339)}, document: tufDocument{Expires: now.Add(time.Hour).Format(time.RFC3339)}}
	if q.withinPolicy(now) || !q.withinPolicy(now.Add(-time.Second)) {
		t.Fatal("wrong signing deadline")
	}
	q.policy.Until = q.document.Expires
	q.document.Expires = now.Add(49 * time.Hour).Format(time.RFC3339)
	if q.withinPolicy(now) {
		t.Fatal("accepted excessive timestamp lifetime")
	}
}
