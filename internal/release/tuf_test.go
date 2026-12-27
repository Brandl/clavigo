package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/trustedmetadata"
)

var requireRoot = flag.Bool("require-root", false, "require an embedded release trust anchor")

func TestEmbeddedRoot(t *testing.T) {
	if !*requireRoot && strings.TrimSpace(string(root)) == "{}" {
		if _, err := Lookup("v0.1.0", "alpha", ""); err == nil {
			t.Fatal("placeholder enabled updates")
		}
		return
	}
	trusted, err := trustedmetadata.New(root)
	if err != nil {
		t.Fatal(err)
	}
	if trusted.Root.Signed.IsExpired(time.Now()) || trusted.Root.VerifyDelegate(metadata.ROOT, trusted.Root) != nil {
		t.Fatal("expired or unsigned embedded root")
	}
}

type files map[string][]byte

func (f files) DownloadFile(url string, limit int64, _ time.Duration) ([]byte, error) {
	name, ok := strings.CutPrefix(url, metadataURL)
	if !ok || !roleFile.MatchString(name) {
		return nil, errors.New("unexpected metadata request")
	}
	data, ok := f[name]
	if !ok {
		return nil, responseError(url, 404)
	}
	if int64(len(data)) > limit {
		return nil, errors.New("oversized metadata")
	}
	return data, nil
}

// Disposable top-level roles only. No publisher credentials or network access.
func testRepository(t *testing.T, m Manifest, archive []byte) ([]byte, files) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	until := time.Now().Add(time.Hour)
	f := files{}
	keys := map[string]ed25519.PrivateKey{}
	sign := func(role string, doc interface {
		Sign(signature.Signer) (*metadata.Signature, error)
		ToBytes(bool) ([]byte, error)
	}) []byte {
		signer, err := signature.LoadED25519Signer(keys[role])
		check(err)
		_, err = doc.Sign(signer)
		check(err)
		data, err := doc.ToBytes(false)
		check(err)
		return data
	}
	makeRoot := func(version int64) []byte {
		r := metadata.Root(until)
		r.Signed.Version = version
		for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
			if role != "root" || version == 1 {
				_, k, err := ed25519.GenerateKey(rand.Reader)
				check(err)
				keys[role] = k
			}
			pub, err := metadata.KeyFromPublicKey(keys[role].Public())
			check(err)
			check(r.Signed.AddKey(pub, role))
		}
		return sign("root", r)
	}
	anchor := makeRoot(1)
	f["2.root.json"] = makeRoot(2)
	targets := metadata.Targets(until)
	file, err := metadata.TargetFile().FromBytes(m.name(), archive, "sha256")
	check(err)
	custom, err := json.Marshal(m)
	check(err)
	file.Custom = (*json.RawMessage)(&custom)
	targets.Signed.Targets[m.name()] = file
	f["1.targets.json"] = sign("targets", targets)
	f["1.snapshot.json"] = sign("snapshot", metadata.Snapshot(until))
	old := metadata.Timestamp(until)
	f["old"] = sign("timestamp", old)
	current := metadata.Timestamp(until)
	current.Signed.Version = 2
	f["timestamp.json"] = sign("timestamp", current)
	expired := metadata.Timestamp(time.Now().Add(-time.Hour))
	expired.Signed.Version = 3
	f["expired"] = sign("timestamp", expired)
	return anchor, f
}

func TestTrustAcrossRestarts(t *testing.T) {
	m := Manifest{Version: "v0.4.0", OS: runtime.GOOS, Arch: runtime.GOARCH, Minimum: 3, Schema: 8}
	anchor, f := testRepository(t, m, []byte("archive"))
	dir := filepath.Join(t.TempDir(), "state")
	run := func(ok bool) {
		t.Helper()
		targets, err := refresh(dir, anchor, f)
		if ok != (err == nil) || ok && targets[m.name()] == nil {
			t.Fatalf("expected success=%v: %v", ok, err)
		}
	}
	rotated := f["2.root.json"]
	delete(f, "2.root.json")
	run(false)
	f["2.root.json"] = rotated
	// A failed refresh must remember a verified root, but not a bad timestamp.
	valid := f["timestamp.json"]
	f["timestamp.json"] = []byte("invalid")
	run(false)
	delete(f, "2.root.json")
	f["timestamp.json"] = valid
	run(true)
	// The network no longer supplies the successor or the online files except
	// timestamp. A restart must use persisted versions, not the initial root.
	delete(f, "2.root.json")
	delete(f, "1.snapshot.json")
	delete(f, "1.targets.json")
	run(true)
	current := f["timestamp.json"]
	f["timestamp.json"] = f["old"]
	run(false)
	f["timestamp.json"] = f["expired"]
	run(false)
	f["timestamp.json"] = current
	run(true)
	lock, err := openTrust(dir, anchor)
	if err != nil {
		t.Fatal(err)
	}
	run(false)
	lock.dir.Close()
	if err = os.WriteFile(filepath.Join(dir, "trusted.state"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	run(false)
}
