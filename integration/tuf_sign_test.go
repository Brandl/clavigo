package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

// A fresh stock updater must accept the three signatures collected by the
// requesting machine. Only the disposable offline root lives outside the vault.
func TestPairedTUF(t *testing.T)    { pairedTUF(t, false) }
func TestConvertedTUF(t *testing.T) { pairedTUF(t, true) }

func pairedTUF(t *testing.T, convert bool) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bin := build(t)
	dir := socketDir(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	host := []string{"CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
	admin := func(args ...string) { t.Helper(); vaultCommand(t, bin, host, "", args...) }
	initService(t, bin, host)
	op := "CLAVIGO_OPERATOR_FILE=" + serviceOperator(t, host, dir)
	host = append(host, op)
	executor := []string{host[0], op}
	expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	root := metadata.Root(expires)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	offline, err := metadata.KeyFromPublicKey(pub)
	check(err)
	check(root.Signed.AddKey(offline, "root"))
	pair, ca := directTLS(t)
	origin, stop := startDirectAt(t, ctx, bin, executor, pair, "127.0.0.1:0")
	worker := pairClient(t, ctx, bin, host, origin, ca, "worker")
	desk := pairClient(t, ctx, bin, host, origin, ca, "desk")
	stop()
	// Catch a transient vault-encrypted seed even if a later statement in
	// the same transaction would replace it with a joint envelope.
	db, err := sql.Open("sqlite", filepath.Join(dir, "vault.db"))
	check(err)
	defer db.Close()
	_, err = db.Exec(fmt.Sprintf(`CREATE TRIGGER joint_insert BEFORE INSERT ON versions
 WHEN length(NEW.ciphertext) != %d BEGIN SELECT RAISE(ABORT,'unexpected initial ciphertext'); END;
 CREATE TRIGGER joint_update BEFORE UPDATE OF ciphertext ON versions
 BEGIN SELECT RAISE(ABORT,'unexpected custody conversion'); END;`, grant.SigningEnvelopeSize))
	check(err)
	keys := host
	if convert {
		keys = []string{"CLAVIGO_VAULT=" + dir + "/old.db", "CLAVIGO_KEY_FILE=" + dir + "/old.key"}
		initService(t, bin, keys)
	}
	roles := []string{"targets", "snapshot", "timestamp"}
	for _, role := range roles {
		path := "bakery/" + role
		file := filepath.Join(dir, role+".json")
		prefix := ""
		if role == "targets" {
			prefix = `,"prefix":"store_"`
		}
		policy := fmt.Sprintf(`{"repository":"bakery/store","role":%q%s,"until":%q}`, role, prefix, expires.Format(time.RFC3339))
		check(os.WriteFile(file, []byte(policy), 0600))
		if convert {
			vaultCommand(t, bin, keys, "", "keys", "generate", path, "--type", "ed25519", "--tuf", file)
		} else {
			admin("keys", "generate", path, "--type", "ed25519", "--tuf", file, "--resource", role, "--requester", "worker")
		}
		cmd := exec.CommandContext(ctx, bin, "keys", "public", path, "1")
		cmd.Env = keys
		withPassword(t, cmd, password)
		data, err := cmd.Output()
		check(err)
		check(os.WriteFile(filepath.Join(dir, role+".pem"), data, 0600))
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("missing public key")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		check(err)
		k, err := metadata.KeyFromPublicKey(key)
		check(err)
		check(root.Signed.AddKey(k, role))
	}
	signer, err := signature.LoadED25519Signer(private)
	check(err)
	_, err = root.Sign(signer)
	check(err)
	_, err = db.Exec(`DROP TRIGGER joint_insert; DROP TRIGGER joint_update`)
	check(err)
	check(db.Close())
	anchor, err := root.ToBytes(false)
	check(err)
	admin("machines", "permissions", "desk", "--operator")
	if convert {
		convertSigningFixture(t, bin, dir, pair, worker, desk, roles, anchor)
	}
	if err := os.Remove(filepath.Join(dir, "key")); !convert && err != nil {
		t.Fatal(err)
	}
	_, restart := startDirectAt(t, ctx, bin, executor, pair, strings.TrimPrefix(origin, "https://"), roles...)
	restart()
	startDirectAt(t, ctx, bin, executor, pair, strings.TrimPrefix(origin, "https://"), roles...)
	d := deployment{binary: bin, key: bearer}
	sign := func(role string, doc any) []metadata.Signature {
		t.Helper()
		message, err := cjson.EncodeCanonical(doc)
		check(err)
		file := filepath.Join(dir, "review-"+role)
		check(os.WriteFile(file, message, 0600))
		args := []string{"keys", "sign", role, filepath.Join(dir, role+".pem")}
		for _, attempt := range []struct{ env, args []string }{{desk, args}, {worker, append([]string{"run", "--session", "--", bin}, args...)}} {
			denyCtx, stop := context.WithTimeout(ctx, 4*time.Second)
			other := exec.CommandContext(denyCtx, bin, attempt.args...)
			other.Env = attempt.env
			other.Stdin = bytes.NewReader(message)
			out, e := other.CombinedOutput()
			stop()
			if e == nil || !bytes.Contains(out, []byte("403 Forbidden")) || bytes.Contains(out, []byte("Waiting for approval")) {
				t.Fatal("unauthorized requester was not rejected before review", role, e)
			}
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = worker
		cmd.Stdin = bytes.NewReader(message)
		sig, diagnostic, err := d.approvedCommand(t, cmd, func(link string) {
			text, err := runTerminal(t, bin, desk, password, file+"\nsign", "access", "review", strings.TrimPrefix(link, "clavigo access review "))
			check(err)
			if !strings.Contains(text, "TUF bakery/store · "+role+" · metadata v1") {
				t.Fatal("missing purpose in terminal review")
			}
		})
		if err != nil {
			t.Fatal(err, diagnostic)
		}
		return []metadata.Signature{{KeyID: root.Signed.Roles[role].KeyIDs[0], Signature: []byte(sig)}}
	}
	body := []byte("disposable package")
	const name = "store_probe.txt"
	targets := metadata.Targets(expires)
	targets.Signed.UnrecognizedFields = map[string]any{"repository": "bakery/store"}
	targets.Signed.Targets[name], err = metadata.TargetFile().FromBytes(name, body, "sha256")
	check(err)
	targets.Signatures = sign("targets", targets.Signed)
	targetBytes, err := targets.ToBytes(false)
	check(err)
	ref := func(data []byte) *metadata.MetaFiles {
		digest := sha256.Sum256(data)
		return &metadata.MetaFiles{Version: 1, Length: int64(len(data)), Hashes: metadata.Hashes{"sha256": digest[:]}}
	}
	snapshot := metadata.Snapshot(expires)
	snapshot.Signed.UnrecognizedFields = map[string]any{"repository": "bakery/store"}
	snapshot.Signed.Meta["targets.json"] = ref(targetBytes)
	snapshot.Signatures = sign("snapshot", snapshot.Signed)
	snapshotBytes, err := snapshot.ToBytes(false)
	check(err)
	timestamp := metadata.Timestamp(expires)
	timestamp.Signed.UnrecognizedFields = map[string]any{"repository": "bakery/store"}
	timestamp.Signed.Meta["snapshot.json"] = ref(snapshotBytes)
	timestamp.Signatures = sign("timestamp", timestamp.Signed)
	timestampBytes, err := timestamp.ToBytes(false)
	check(err)
	files := map[string][]byte{"/timestamp.json": timestampBytes, "/1.snapshot.json": snapshotBytes, "/1.targets.json": targetBytes}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	cfg, err := config.New(server.URL+"/", anchor)
	check(err)
	cfg.LocalMetadataDir = t.TempDir()
	cfg.LocalTargetsDir = t.TempDir()
	u, err := updater.New(cfg)
	check(err)
	check(u.Refresh())
	info, err := u.GetTargetInfo(name)
	check(err)
	check(info.VerifyLengthHashes(body))
}
