package integration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/storage"
)

// Disposable participant only. This pipe is not a production approval channel.
func TestConversionParticipant(t *testing.T) {
	if os.Getenv("CLAVIGO_TEST_CONTRIBUTE") != "yes" {
		t.Skip("child only")
	}
	var packet struct {
		K     grant.SigningKey
		Outer []byte
	}
	if json.NewDecoder(os.Stdin).Decode(&packet) != nil {
		os.Exit(2)
	}
	raw, err := os.ReadFile("recipient.key")
	if err != nil {
		os.Exit(3)
	}
	worker, err := grant.Private(raw, packet.K.Client)
	clear(raw)
	if err != nil {
		os.Exit(4)
	}
	inner, err := hpke.Open(worker, hpke.HKDFSHA256(), hpke.AES256GCM(), packet.K.RequesterContext(), packet.Outer)
	if err != nil {
		os.Exit(5)
	}
	if _, err = os.Stdout.Write(inner); err != nil {
		os.Exit(6)
	}
	clear(inner)
	os.Exit(0)
}

type conversionRun struct {
	Plan              migration.SigningPlan
	Signature, Anchor []byte
	WorkerDir, Stop   string
}

func TestConversionProcess(t *testing.T) {
	if os.Getenv("CLAVIGO_TEST_CONVERT") != "yes" {
		t.Skip("child only")
	}
	var run conversionRun
	if json.NewDecoder(os.Stdin).Decode(&run) != nil {
		t.Fatal("missing disposable plan")
	}
	count := 0
	contribute := func(k grant.SigningKey, outer []byte) ([]byte, error) {
		count++
		if run.Stop == k.Resource {
			os.Exit(73)
		}
		if run.Stop == "refuse" && count == 3 {
			return nil, errors.New("last requester refused")
		}
		packet, err := json.Marshal(struct {
			K     grant.SigningKey
			Outer []byte
		}{k, outer})
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestConversionParticipant$")
		cmd.Dir = run.WorkerDir
		cmd.Env = []string{"CLAVIGO_TEST_CONTRIBUTE=yes"}
		cmd.Stdin = bytes.NewReader(packet)
		inner, err := cmd.Output()
		if run.Stop == "corrupt" && count == 3 && len(inner) > 0 {
			inner[0] ^= 1
		}
		return inner, err
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	err = run.Plan.ConvertSigning(dir+"/old.db", dir+"/source.raw", run.Anchor, run.Signature, contribute)
	switch run.Stop {
	case "refuse", "corrupt":
		if count != 3 || err == nil {
			t.Fatal("expected final staged refusal", count, err)
		}
	case "reject":
		if count != 0 || err == nil {
			t.Fatal("expected refusal before any offer", count, err)
		}
	case "committed":
		if err == nil && count == 3 {
			os.Exit(73)
		}
		t.Fatal("missing committed conversion", count, err)
	default:
		t.Fatal("missed interruption", count, err)
	}
}

func convertSigningFixture(t *testing.T, dir string, worker []string, roles []string, anchor []byte) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		check(err)
		return b
	}
	src, err := sql.Open("sqlite", dir+"/old.db")
	check(err)
	defer src.Close()
	_, err = src.Exec(`DROP TABLE scoped_uses;DROP TABLE scoped_leaves;DROP TABLE scoped_grants;DROP TABLE machine_authorities;PRAGMA user_version=9;
 INSERT INTO machines VALUES('previous',randomblob(96),'',0,0);
 INSERT INTO machine_tokens VALUES('previous',randomblob(32));
 INSERT INTO tuf_versions VALUES('bakery/archive','snapshot',17);`)
	check(err)
	var der []byte
	check(src.QueryRow(`SELECT certificate FROM machines WHERE name='previous'`).Scan(&der))
	oldField := fmt.Sprintf("tuf:previous:%x", sha256.Sum256(der))
	plan := migration.SigningPlan{Worker: "worker", Reviewer: "desk", Repository: "bakery/store", Expires: time.Now().Add(time.Minute).Unix()}
	for _, role := range roles {
		_, err = src.Exec(`INSERT INTO resources SELECT ?,?,id,?,'ed25519:1' FROM secrets WHERE path=?`, "old-"+role, "revision-"+role, oldField, "bakery/"+role)
		check(err)
		block, _ := pem.Decode(read(role + ".pem"))
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		check(err)
		plan.Roles = append(plan.Roles, migration.Role{Name: role, Resource: role, Public: pub.(ed25519.PublicKey), Policy: string(read(role + ".json"))})
	}
	check(src.Close())
	raw, err := storage.UnwrapKey(read("old.key"), []byte(password))
	check(err)
	check(os.WriteFile(dir+"/source.raw", raw, 0600))
	clear(raw)
	op, err := grant.ReadOperator(dir + "/operator.json")
	check(err)
	clear(op.ServerKey)
	clear(op.Executor)
	plan.Root = sha256.Sum256(anchor)
	plan.Authority = op.Authority.Identity.Pin()
	plan.Source = sha256.Sum256(read("old.db"))
	plan.Destination = sha256.Sum256(read("vault.db"))
	sig, err := op.Authority.SignReview([]byte(password), plan.Digest())
	check(err)
	run := func(p migration.SigningPlan, stop string, crash bool) {
		t.Helper()
		packet, err := json.Marshal(conversionRun{p, sig, anchor, filepath.Join(strings.TrimPrefix(worker[0], "HOME="), ".clavigo"), stop})
		check(err)
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestConversionProcess$")
		cmd.Dir = dir
		cmd.Stdin = bytes.NewReader(packet)
		cmd.Env = []string{"CLAVIGO_TEST_CONVERT=yes", "CLAVIGO_OPERATOR_FILE=" + dir + "/operator.json", "CLAVIGO_VAULT=" + dir + "/vault.db", "CLAVIGO_KEY_FILE=" + dir + "/key"}
		out, err := withPassword(t, cmd, password).CombinedOutput()
		var exit *exec.ExitError
		if crash && errors.As(err, &exit) && exit.ExitCode() == 73 {
			return
		}
		if crash || err != nil {
			t.Fatalf("unexpected conversion outcome at %s: %v %.250s", stop, err, out)
		}
	}
	changed := plan
	changed.Reviewer = "worker"
	run(changed, "reject", false)
	// Even a valid owner approval cannot move a different role onto an identity.
	changed = plan
	changed.Roles = append([]migration.Role(nil), plan.Roles...)
	changed.Roles[0].Public = plan.Roles[1].Public
	original := sig
	sig, err = op.Authority.SignReview([]byte(password), changed.Digest())
	check(err)
	run(changed, "reject", false)
	sig = original
	for _, stage := range roles {
		run(plan, stage, true)
	}
	run(plan, "refuse", false)
	run(plan, "corrupt", false)
	if sha256.Sum256(read("vault.db")) != plan.Destination {
		t.Fatal("destination changed after rollback")
	}
	run(plan, "committed", true)
	if sha256.Sum256(read("old.db")) != plan.Source {
		t.Fatal("conversion changed the source")
	}
	run(plan, "reject", false)
	dst, err := sql.Open("sqlite", dir+"/vault.db")
	check(err)
	defer dst.Close()
	var ok bool
	check(dst.QueryRow(`SELECT (SELECT count(*) FROM resources WHERE field=?)=3 AND (SELECT count(*) FROM machines WHERE name='previous' AND revoked=1)=1 AND (SELECT count(*) FROM machine_tokens WHERE name='previous')=0 AND (SELECT count(*) FROM events WHERE action='convert')=1 AND (SELECT version FROM tuf_versions WHERE repository='bakery/archive' AND role='snapshot')=17`, oldField).Scan(&ok))
	if !ok {
		t.Fatal("lost historical pins or retained old authority")
	}
	for _, file := range []string{"old.db", "old.key", "source.raw"} {
		check(os.Remove(dir + "/" + file))
	}
}
