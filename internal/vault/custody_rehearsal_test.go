package vault

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/migration"
	"github.com/Brandl/clavigo/internal/storage"
)

// Disposable crash rehearsal only. No CLI entry point, importable key format,
// owner recovery envelope, or signing API. The sentinel is NOT a schema number
// supported by the product. Never run this transaction against a live vault.
const rehearsalVersion = 900009

var custodyKEM = hpke.DHKEM(ecdh.X25519())

type custodyPlan struct {
	Worker, Broker []byte
	Inventory      [32]byte
}

// Pin exact public identities, policies, requester binding revisions, counters
// and audit records independently of the ciphertext being transformed.
func custodyInventory(db reader) ([32]byte, error) {
	h := sha256.New()
	for _, query := range []string{
		`SELECT json_group_array(json_array(secret,version,hex(public),state) ORDER BY secret,version) FROM managed_keys`,
		`SELECT json_group_array(json_array(secret,version,policy) ORDER BY secret,version) FROM tuf_keys`,
		`SELECT json_group_array(json_array(repository,role,version) ORDER BY repository,role) FROM tuf_versions`,
		`SELECT json_group_array(json_array(name,revision,secret,field,target) ORDER BY name) FROM resources`,
		`SELECT json_group_array(json_array(name,hex(certificate),management,auditor,revoked) ORDER BY name) FROM machines`,
		`SELECT json_group_array(json_array(operator,machine) ORDER BY operator,machine) FROM operator_devices`,
		`SELECT json_group_array(json_array(seq,at,action,object,actor,detail,hex(command)) ORDER BY seq) FROM events`,
		`SELECT json_group_array(json_array(id,path,version,deleted) ORDER BY id) FROM secrets`,
	} {
		var text string
		err := db.QueryRow(query).Scan(&text)
		if err != nil {
			return [32]byte{}, err
		}
		fmt.Fprintf(h, "%d:%s", len(text), text)
	}
	return [32]byte(h.Sum(nil)), nil
}

func custodySeedMatches(seed, public []byte) bool {
	if len(seed) != ed25519.SeedSize {
		return false
	}
	k := ed25519.NewKeyFromSeed(seed)
	defer clear(k)
	return bytes.Equal(k[ed25519.SeedSize:], public)
}

func custodyLabel(p custodyPlan, label []byte) []byte {
	return append(append([]byte("clavigo/disposable-custody/v1/"), p.Inventory[:]...), label...)
}

func convertFixture(v *vault, p custodyPlan, stop func(string), verify func(string, []byte) error) error {
	worker, err := custodyKEM.NewPublicKey(p.Worker)
	if err != nil {
		return err
	}
	broker, err := custodyKEM.NewPublicKey(p.Broker)
	if err != nil || bytes.Equal(p.Worker, p.Broker) {
		return ErrPermission
	}
	return v.write(func(tx *sql.Tx) error {
		if got, err := custodyInventory(tx); err != nil || got != p.Inventory {
			return ErrPermission
		}
		if err := migration.VerifySource(tx, 9); err != nil {
			return err
		}
		stop("validated")
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM versions`).Scan(&n); err != nil || n != 3 {
			return ErrPermission
		}
		for _, role := range []string{"targets", "snapshot", "timestamp"} {
			var id string
			var pub, sealed []byte
			err := tx.QueryRow(`SELECT s.id,m.public,v.ciphertext FROM secrets s JOIN managed_keys m ON s.id=m.secret AND m.version=s.version JOIN versions v ON v.secret=m.secret AND v.version=m.version WHERE s.path=? AND s.deleted=0 AND m.state='active' AND m.version=1`, "bakery/"+role).Scan(&id, &pub, &sealed)
			if err != nil {
				return err
			}
			policy, err := policyFor(tx, id, 1)
			if err != nil || policy.Role != role || policy.Repository != "bakery/store" {
				return ErrPermission
			}
			label := policy.label(id, 1, pub)
			info := custodyLabel(p, label)
			stop("before-" + role)
			seed, err := v.box.Open(nil, nil, sealed, label)
			if err != nil || !custodySeedMatches(seed, pub) {
				clear(seed)
				return ErrPermission
			}
			inner, err := hpke.Seal(broker, hpke.HKDFSHA256(), hpke.AES256GCM(), info, seed)
			clear(seed)
			if err != nil {
				return err
			}
			outer, err := hpke.Seal(worker, hpke.HKDFSHA256(), hpke.AES256GCM(), info, inner)
			clear(inner)
			if err != nil {
				return err
			}
			res, err := tx.Exec(`UPDATE versions SET ciphertext=? WHERE secret=? AND version=1`, outer, id)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				return ErrPermission
			}
			stop("after-" + role)
			var staged []byte
			if err := tx.QueryRow(`SELECT ciphertext FROM versions WHERE secret=? AND version=1`, id).Scan(&staged); err != nil {
				return err
			}
			if verify == nil || verify(role, staged) != nil {
				return ErrPermission
			}
			stop("verified-" + role)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", rehearsalVersion)); err != nil {
			return err
		}
		stop("before-commit")
		return nil
	})
}

// The source is intentionally an old schema. Never relax the real opener.
func openFixtureNine() (*vault, error) {
	path, key, err := storage.Paths()
	if err != nil {
		return nil, err
	}
	box, err := storage.UnlockKey(key, fixturePassword)
	if err != nil {
		return nil, err
	}
	v, err := connectDB(path, box)
	if err != nil {
		return nil, err
	}
	if err = migration.VerifySource(v.db, 9); err == nil {
		err = storage.VerifyKey(v.db, v.box)
	}
	if err != nil {
		v.db.Close()
		return nil, err
	}
	return v, nil
}

func TestCustodyRehearsal(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if stage := os.Getenv("CLAVIGO_FIXTURE_CRASH"); stage != "" {
		// Only accept a fresh relative fixture under the subprocess working directory.
		dir, err := os.Getwd()
		check(err)
		t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "trial.db"))
		t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "trial.key"))
		var p custodyPlan
		in := json.NewDecoder(os.Stdin)
		check(in.Decode(&p))
		v, err := openFixtureNine()
		check(err)
		stop := func(at string) {
			if stage == at {
				os.Exit(73)
			}
		}
		verify := func(role string, sealed []byte) error {
			if err := json.NewEncoder(os.Stdout).Encode(stagedIdentity{role, sealed}); err != nil {
				return err
			}
			var receipt [32]byte
			if in.Decode(&receipt) != nil || receipt != sha256.Sum256(sealed) {
				return ErrPermission
			}
			return nil
		}
		check(convertFixture(v, p, stop, verify))
		stop("after-commit")
		t.Fatal("missed interruption")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "trial.db")
	key := filepath.Join(dir, "trial.key")
	t.Setenv("CLAVIGO_VAULT", path)
	t.Setenv("CLAVIGO_KEY_FILE", key)
	check(InitProtected(fixturePassword))
	v, err := openForUnlock(fixturePassword)
	check(err)
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	worker := startFixtureWorker(t)
	workerKey, err := grant.MachineKey(worker.cert)
	check(err)
	_, err = v.db.Exec(`INSERT INTO machines VALUES ('worker',?,'',0,0)`, worker.cert.Raw)
	check(err)
	_, err = v.db.Exec(`INSERT INTO machine_tokens VALUES ('worker',randomblob(32))`)
	check(err)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	check(err)
	clear(priv)
	desk, err := x509.ParseCertificate(der)
	check(err)
	_, err = v.db.Exec(`INSERT INTO machines VALUES ('desk',?,'',0,0)`, der)
	check(err)
	_, err = v.db.Exec(`INSERT INTO operator_devices VALUES ('owner','desk')`)
	check(err)
	pins := map[string]pinnedSigner{}
	for i, role := range []string{"targets", "snapshot", "timestamp"} {
		policy := tufPolicy{Repository: "bakery/store", Role: role, Until: now.Add(time.Hour).Format(time.RFC3339)}
		if i == 0 {
			policy.Prefix = "store_"
		}
		file := filepath.Join(dir, role+".json")
		check(os.WriteFile(file, []byte(policy.encoded()), 0600))
		check(v.manageKey("generate", []string{"bakery/" + role, "--type", "ed25519", "--tuf", file}))
		check(legacyBinding(v, role, "bakery/"+role))
		pin := pinnedSigner{policy: policy}
		check(v.db.QueryRow(`SELECT secret,public FROM managed_keys JOIN resources USING(secret) WHERE name=?`, role).Scan(&pin.id, &pin.public))
		pins[role] = pin
		_, err = v.db.Exec(`INSERT INTO tuf_versions VALUES(?,?,?)`, policy.Repository, role, i+7)
		check(err)
	}
	_, err = v.db.Exec(dropPins + `PRAGMA user_version=9`)
	check(err)
	t.Run("reset-authority", func(t *testing.T) { testResetSigningVault(t, v, pins) })
	inventory, err := custodyInventory(v.db)
	check(err)
	broker, err := custodyKEM.GenerateKey()
	check(err)
	plan := custodyPlan{workerKey[:], broker.PublicKey().Bytes(), inventory}
	// Refuse a stale independent inventory and identical participants.
	bad := plan
	bad.Inventory[0] ^= 1
	accept := func(string, []byte) error { return nil }
	if err := convertFixture(v, bad, func(string) {}, accept); !errors.Is(err, ErrPermission) {
		t.Fatal("accepted mismatched inventory")
	}
	bad = plan
	bad.Broker = plan.Worker
	if err := convertFixture(v, bad, func(string) {}, accept); !errors.Is(err, ErrPermission) {
		t.Fatal("accepted one party in both roles")
	}
	// A failed final check must roll back even the first two conversions.
	verified := 0
	refuseLast := func(role string, _ []byte) error {
		verified++
		if role == "timestamp" {
			return ErrPermission
		}
		return nil
	}
	if err := convertFixture(v, plan, func(string) {}, refuseLast); !errors.Is(err, ErrPermission) || verified != 3 {
		t.Fatal("conversion did not stop on the final refusal")
	}
	check(v.db.Close())
	for _, stage := range []string{"validated", "before-targets", "after-targets", "verified-targets", "before-snapshot", "after-snapshot", "verified-snapshot", "before-timestamp", "after-timestamp", "verified-timestamp", "before-commit", "after-commit"} {
		t.Run(stage, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCustodyRehearsal$")
			cmd.Dir = dir
			cmd.Env = []string{"CLAVIGO_FIXTURE_CRASH=" + stage}
			verifyStaged(t, cmd, plan, pins, worker, broker)
			err := cmd.Wait()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("unexpected fixture exit %v", err)
			}
			committed := stage == "after-commit"
			var db *vault
			if committed {
				if old, err := openFixtureNine(); err == nil {
					old.db.Close()
					t.Fatal("legacy reader opened migrated fixture")
				}
				must(os.Remove(key))
				db, err = connectDB(path, nil)
			} else {
				db, err = openFixtureNine()
			}
			must(err)
			defer db.db.Close()
			var version int
			var integrity string
			must(db.db.QueryRow("PRAGMA user_version").Scan(&version))
			must(db.db.QueryRow("PRAGMA integrity_check").Scan(&integrity))
			if integrity != "ok" || committed && version != rehearsalVersion || !committed && version != 9 {
				t.Fatal("invalid recovered schema")
			}
			got, err := custodyInventory(db.db)
			must(err)
			if got != inventory {
				t.Fatal("identity, history, binding or policy changed")
			}
			for _, role := range []string{"targets", "snapshot", "timestamp"} {
				var id string
				var public, sealed []byte
				must(db.db.QueryRow(`SELECT secret,public,ciphertext FROM managed_keys JOIN versions USING(secret,version) JOIN secrets ON secrets.id=secret WHERE path=?`, "bakery/"+role).Scan(&id, &public, &sealed))
				p, err := policyFor(db.db, id, 1)
				must(err)
				label := p.label(id, 1, public)
				var seed []byte
				if committed {
					info := custodyLabel(plan, label)
					open := func(k hpke.PrivateKey, b []byte) ([]byte, error) {
						return hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), info, b)
					}
					if _, err = open(broker, sealed); err == nil {
						t.Fatal("broker opened outer layer")
					}
					stripped := custodyLabel(plan, managedLabel(id, 1, public))
					if _, err := worker.contribute(stripped, sealed); !errors.Is(err, ErrPermission) {
						t.Fatal("accepted missing signing restriction")
					}
					inner, err := worker.contribute(info, sealed)
					must(err)
					if _, err = worker.contribute(info, inner); !errors.Is(err, ErrPermission) {
						t.Fatal("worker opened inner layer")
					}
					seed, err = open(broker, inner)
					clear(inner)
					must(err)
				} else {
					seed, err = db.box.Open(nil, nil, sealed, label)
					must(err)
				}
				match := custodySeedMatches(seed, public)
				clear(seed)
				if !match {
					t.Fatal("signing identity changed")
				}
				if committed {
					testConvertedSigner(t, db, plan, pins[role], sealed, worker, broker, desk)
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}
