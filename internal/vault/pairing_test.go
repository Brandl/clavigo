package vault

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"path/filepath"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/testutil"
)

func TestPairingDecision(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "vault.key"))
	if err := InitProtected(fixturePassword); err != nil {
		t.Fatal(err)
	}
	testutil.Prompt(t)
	r, err := OpenService()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	begin := func(name string) *Pairing {
		t.Helper()
		p, err := r.BeginPairing(&x509.Certificate{Subject: pkix.Name{CommonName: name}, Raw: []byte(name), NotAfter: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	expire := func(p *Pairing) {
		t.Helper()
		if _, err := r.db.Exec(`UPDATE pairings SET expires=0 WHERE id=?`, p.id); err != nil {
			t.Fatal(err)
		}
	}
	approve := func(code string) error { return r.approvePairing(code, func(string, []byte) error { return nil }) }
	changed := begin("shipping")
	if err := r.approvePairing(changed.Code, func(string, []byte) error { expire(changed); return nil }); err == nil {
		t.Fatal("approved expired review")
	}
	digest := sha256.Sum256([]byte("fixture"))
	race := begin("register")
	if err := approve(race.Code); err != nil {
		t.Fatal(err)
	}
	if err := r.ReserveGatewayNames(map[string]string{"register": "fixture"}); err != nil {
		t.Fatal(err)
	}
	if r.FinishPairing(race, digest[:], grant.Digest{}) == nil {
		t.Fatal("pairing took a gateway name during review")
	}
	r.CancelPairing(race)
	if _, err := r.BeginPairing(race.peer); err == nil {
		t.Fatal("gateway name available for pairing")
	}
	first, other := begin("bakery"), begin("shop")
	if _, err := r.BeginPairing(first.peer); err == nil {
		t.Fatal("issued a second code for a pending name")
	}
	if r.FinishPairing(first, digest[:], grant.Digest{}) == nil || approve(first.Code) != nil {
		t.Fatal("enrollment before approval or lost request")
	}
	if r.FinishPairing(other, digest[:], grant.Digest{}) == nil {
		t.Fatal("approval transferred to another request")
	}
	replaced := *first
	replaced.peer = other.peer
	if r.FinishPairing(&replaced, digest[:], grant.Digest{}) == nil {
		t.Fatal("certificate substitution")
	}
	expire(first)
	expire(other)
	if r.FinishPairing(first, digest[:], grant.Digest{}) == nil || approve(other.Code) == nil {
		t.Fatal("expired approval accepted")
	}
	p := begin("inventory")
	r.CancelPairing(p)
	if approve(p.Code) == nil {
		t.Fatal("approved a disconnected request")
	}
	p = begin("store")
	if err := approve(p.Code); err != nil {
		t.Fatal(err)
	}
	if err := r.FinishPairing(p, digest[:], grant.Digest{}); err != nil {
		t.Fatal(err)
	}
	if r.ReserveGatewayNames(map[string]string{"store": "fixture"}) == nil {
		t.Fatal("gateway acquired enrolled machine name")
	}
	snapshot := filepath.Join(dir, "backup")
	if err := r.backup(snapshot); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "restored"))
	testutil.Prompt(t)
	if err := restoreVault(snapshot); err != nil {
		t.Fatal(err)
	}
	restored, err := openForUnlock(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.db.Close()
	var n int
	if err := restored.db.QueryRow(`SELECT (SELECT count(*) FROM pairings)+(SELECT count(*) FROM machines)+(SELECT count(*) FROM machine_tokens)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("restored pairing authority", err)
	}
}
