package vault

import (
	"context"
	"crypto/x509"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
)

func TestSignatureAuthority(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CLAVIGO_VAULT", filepath.Join(dir, "vault.db"))
	t.Setenv("CLAVIGO_KEY_FILE", filepath.Join(dir, "key"))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(InitProtected(fixturePassword))
	v, err := openForUnlock(fixturePassword)
	must(err)
	defer v.db.Close()
	const path = "bakery/demo"
	must(v.manageKey("generate", []string{path, "--type", "ed25519"}))
	must(v.bindSigner("receipts", path, "1", false, ""))
	r, err := v.binding("receipts")
	must(err)
	if r.API() || r.AuthorizeDisclosure("grant", "worker", "test", 1, time.Now().Add(time.Hour)) == nil ||
		v.addGrant("receipts", "global", []string{"--allow", "GET /"}) == nil {
		t.Fatal("signing key accepted an unrelated grant")
	}
	var public []byte
	must(v.db.QueryRow(`SELECT public FROM managed_keys`).Scan(&public))
	actor := scope.Context{Client: "worker"}
	request := func(r *Binding, c scope.Context) *SignatureRequest {
		t.Helper()
		q, err := r.RequestSignature(c, public, []byte("test message"))
		must(err)
		return q
	}
	grant := func(q *SignatureRequest, id string) *SignatureGrant {
		t.Helper()
		g, err := q.Decide(nil, id, true, time.Now().Add(time.Minute))
		must(err)
		return g
	}
	denied := func(g *SignatureGrant, ctx context.Context, c scope.Context) {
		t.Helper()
		if sig, err := g.Sign(ctx, c); err == nil || sig != nil {
			t.Fatal("returned signature without current authority and committed audit")
		}
	}
	synctest.Test(t, func(t *testing.T) {
		q := request(r, actor)
		if g, err := q.Decide(nil, "stale", true, time.Now()); g != nil || err == nil {
			t.Fatal("approved at deadline")
		}
		g := grant(request(r, actor), "expires")
		time.Sleep(time.Minute)
		denied(g, t.Context(), actor)
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g := grant(request(r, actor), "cancel")
	denied(g, ctx, actor)
	denied(g, t.Context(), actor)
	token, err := r.Start(actor, []byte("parent"), time.Hour)
	must(err)
	session, _, err := r.Session(token)
	must(err)
	g = grant(request(r, session), "session")
	denied(g, t.Context(), actor)
	must(v.End(session.Session))
	denied(g, t.Context(), session)
	_, err = v.db.Exec(`INSERT INTO machines(name,certificate,management,auditor) VALUES('store',x'01','',0)`)
	must(err)
	must(v.machines("permissions", []string{"store", "--operator"}))
	reviewer := &Reviewer{Device: "store", Peer: &x509.Certificate{Raw: []byte{1}, NotAfter: time.Now().Add(time.Hour)}}
	if !r.CanReview(reviewer) {
		t.Fatal("expected eligible reviewer")
	}
	qBeforeRevocation := request(r, actor)
	must(v.machines("permissions", []string{"store"}))
	if g, err := qBeforeRevocation.Decide(reviewer, "withdrawn", true, time.Now().Add(time.Minute)); err != ErrPermission || g != nil {
		t.Fatal("decision transaction ignored permission withdrawal")
	}
	machine := scope.Context{Client: "store", Enrolled: true, Machine: "store"}
	g = grant(request(r, machine), "machine")
	must(v.machines("revoke", []string{"store"}))
	denied(g, t.Context(), machine)
	g = grant(request(r, actor), "audit")
	_, err = v.db.Exec(`CREATE TRIGGER refuse_audit BEFORE INSERT ON events WHEN NEW.action='sign' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END`)
	must(err)
	denied(g, t.Context(), actor)
	_, err = v.db.Exec(`DROP TRIGGER refuse_audit`)
	must(err)
	g = grant(request(r, actor), "rebound")
	must(v.unbind("receipts"))
	must(v.bindSigner("receipts", path, "1", false, ""))
	denied(g, t.Context(), actor)
	r, err = v.binding("receipts")
	must(err)
	q := request(r, actor)
	must(v.manageKey("retire", []string{path, "1"}))
	if g, err := q.Decide(nil, "retired", true, time.Now().Add(time.Minute)); g != nil || err == nil {
		t.Fatal("approval survived retirement")
	}
	var n int
	must(v.db.QueryRow(`SELECT count(*) FROM events WHERE action='sign'`).Scan(&n))
	if n != 0 {
		t.Fatal("charged for a refused signature")
	}
}
