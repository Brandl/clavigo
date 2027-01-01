package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// A fresh process ensures the test CA is read before the first TLS dial.
func TestExecution(t *testing.T) {
	if os.Getenv("CLAVIGO_TEST_EXECUTOR") != "yes" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestExecution$")
		cmd.Env = append(os.Environ(), "CLAVIGO_TEST_EXECUTOR=yes")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return
	}
	ctx := t.Context()
	dir := t.TempDir()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	deny := func(err error) {
		t.Helper()
		if !errors.Is(err, errDenied) {
			t.Fatalf("expected refusal: %v", err)
		}
	}
	var calls atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Authorization") != "Bearer fixture-token" || r.Method != "POST" || r.URL.RequestURI() != "/labels" || string(b) != `{"parcel":42}` {
			t.Error("unexpected provider request")
			w.WriteHeader(403)
			return
		}
		io.WriteString(w, "accepted")
	}))
	defer upstream.Close()
	ca := filepath.Join(dir, "ca.crt")
	check(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600))
	t.Setenv("SSL_CERT_FILE", ca)
	owner, err := Generate()
	check(err)
	requester, err := Generate()
	check(err)
	server, err := Generate()
	check(err)
	root, sign, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	peer := Recipient{"desktop", "orders", Public(requester), Public(server)}
	cat := Catalog{Vault: "bakery", Revision: rand.Text(), Owner: Public(owner), Recipient: peer}
	records := map[Ref]Record{}
	for _, path := range []string{"shipping", "shipping/test"} {
		ref := Ref{"bakery", rand.Text(), "token", 1}
		r, err := Encrypt(cat.Owner, ref, []byte("fixture-token"))
		check(err)
		records[ref] = r
		cat.Entries = append(cat.Entries, Entry{path, ref, r.Digest()})
	}
	pin := cat.Pin()
	issue := func(action string, uses int) []Ticket {
		q := Request{Action: action, Node: "shipping", Field: "token", Uses: uses, Until: time.Now().Unix() + 300}
		if action == "broker" {
			q.Method = "POST"
			q.Origin = upstream.URL
			q.Path = "/labels"
		}
		ts, err := cat.Issue(pin, owner, sign, q, records, time.Now())
		check(err)
		return ts
	}
	borrow, broker, race := issue("borrow", 2), issue("broker", 3), issue("borrow", 1)
	clear(sign)
	owner = nil
	dbpath := filepath.Join(dir, "ledger.db")
	openDB := func() *sql.DB {
		db, err := sql.Open("sqlite", dbpath+"?_txlock=immediate&_pragma=busy_timeout(5000)")
		check(err)
		db.SetMaxOpenConns(4)
		return db
	}
	db := openDB()
	_, err = db.Exec(`CREATE TABLE scoped_grants(id TEXT PRIMARY KEY,remaining INTEGER NOT NULL CHECK(remaining>=0),revoked INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE scoped_leaves(grant_id TEXT,secret TEXT,ticket BLOB NOT NULL,PRIMARY KEY(grant_id,secret));
 CREATE TABLE scoped_uses(grant_id TEXT,attempt TEXT,committed INTEGER,machine TEXT,project TEXT,action TEXT,secret TEXT,field TEXT,version INTEGER,PRIMARY KEY(grant_id,attempt));`)
	check(err)
	s := Executor{db, root, server, func(*sql.Tx, Operation) error { return nil }}
	c := Client{root, peer, requester}
	deny(s.Install(ctx, []Ticket{borrow[0], broker[1]}))
	check(s.Install(ctx, borrow))
	check(s.Install(ctx, broker))
	check(s.Install(ctx, race))
	deny(s.Install(ctx, borrow))
	check(db.Close())
	db = openDB()
	s = Executor{db, root, server, func(*sql.Tx, Operation) error { return nil }}
	resolve := func(tx *sql.Tx, e Entry) (Live, error) { return Live{peer, pin, records[e.Ref]}, nil }
	op := func(t Ticket) Operation {
		p := t.Policy()
		q := p.Request
		return Operation{rand.Text(), p.ID, t.Entry(), q.Action, q.Origin, q.Method, q.Path}
	}
	a := op(borrow[0])
	otherKey, err := Generate()
	check(err)
	wrongServer := Executor{db, root, otherKey, func(*sql.Tx, Operation) error { return nil }}
	_, err = wrongServer.Borrow(ctx, a, resolve)
	deny(err)
	wrongRoot, _, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	wrongIssuer := Executor{db, wrongRoot, server, func(*sql.Tx, Operation) error { return nil }}
	_, err = wrongIssuer.Borrow(ctx, a, resolve)
	deny(err)
	_, err = s.Offer(ctx, a, resolve)
	deny(err)
	_, err = s.Borrow(ctx, a, nil)
	deny(err)
	d, err := s.Borrow(ctx, a, resolve)
	check(err)
	v, err := c.Receive(a, d, time.Now())
	check(err)
	if string(v) != "fixture-token" {
		t.Fatal("wrong borrow")
	}
	clear(v)
	_, err = s.Borrow(ctx, a, resolve)
	deny(err)
	other := op(borrow[1])
	other.ID = a.ID
	_, err = s.Borrow(ctx, other, resolve)
	deny(err)
	_, err = s.Borrow(ctx, op(borrow[1]), resolve)
	check(err)
	_, err = s.Borrow(ctx, op(borrow[0]), resolve)
	deny(err)
	b := op(broker[0])
	ticket, err := s.Offer(ctx, b, resolve)
	check(err)
	inner, err := c.Contribute(b, ticket, time.Now())
	check(err)
	body := []byte(`{"parcel":42}`)
	_, err = s.Borrow(ctx, b, resolve)
	deny(err)
	wrong := b
	wrong.Path = "/refund"
	_, err = c.Contribute(wrong, ticket, time.Now())
	deny(err)
	_, err = s.Execute(ctx, wrong, resolve, inner, body)
	deny(err)
	_, err = s.Execute(ctx, b, resolve, inner, nil)
	deny(err)
	_, err = s.Execute(ctx, b, resolve, []byte("wrong"), body)
	deny(err)
	original := pin
	cat.Revision = rand.Text()
	pin = cat.Pin()
	_, err = s.Execute(ctx, b, resolve, inner, body)
	deny(err)
	pin = original
	peer.Project = "other"
	_, err = s.Execute(ctx, b, resolve, inner, body)
	deny(err)
	peer.Project = "orders"
	_, err = db.Exec(`CREATE TRIGGER stop_audit BEFORE INSERT ON scoped_uses BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;`)
	check(err)
	_, err = s.Execute(ctx, b, resolve, inner, body)
	deny(err)
	_, err = db.Exec(`DROP TRIGGER stop_audit`)
	check(err)
	if calls.Load() != 0 {
		t.Fatal("denied call reached provider")
	}
	result, err := s.Execute(ctx, b, resolve, inner, body)
	check(err)
	if result.Status != 200 {
		t.Fatal(result.Status)
	}
	data, err := io.ReadAll(result.Body)
	check(err)
	check(result.Body.Close())
	if string(data) != "accepted" {
		t.Fatal("provider output")
	}
	_, err = s.Execute(ctx, b, resolve, inner, body)
	deny(err)
	var remaining int
	check(db.QueryRow(`SELECT remaining FROM scoped_grants WHERE id=?`, b.Grant).Scan(&remaining))
	if remaining != 2 {
		t.Fatal("wrong budget")
	}
	_, err = db.Exec(`UPDATE scoped_grants SET remaining=remaining+1 WHERE id=?`, b.Grant)
	check(err)
	_, err = s.Offer(ctx, b, resolve)
	deny(err)
	_, err = db.Exec(`UPDATE scoped_grants SET remaining=remaining-1 WHERE id=?`, b.Grant)
	check(err)
	b.ID = rand.Text()
	_, err = s.Offer(ctx, b, resolve)
	check(err)
	check(s.Revoke(ctx, b.Grant))
	_, err = s.Execute(ctx, b, resolve, inner, body)
	deny(err)
	deny(s.Install(ctx, broker))
	if calls.Load() != 1 {
		t.Fatal("duplicate dispatch")
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for i := range 32 {
		wg.Go(func() {
			_, err := s.Borrow(ctx, op(race[i%2]), resolve)
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, errDenied) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("shared budget race")
	}
	var count int
	check(db.QueryRow(`SELECT COUNT(*) FROM scoped_uses`).Scan(&count))
	if count != 4 {
		t.Fatal("wrong committed use count")
	}
	check(db.Close())
	db = openDB()
	defer db.Close()
	s = Executor{db, root, server, func(*sql.Tx, Operation) error { return nil }}
	_, err = s.Borrow(ctx, op(race[0]), resolve)
	deny(err)
	_, err = s.Offer(ctx, op(broker[0]), resolve)
	deny(err)
	deny(s.Install(ctx, broker))
	disk, err := os.ReadFile(dbpath)
	check(err)
	if bytes.Contains(disk, inner) || bytes.Contains(disk, d.Inner) || bytes.Contains(disk, []byte("fixture-token")) {
		t.Fatal("stored contribution or plaintext")
	}
}
