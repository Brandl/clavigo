package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
)

// Exercise the proposed cutover against real version ciphertext, not a second
// encoding of the old vault. Production opens and updates are unchanged.
func TestRehearseScopedVersions(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "source.db")
	key := filepath.Join(dir, "source.key")
	t.Setenv("CLAVIGO_VAULT", db)
	t.Setenv("CLAVIGO_KEY_FILE", key)
	check(InitProtected(fixturePassword))
	v, err := openForUnlock(fixturePassword)
	check(err)
	defer v.db.Close()
	const path = "shipping/account"
	for _, value := range []string{"first-fixture", "second-fixture"} {
		check(v.put(path, fields{"token": []byte(value), "admin": []byte("other-fixture")}, nil, 0))
	}
	check(v.manageKey("generate", []string{"shipping/sign", "--type", "ed25519"}))
	var id, managed string
	check(v.db.QueryRow(`SELECT id FROM secrets WHERE path=?`, path).Scan(&id))
	check(v.db.QueryRow(`SELECT id FROM secrets WHERE path='shipping/sign'`).Scan(&managed))
	owner, err := grant.Generate()
	check(err)
	machine, err := grant.Generate()
	check(err)
	broker, err := grant.Generate()
	check(err)
	root, sign, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	catalog := grant.Catalog{Vault: rand.Text(), Revision: rand.Text(), Owner: grant.Public(owner), Recipient: grant.Recipient{Machine: "store", Project: "orders", Client: grant.Public(machine), Server: grant.Public(broker)}}
	versions := make(map[grant.Ref]grant.Record)
	check(v.write(func(tx *sql.Tx) error {
		if _, err := v.readVersion(tx, managed, 1); err == nil {
			t.Fatal("managed seed entered ordinary conversion")
		}
		for version := 1; version <= 2; version++ {
			values, err := v.readVersion(tx, id, version)
			if err != nil {
				return err
			}
			for field, value := range values {
				ref := grant.Ref{Vault: catalog.Vault, Secret: id, Field: field, Version: version}
				rec, err := grant.Encrypt(catalog.Owner, ref, value)
				if err != nil {
					return err
				}
				recovered, err := rec.Recover(owner)
				if err != nil || !bytes.Equal(recovered, value) {
					t.Fatal("recovery mismatch")
				}
				clear(recovered)
				clear(value)
				versions[ref] = rec
				if version == 2 {
					catalog.Entries = append(catalog.Entries, grant.Entry{Path: path, Ref: ref, Hash: rec.Digest()})
				}
			}
		}
		return nil
	}))
	pin := catalog.Pin()
	now := time.Now()
	q := grant.Request{Node: "shipping", Field: "token", Action: "borrow", Until: now.Unix() + 600, Uses: 1}
	tickets, err := catalog.Issue(pin, owner, sign, q, versions, now)
	check(err)
	if len(tickets) != 1 || tickets[0].Entry().Ref.Version != 2 {
		t.Fatal("history or another field included")
	}
	// Only the envelope and the selected encrypted record cross this boundary.
	data, err := json.Marshal(tickets)
	check(err)
	if bytes.Contains(data, []byte("fixture")) {
		t.Fatal("plaintext in grant")
	}
	check(v.db.Close())
	check(os.Remove(key))
	check(os.Remove(db))
	owner = nil
	clear(sign)
	var received []grant.Ticket
	check(json.Unmarshal(data, &received))
	ticket := received[0]
	contribution, err := ticket.Contribution(root, broker, now)
	check(err)
	defer clear(contribution)
	for ref, r := range versions {
		value, err := ticket.Decrypt(root, machine, r, contribution, now)
		if ref == ticket.Entry().Ref {
			if err != nil || string(value) != "second-fixture" {
				t.Fatal("wrong version after cutover")
			}
		} else if err == nil {
			t.Fatal("another version or field was disclosed")
		}
		clear(value)
	}
}
