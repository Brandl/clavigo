package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestDelegation(t *testing.T) {
	now := time.Now()
	owner, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	client, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	server, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	root, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := Catalog{Vault: "bakery", Revision: rand.Text(), Owner: Public(owner), Recipient: Recipient{"store", "orders", Public(client), Public(server)}}
	records := map[Ref]Record{}
	for _, path := range []string{"prod/ship", "prod/ship/sub/token", "prod/shipping", "private"} {
		for _, field := range []string{"token", "password"} {
			ref := Ref{c.Vault, rand.Text(), field, 1}
			r, err := Encrypt(c.Owner, ref, []byte("fixture-"+path+field))
			if err != nil {
				t.Fatal(err)
			}
			records[ref] = r
			c.Entries = append(c.Entries, Entry{path, ref, r.Digest()})
		}
	}
	pin := c.Pin()
	q := Request{Node: "prod/ship", Field: "token", Action: "borrow", Until: now.Unix() + 600, Uses: 1}
	for _, change := range []func(*Catalog){func(d *Catalog) { d.Recipient.Client = Public(owner) }, func(d *Catalog) { d.Recipient.Machine = "another" }, func(d *Catalog) { d.Recipient.Server = Public(client) }, func(d *Catalog) { d.Entries = d.Entries[1:] }, func(d *Catalog) { d.Entries[0].Path = "private" }, func(d *Catalog) { d.Entries[0].Ref.Version++ }} {
		d := c
		d.Entries = append([]Entry(nil), c.Entries...)
		change(&d)
		if _, err := d.Issue(pin, owner, sign, q, records, now); err == nil {
			t.Fatal("accepted modified catalog")
		}
	}
	for _, mode := range []string{"borrow", "broker"} {
		t.Run(mode, func(t *testing.T) {
			first, last := server, client
			if mode == "broker" {
				first, last = client, server
				q.Action = "broker"
				q.Origin = "https://ship.example"
				q.Method = "GET"
				q.Path = "/labels"
			}
			ts, err := c.Issue(pin, owner, sign, q, records, now)
			if err != nil || len(ts) != 2 {
				t.Fatal("scope", err)
			}
			if ts[0].Policy() != ts[1].Policy() {
				t.Fatal("budget not shared")
			}
			raw, err := json.Marshal(ts[0])
			if err != nil {
				t.Fatal(err)
			}
			var a Ticket
			if err = json.Unmarshal(raw, &a); err != nil {
				t.Fatal(err)
			}
			r := records[a.Entry().Ref]
			inner, err := a.Contribution(root, first, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = a.Contribution(root, last, now); err == nil {
				t.Fatal("wrong first party")
			}
			if _, err = a.Decrypt(root, first, r, inner, now); err == nil {
				t.Fatal("wrong final party")
			}
			if _, err = a.Decrypt(root, last, r, inner, time.Unix(q.Until, 0)); err == nil {
				t.Fatal("accepted expiry")
			}
			if _, err = ts[1].Decrypt(root, last, records[ts[1].Entry().Ref], inner, now); err == nil {
				t.Fatal("cross-leaf contribution")
			}
			if _, err = a.Decrypt(root, last, records[c.Entries[1].Ref], inner, now); err == nil {
				t.Fatal("field substitution")
			}
			if got, err := a.Decrypt(root, last, r, inner, now); err != nil || string(got) != "fixture-prod/shiptoken" {
				t.Fatal("wrong delivery", err)
			}
			tampered := a
			tampered.Statement.Claim.Policy.Request.Uses++
			if tampered.Verify(root, now) {
				t.Fatal("unsigned extension")
			}
			tampered = a
			tampered.Statement.Claim.Policy.Request.Path = "/other"
			if tampered.Verify(root, now) {
				t.Fatal("route substitution")
			}
			if _, err := r.Recover(server); err == nil {
				t.Fatal("server recovered owner copy")
			}
			r.Data[0] ^= 1
			if _, err = a.Decrypt(root, last, r, inner, now); err == nil {
				t.Fatal("changed ciphertext")
			}
			r.Data[0] ^= 1
		})
	}
}
