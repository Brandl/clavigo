package grant

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestOwnerAuthority(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old, next := []byte(rand.Text()), []byte(rand.Text())
	server, err := Generate()
	must(err)
	machine, err := Generate()
	must(err)
	a, err := NewAuthority(Public(server), old)
	must(err)
	pin := a.Identity.Pin()
	ref := Ref{"bakery", "shipping", "token", 1}
	record, err := Encrypt(a.Identity.Recovery, ref, []byte("fixture-value"))
	must(err)
	catalog := Catalog{Vault: ref.Vault, Revision: rand.Text(), Owner: a.Identity.Recovery, Recipient: Recipient{"desktop", "store", Public(machine), Public(server)}, Entries: []Entry{{"shared/shipping", ref, record.Digest()}}}
	cp := catalog.Pin()
	records := map[Ref]Record{ref: record}
	now := time.Now()
	q := Request{Action: "borrow", Node: "shared", Field: ref.Field, Uses: 1, Until: now.Unix() + 600}
	verify := func(a Authority, password []byte) {
		t.Helper()
		ts, err := a.Delegate(pin, password, catalog, cp, q, records, now)
		must(err)
		inner, err := ts[0].Contribution(a.Identity.Issuer, server, now)
		must(err)
		defer clear(inner)
		value, err := ts[0].Decrypt(a.Identity.Issuer, machine, record, inner, now)
		must(err)
		if string(value) != "fixture-value" {
			t.Fatal("wrong credential")
		}
	}
	verify(a, old)
	b, err := a.Rewrap(old, next)
	must(err)
	if b.Identity.Pin() != pin || bytes.Equal(b.Protected, a.Protected) || b.Check(old) == nil {
		t.Fatal("password change did not preserve authority and replace wrapping")
	}
	data, err := json.Marshal(b)
	must(err)
	var loaded Authority
	must(json.Unmarshal(data, &loaded))
	verify(loaded, next)
	bad := loaded
	bad.Identity.Executor = Public(machine)
	if bad.Valid(Public(machine)) || bad.Check(next) == nil {
		t.Fatal("accepted substituted executor")
	}
	catalog.Recipient.Server = Public(machine)
	if _, err = loaded.Delegate(pin, next, catalog, catalog.Pin(), q, records, now); err == nil {
		t.Fatal("accepted substituted catalog executor")
	}
	loaded.Protected[len(loaded.Protected)-1] ^= 1
	if loaded.Check(next) == nil {
		t.Fatal("accepted changed owner ciphertext")
	}
	raw, err := server.Bytes()
	must(err)
	defer clear(raw)
	if _, err = Private(raw, Public(machine)); err == nil {
		t.Fatal("accepted mismatched private key")
	}
}
