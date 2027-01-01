package broker

import (
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func TestSignedReview(t *testing.T) {
	executor, err := grant.Generate()
	if err != nil {
		t.Fatal(err)
	}
	password := []byte("disposable bakery password")
	authority, err := grant.NewAuthority(grant.Public(executor), password)
	if err != nil {
		t.Fatal(err)
	}
	a := &approval{expires: time.Now().Add(time.Minute), binding: new(vault.Binding), actor: scope.Context{Client: "builds"}, version: 1}
	b := broker{authority: authority, pending: map[string]*approval{"request": a}}
	view, ok := b.beginReview("request", "desk")
	if !ok {
		t.Fatal("no review")
	}
	d := decision{reviewer: &vault.Reviewer{Device: "desk"}, proof: view.Proof, action: "deny"}
	if b.applyDecision(view.ID, d) != errInvalidReview {
		t.Fatal("unsigned decision accepted")
	}
	d.signature, err = authority.SignReview(password, view.digest(d))
	if err != nil || !authority.Identity.VerifyReview(view.digest(d), d.signature) {
		t.Fatal("invalid signed review", err)
	}
	for _, change := range []func(*decision){func(x *decision) { x.action = "grant" }, func(x *decision) { x.rules = []string{"0"} }, func(x *decision) { x.uses = "unlimited" }, func(x *decision) { x.follow = true }, func(x *decision) { x.duration = "30m" }} {
		changed := d
		change(&changed)
		if b.applyDecision(view.ID, changed) != errInvalidReview {
			t.Fatal("changed selection passed verification")
		}
	}
	a.version++
	if b.applyDecision(view.ID, d) != errInvalidReview {
		t.Fatal("changed version passed verification")
	}
	a.version--
	reopened, _ := b.beginReview(view.ID, "desk")
	d.proof = reopened.Proof
	if b.applyDecision(view.ID, d) != errInvalidReview || !a.reviewable() {
		t.Fatal("reused signature with new proof")
	}
	view.Signing = &vault.SignatureReview{SHA256: "reviewed digest", Bytes: 512}
	sig, err := authority.SignReview(password, view.digest(d))
	if err != nil {
		t.Fatal(err)
	}
	view.Signing.SHA256 = "different digest"
	if authority.Identity.VerifyReview(view.digest(d), sig) {
		t.Fatal("signature applied to another message")
	}
}
