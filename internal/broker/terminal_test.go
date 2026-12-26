package broker

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

type testTerminal struct {
	io.Reader
	io.Writer
}

func TestPendingSelection(t *testing.T) {
	now := time.Now()
	entry := func(rule string, expiry time.Duration) *approval {
		a := &approval{expires: now.Add(expiry), binding: new(vault.Binding), reviewToken: "existing-proof"}
		if rule != "" {
			a.proposal = &scope.Proposal{Rules: []string{rule}}
		}
		return a
	}
	b := broker{pending: map[string]*approval{"read": entry("GET /runs", time.Minute), "write": entry("POST /rerun", 2*time.Minute), "borrow": entry("", 3*time.Minute), "expired": entry("", -time.Second), "done": entry("", time.Minute)}}
	b.pending["done"].decision = "deny"
	pending := b.pendingReviews()
	if len(pending) != 3 || pending[0].ID != "read" || b.pending["read"].reviewToken != "existing-proof" {
		t.Fatal("listing changed or included inactive reviews")
	}
	var out strings.Builder
	id, err := chooseReview(testTerminal{strings.NewReader("2\n"), &out}, pending)
	if err != nil || id != "write" {
		t.Fatal("wrong request selected")
	}
	for _, label := range []string{"GET /runs", "POST /rerun", "DISCLOSE PLAINTEXT"} {
		if !strings.Contains(out.String(), label) {
			t.Fatal("missing operation summary")
		}
	}
	if _, err := chooseReview(testTerminal{strings.NewReader("\n"), io.Discard}, pending); err == nil {
		t.Fatal("empty selection accepted")
	}
}

func TestShortReviewLimits(t *testing.T) {
	for _, tc := range []struct {
		rule, duration, uses string
		quick                bool
	}{
		{"GET /runs", "5m", "1", true}, {"GET /runs/*", "5m", "1", false}, {"POST /runs", "5m", "1", false}, {"GET /runs", "permanent", "1", false}, {"GET /runs", "5m1s", "1", false}, {"GET /runs", "5m", "2", false},
	} {
		view := reviewDetails{Proposal: &scope.Proposal{Rules: []string{tc.rule}, Duration: tc.duration, Uses: tc.uses}}
		fields, err := terminalDecision(testTerminal{strings.NewReader("grant\n"), io.Discard}, view)
		if (err == nil) != tc.quick || fields.Get("follow") != "" {
			t.Fatalf("unexpected fast path: %+v", tc)
		}
		if _, err := terminalDecision(testTerminal{strings.NewReader("\n"), io.Discard}, view); err == nil {
			t.Fatal("blank input accepted")
		}
	}
}
