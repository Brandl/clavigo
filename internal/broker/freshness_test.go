package broker

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/testutil"
	"github.com/Brandl/clavigo/internal/vault"
)

func TestDecisionBoundary(t *testing.T) {
	setupBuilds(t, "https://ci.example.com")
	testutil.Prompt(t)
	binding, err := vault.OpenBinding("builds")
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close()
	p := &scope.Proposal{Duration: "5m", Uses: "1", Rules: []string{"GET /runs"}}
	a := &approval{expires: time.Now().Add(time.Minute), binding: binding, proposal: p, decided: make(chan struct{})}
	b := broker{pending: map[string]*approval{"runs": a}, routes: &apiRoutes{origins: map[*vault.Binding]*url.URL{binding: {Scheme: "https", Host: "ci.example.com"}}}}
	remote, ok := b.beginReview("runs", "desk")
	if !ok {
		t.Fatal("remote review not issued")
	}
	for _, reviewer := range []*vault.Reviewer{nil, {Device: "store"}} {
		if err := b.applyDecision("runs", decision{reviewer: reviewer, proof: remote.Proof, action: "deny"}); err != errInvalidReview || !a.reviewable() {
			t.Fatal("review proof crossed devices")
		}
	}
	view, ok := b.beginReview("runs", "")
	if !ok {
		t.Fatal("review not issued")
	}
	view.Proposal.Rules[0] = "POST /runs"
	view.Proposal.Uses = "unlimited"
	if p.Rules[0] != "GET /runs" || p.Uses != "1" {
		t.Fatal("review exposed mutable policy")
	}
	for _, d := range []decision{{action: "deny"}, {proof: view.Proof, action: "disclose"}, {proof: view.Proof, action: "grant", uses: "2", duration: "5m", rules: []string{"0"}}} {
		if b.applyDecision("runs", d) == nil || !a.reviewable() {
			t.Fatal("invalid decision accepted or consumed the review")
		}
	}
	// ParseForm can return a partial set of fields alongside an error.
	r := httptest.NewRequest(http.MethodPost, "/decide/runs", strings.NewReader("proof="+view.Proof+"&decision=deny&rule=%zz"))
	r.SetPathValue("id", "runs")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	b.decide(w, r, nil)
	if w.Code != http.StatusBadRequest || !a.reviewable() {
		t.Fatal("malformed form consumed the review")
	}
	if err := b.applyDecision("runs", decision{proof: view.Proof, action: "deny"}); err != nil || a.decision != "deny" {
		t.Fatal("valid decision rejected")
	}
}

func TestReviewFreshness(t *testing.T) {
	setupBuilds(t, "https://ci.example.com")
	testutil.Prompt(t)
	if err := vault.Manage([]string{"resources", "add", "sdk", "--secret", "bakery/ci", "--borrow"}); err != nil {
		t.Fatal(err)
	}
	testutil.Prompt(t)
	binding, err := vault.OpenBinding("sdk")
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close()
	synctest.Test(t, func(t *testing.T) {
		expires := time.Now().Add(5 * time.Minute)
		a := &approval{expires: expires, binding: binding, decided: make(chan struct{})}
		b := &broker{pending: map[string]*approval{"example": a}}
		api := &approval{expires: expires, proposal: new(scope.Proposal)}
		if time.Until(api.reviewDeadline()) != 2*time.Minute {
			t.Fatal("wrong HTTP review window")
		}
		api.expires = time.Now().Add(15 * time.Second)
		if !api.reviewDeadline().Equal(api.expires) {
			t.Fatal("review outlived request")
		}
		review := func() string {
			w := httptest.NewRecorder()
			b.review(w, "example", "")
			var v reviewDetails
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Proof == "" {
				t.Fatal("missing review proof")
			}
			if v.DecideBy != time.Now().Add(time.Minute).UTC().Format(time.RFC3339) || v.Expires != expires.UTC().Format(time.RFC3339) {
				t.Fatal("wrong disclosure deadlines")
			}
			return v.Proof
		}
		decide := func(proof, action string, want int) {
			data := url.Values{"proof": {proof}, "decision": {action}}
			r := httptest.NewRequest(http.MethodPost, "/decide/example", strings.NewReader(data.Encode()))
			r.SetPathValue("id", "example")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			b.decide(w, r, nil)
			if w.Code != want {
				t.Fatalf("%s: got %d, want %d", action, w.Code, want)
			}
		}
		old := review()
		time.Sleep(time.Minute)
		decide(old, "disclose", http.StatusForbidden)
		if !a.reviewable() {
			t.Fatal("stale decision consumed request")
		}
		fresh := review()
		decide(old, "deny", http.StatusForbidden)
		decide(fresh, "deny", http.StatusOK)
		decide(fresh, "deny", http.StatusForbidden)
	})
}
