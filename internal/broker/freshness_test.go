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
	"github.com/Brandl/clavigo/internal/vault"
)

func TestReviewFreshness(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		expires := time.Now().Add(5 * time.Minute)
		a := &approval{expires: expires, binding: new(vault.Binding), decided: make(chan struct{})}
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
			b.review(w, "example")
			var v reviewPage
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Proof == "" || v.DecideBy != time.Now().Add(time.Minute).Format(time.RFC3339) || v.Expires != expires.Format(time.RFC3339) {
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
			b.decide(w, r)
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
