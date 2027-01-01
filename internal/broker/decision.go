package broker

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"time"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

// A decision selects from the original proposal. The operator cannot supply a
// different actor, binding, credential version or destination.
type decision struct {
	reviewer       *vault.Reviewer
	signature      []byte
	proof, action  string
	duration, uses string
	rules          []string
	follow         bool
}

var (
	errInvalidReview  = errors.New("review is invalid or expired")
	errRecordApproval = errors.New("could not record decision")
)

type reviewDetails struct {
	Actor                                              scope.Context
	ReviewDevice                                       string `json:",omitempty"`
	Proposal                                           *scope.Proposal
	Signing                                            *vault.SignatureReview
	ID, Proof, Client, Name, Endpoint, Expires, Reason string
	Path, Field, DecideBy                              string
	Version                                            int
}

type pendingReview struct {
	ID, Client, Resource, FirstRule string
	Additional                      int
	Expires                         time.Time
}

// Listing must not issue a proof or invalidate an open review.
func (b *broker) pendingReviews() []pendingReview {
	b.mu.Lock()
	defer b.mu.Unlock()
	list := []pendingReview{}
	for id, a := range b.pending {
		if !a.reviewable() {
			continue
		}
		r := pendingReview{ID: id, Client: a.actor.Client, Resource: a.binding.Name(), Expires: a.expires.UTC()}
		if a.signing != nil {
			r.FirstRule = "SIGN DETACHED ED25519"
		} else if a.proposal != nil {
			r.FirstRule = a.proposal.Rules[0]
			r.Additional = len(a.proposal.Rules) - 1
		}
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Expires.Equal(list[j].Expires) {
			return list[i].ID < list[j].ID
		}
		return list[i].Expires.Before(list[j].Expires)
	})
	return list
}

func (a *approval) reviewable() bool {
	return a != nil && a.decision == "" && time.Now().Before(a.expires)
}

// Bound the age of a review, not the age of the identity provider's login.
func (a *approval) reviewDeadline() time.Time {
	window := 2 * time.Minute
	if a.proposal == nil {
		window = credential.DisclosureReviewWindow
	}
	until := time.Now().Add(window)
	if a.expires.Before(until) {
		return a.expires
	}
	return until
}

// beginReview requires an authenticated operator. The returned snapshot must
// not let an in-process caller edit the proposal used for authorization.
func (b *broker) beginReview(id, device string) (reviewDetails, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.pending[id]
	if !a.reviewable() {
		return reviewDetails{}, false
	}
	a.reviewToken, a.reviewUntil, a.reviewDevice = rand.Text(), a.reviewDeadline(), device
	return b.reviewView(id, a), true
}

// Rebuild the signed view under the pending-request lock at decision time.
func (b *broker) reviewView(id string, a *approval) reviewDetails {
	view := reviewDetails{ID: id, ReviewDevice: a.reviewDevice, Proof: a.reviewToken, Client: a.actor.Client, Actor: a.actor, Name: a.binding.Name(),
		Path: a.path, Field: a.binding.Field(), Version: a.version, Reason: a.reason,
		Expires: a.expires.UTC().Format(time.RFC3339), DecideBy: a.reviewUntil.UTC().Format(time.RFC3339)}
	if a.signing != nil {
		details := a.signing.Review()
		view.Signing = &details
	} else if a.proposal != nil {
		view.Endpoint = b.routes.origins[a.binding].String()
		if a.binding.FixedRule() == "" {
			p := *a.proposal
			p.Rules = append([]string(nil), p.Rules...)
			view.Proposal = &p
		}
	}
	return view
}

func selection(form url.Values) decision {
	return decision{proof: form.Get("proof"), action: form.Get("decision"), duration: form.Get("duration"), uses: form.Get("uses"), rules: form["rule"], follow: form.Get("follow") == "yes"}
}

func (v reviewDetails) digest(d decision) grant.Digest {
	data, err := json.Marshal(struct {
		View                   reviewDetails
		Action, Duration, Uses string
		Rules                  []string
		Follow                 bool
	}{v, d.action, d.duration, d.uses, d.rules, d.follow})
	if err != nil {
		panic(err)
	} // closed wire types only
	return sha256.Sum256(data)
}

// Serialize proof validation, the vault write and notification of the waiting
// client. Invalid input leaves the review open; a failed write closes it denied.
func (b *broker) applyDecision(id string, d decision) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.pending[id]
	device := ""
	if d.reviewer != nil {
		device = d.reviewer.Device
		if device == "" || d.action == "disclose" {
			return errInvalidReview
		}
	}
	if !a.reviewable() || device != a.reviewDevice || d.proof == "" || !time.Now().Before(a.reviewUntil) || subtle.ConstantTimeCompare([]byte(d.proof), []byte(a.reviewToken)) != 1 {
		return errInvalidReview
	}
	if d.reviewer != nil && !b.authority.Identity.VerifyReview(b.reviewView(id, a).digest(d), d.signature) {
		return errInvalidReview
	}
	if d.action != "deny" && d.action != a.action() {
		return errors.New("decision does not match request")
	}
	var err error
	switch d.action {
	case "grant", "approve":
		approved := *a.proposal
		if d.action == "grant" {
			approved, err = a.proposal.Narrow(d.duration, d.uses, d.rules)
			if err != nil {
				return err
			}
		}
		a.granted, err = a.binding.Grant(d.reviewer, id, a.actor, b.identity(a.actor.Client), a.version, approved, d.follow, a.expires)
	case "disclose":
		err = a.binding.AuthorizeDisclosure(id, a.actor.Client, b.identities[a.actor.Client], a.version, a.expires)
	case "sign", "deny":
		if a.signing != nil {
			if d.follow || d.duration != "" || d.uses != "" || len(d.rules) != 0 {
				return errors.New("a signing decision cannot grant further access")
			}
			a.signGrant, err = a.signing.Decide(d.reviewer, id, d.action == "sign", a.reviewUntil)
		} else {
			err = a.binding.Deny(d.reviewer, id, a.actor.Recipient(), a.version)
		}
	default:
		return errors.New("unknown decision")
	}
	if err != nil {
		a.decision = "failed"
		close(a.decided)
		return errRecordApproval
	}
	a.decision = d.action
	close(a.decided)
	return nil
}
