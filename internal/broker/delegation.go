package broker

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"

	"github.com/Brandl/clavigo/internal/grant"
	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func (b *broker) scopedBorrow(w http.ResponseWriter, r *http.Request, c scope.Context) {
	binding := b.routes.names[r.PathValue("resource")]
	if binding == nil || binding.API() || r.ContentLength != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	i := b.authority.Identity
	ticket, err := binding.SelectGrant(c, i, "", "")
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	op := ticket.Operation(r.PathValue("attempt"))
	delivery, err := binding.Executor(i, b.executor, c).Borrow(r.Context(), op, binding.ResolveGrant(c, i, op.Grant))
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	defer clear(delivery.Inner)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(grant.Release{Identity: i, Delivery: delivery})
}

// A scoped /broker request can only return a signed offer. Only /execute
// spends a use and dispatches; the client never resends an uncertain call.
func (b *broker) scopedOffer(w http.ResponseWriter, r *http.Request, c scope.Context, op operation) {
	if !op.valid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	candidates := b.routes.hosts[op.target]
	if binding := b.routes.names[op.target]; binding != nil && binding.API() {
		candidates = []*vault.Binding{binding}
	}
	var selected grant.Ticket
	for _, binding := range b.allowed(candidates, c) {
		t, err := binding.SelectGrant(c, b.authority.Identity, op.method, op.path)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if selected.Policy().ID != "" {
			w.WriteHeader(http.StatusConflict)
			return
		}
		selected = t
	}
	if selected.Policy().ID == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Clavigo-Offer", "broker")
	w.WriteHeader(http.StatusPreconditionRequired)
	json.NewEncoder(w).Encode(grant.Offer{Identity: b.authority.Identity, Ticket: selected})
}

func (b *broker) scopedExecute(w http.ResponseWriter, r *http.Request, c scope.Context) {
	binding := b.routes.names[r.PathValue("resource")]
	if binding == nil || !binding.API() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var d grant.Dispatch
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*scope.MaxBody))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF || d.Operation.Origin != binding.Target() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	defer clear(d.Inner)
	i := b.authority.Identity
	response, err := binding.Executor(i, b.executor, c).Execute(r.Context(), d.Operation, binding.ResolveGrant(c, i, d.Operation.Grant), d.Inner, d.Body)
	if err != nil && err != relay.ErrDispatch {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	writeOutcome(w, outcome{response: response, committed: true}, err)
}
