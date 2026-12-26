package broker

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
)

func (b *broker) call(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	name, tail, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
	path := "/" + tail
	if name != b.name {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if !ok || !scope.ValidCall(r.Method, path) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scope.MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	switch r.Method {
	case "GET", "DELETE":
		if len(body) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	default:
		if !json.Valid(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	value, err := b.binding.Use(actor, b.identities[actor.Client], r.Method, path)
	if err == sql.ErrNoRows {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	endpoint := *b.endpoint
	endpoint.Path = path
	relay.API(&endpoint, w, r, string(value), body)
}
