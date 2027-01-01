package broker

import (
	"io"
	"net/http"
	"strings"

	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

func (b *broker) call(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	// Inspect the raw target before ServeMux or a URL rewrite can clean it.
	target, ok := strings.CutPrefix(r.URL.Path, "/broker/")
	if !ok || r.RequestURI != r.URL.Path || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	name, tail, slash := strings.Cut(target, "/")
	if slash {
		tail = "/" + tail
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, scope.MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	op := operation{target: name, method: r.Method, path: tail, body: body}
	if b.keyless {
		b.scopedOffer(w, r, actor, op)
		return
	}
	result, err := b.execute(r.Context(), actor, op)
	writeOutcome(w, result, err)
}

func writeOutcome(w http.ResponseWriter, result outcome, err error) {
	if result.committed {
		w.Header().Set("Clavigo-Use", "committed")
	}
	switch err {
	case errUnknownRoute:
		w.WriteHeader(http.StatusNotFound)
	case errInvalidCall:
		w.WriteHeader(http.StatusBadRequest)
	case errDenied:
		if result.requestable != "" {
			w.Header().Set("Clavigo-Resource", result.requestable)
		}
		w.WriteHeader(http.StatusForbidden)
	case vault.ErrAmbiguous:
		http.Error(w, err.Error(), http.StatusConflict)
	case relay.ErrDispatch:
		w.WriteHeader(http.StatusBadGateway)
	case nil:
		resp := result.response
		w.Header().Set("Clavigo-Upstream", "response")
		if resp.Body == nil {
			w.WriteHeader(resp.Status)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.ContentType)
		w.WriteHeader(resp.Status)
		if _, err := io.Copy(w, resp.Body); err != nil {
			panic(http.ErrAbortHandler)
		} // Never complete a truncated response.
	default:
		w.WriteHeader(http.StatusInternalServerError)
	}
}
