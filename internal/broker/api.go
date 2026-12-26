package broker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Brandl/clavigo/internal/credential"
	"github.com/Brandl/clavigo/internal/relay"
	"github.com/Brandl/clavigo/internal/scope"
	"github.com/Brandl/clavigo/internal/vault"
)

// Routes are built from the administrator's startup allowlist, never a request
// URL. A host may have several accounts. Resource aliases must stay unique.
type apiRoutes struct {
	bindings []*vault.Binding
	names    map[string]*vault.Binding
	hosts    map[string][]*vault.Binding
	origins  map[*vault.Binding]*url.URL
}

func registerAPIs(first *vault.Binding, others []string) (*apiRoutes, error) {
	routes := &apiRoutes{
		bindings: []*vault.Binding{first},
		names:    make(map[string]*vault.Binding),
		hosts:    make(map[string][]*vault.Binding),
		origins:  make(map[*vault.Binding]*url.URL),
	}
	for _, name := range others {
		binding, err := first.Sibling(name)
		if err != nil {
			return nil, err
		}
		routes.bindings = append(routes.bindings, binding)
	}
	for _, binding := range routes.bindings {
		if !binding.API() || routes.names[binding.Name()] != nil {
			return nil, errors.New("multi-resource mode requires distinct API resources")
		}
		origin, err := credential.HTTPS(binding.Target())
		if err != nil {
			return nil, err
		}
		routes.names[binding.Name()] = binding
		routes.origins[binding] = origin
		routes.hosts[origin.Host] = append(routes.hosts[origin.Host], binding)
	}
	for alias, binding := range routes.names {
		for _, other := range routes.hosts[alias] {
			if other != binding {
				return nil, errors.New("resource alias conflicts with a registered host")
			}
		}
	}
	return routes, nil
}

func (b *broker) allowed(bindings []*vault.Binding, actor scope.Context) []*vault.Binding {
	var result []*vault.Binding
	for _, binding := range bindings {
		if !slices.Contains(b.contexts[actor.Client].Deny, binding.Name()) {
			result = append(result, binding)
		}
	}
	return result
}

func (b *broker) call(w http.ResponseWriter, r *http.Request, actor scope.Context) {
	// Inspect the raw target before ServeMux or a URL rewrite can clean it.
	if r.RequestURI != r.URL.Path {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	target := strings.TrimPrefix(r.URL.Path, "/broker/")
	name, tail, ok := strings.Cut(target, "/")
	candidates := b.routes.hosts[name]
	if binding := b.routes.names[name]; binding != nil {
		candidates = []*vault.Binding{binding}
	} else if len(candidates) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	path := "/" + tail
	if !ok || !scope.ValidCall(r.Method, path) || r.Header.Get("Content-Encoding") != "" {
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
	candidates = b.allowed(candidates, actor)
	binding, value, err := vault.Use(candidates, actor, b.identities[actor.Client], r.Method, path)
	switch err {
	case sql.ErrNoRows:
		if len(candidates) == 1 && (candidates[0].FixedRule() == "" || candidates[0].FixedRule() == r.Method+" "+path) {
			w.Header().Set("Clavigo-Resource", candidates[0].Name())
		}
		w.WriteHeader(http.StatusForbidden)
		return
	case vault.ErrAmbiguous:
		http.Error(w, err.Error(), http.StatusConflict)
		return
	case nil:
	default:
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Clavigo-Use", "committed")
	endpoint := *b.routes.origins[binding]
	endpoint.Path = path
	relay.API(&endpoint, w, r, string(value), body, binding.FixedRule() != "")
}
