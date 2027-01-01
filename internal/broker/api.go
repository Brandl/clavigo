package broker

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"slices"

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
	signers  map[string]*vault.Binding
	hosts    map[string][]*vault.Binding
	origins  map[*vault.Binding]*url.URL
}

func registerResources(first *vault.Binding, others []string) (*apiRoutes, error) {
	routes := &apiRoutes{
		names:   make(map[string]*vault.Binding),
		signers: make(map[string]*vault.Binding),
		hosts:   make(map[string][]*vault.Binding),
		origins: make(map[*vault.Binding]*url.URL),
	}
	bindings := []*vault.Binding{first}
	for _, name := range others {
		binding, err := first.Sibling(name)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, binding)
	}
	for _, binding := range bindings {
		if routes.names[binding.Name()] != nil || routes.signers[binding.Name()] != nil {
			return nil, errors.New("expected distinct resource names")
		}
		if binding.Signing() && binding.Cooperative() != binding.Keyless() {
			return nil, errors.New("serve certificate-bound signers without a vault key and separately from unlocked resources")
		}
		if binding.Signing() {
			routes.signers[binding.Name()] = binding
			continue
		}
		if binding.Keyless() && binding.FixedRule() != "" {
			return nil, errors.New("scoped serving requires an HTTPS origin, not a fixed URL")
		}
		if binding.Keyless() && !binding.API() {
			routes.names[binding.Name()] = binding
			routes.bindings = append(routes.bindings, binding)
			continue
		}
		if !binding.API() {
			return nil, errors.New("serve a disclosure resource alone on a local socket")
		}
		routes.bindings = append(routes.bindings, binding)
		origin, err := credential.HTTPS(binding.Target())
		if err != nil {
			return nil, err
		}
		routes.names[binding.Name()] = binding
		routes.origins[binding] = origin
		routes.hosts[origin.Host] = append(routes.hosts[origin.Host], binding)
	}
	for _, binding := range bindings {
		for _, other := range routes.hosts[binding.Name()] {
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

var (
	errUnknownRoute = errors.New("unknown API route")
	errInvalidCall  = errors.New("invalid API operation")
	errDenied       = errors.New("operation not authorized")
)

type operation struct {
	target, method, path string
	body                 []byte
}

func (op operation) valid() bool {
	return scope.ValidOperation(op.method, op.path, op.body)
}

type outcome struct {
	response    relay.Response
	committed   bool
	requestable string
}

// execute accepts a broker-authenticated context, never caller-supplied identity
// claims. A committed use survives dispatch failure. Close any returned body.
func (b *broker) execute(ctx context.Context, actor scope.Context, op operation) (outcome, error) {
	if !b.api() {
		return outcome{}, errUnknownRoute
	}
	candidates := b.routes.hosts[op.target]
	if binding := b.routes.names[op.target]; binding != nil {
		candidates = []*vault.Binding{binding}
	} else if len(candidates) == 0 {
		return outcome{}, errUnknownRoute
	}
	if !op.valid() {
		return outcome{}, errInvalidCall
	}
	token := b.identity(actor.Client)
	if token == "" {
		return outcome{}, errDenied
	}
	candidates = b.allowed(candidates, actor)
	if err := ctx.Err(); err != nil {
		return outcome{}, err
	}
	binding, value, err := vault.Use(candidates, actor, token, op.method, op.path)
	if err == sql.ErrNoRows {
		var result outcome
		if len(candidates) == 1 && (candidates[0].FixedRule() == "" || candidates[0].FixedRule() == op.method+" "+op.path) {
			result.requestable = candidates[0].Name()
		}
		return result, errDenied
	}
	if err != nil {
		return outcome{}, err
	}
	defer clear(value)
	endpoint := *b.routes.origins[binding]
	endpoint.Path = op.path
	response, err := relay.API(ctx, &endpoint, op.method, string(value), op.body, binding.FixedRule() != "")
	return outcome{response: response, committed: true}, err
}
