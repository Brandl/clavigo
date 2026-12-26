# Code map

[Documentation](README.md) · [Security](SECURITY.md) · [Roadmap](PLAN.md)

[main.go](../main.go) routes commands. To audit a vault-backed request, follow these steps:

1. [broker](../internal/broker) authenticates clients on the Unix socket or optional proxy listener and operators on a separate loopback listener. `approval.go` creates the request; `operator.go` checks the review form and records the decision.
2. [vault](../internal/vault) owns SQLite, encryption, recovery and grant accounting. In `binding.go`, `Authorize` checks the reviewed version and `Spend` commits consumption before returning the selected field. `manage.go` is the separate host administration entry point.
3. Fixed requests and disclosures use `dispatch` in [approval.go](../internal/broker/approval.go). For reusable API grants, [api.go](../internal/broker/api.go) validates the inbound request and [access.go](../internal/vault/access.go) checks the [scope](../internal/scope/http.go) and charges a use. Only then does [relay](../internal/relay) receive the upstream bearer. The relay has no vault dependency.
4. [client](../internal/client) handles the Unix socket, process launch and file handoff. It shares [credential](../internal/credential) input limits and validation with the server, but imports neither broker nor vault.

[Integration tests](../integration) build the root command and exercise it across process boundaries. Package boundaries help review dependencies; they do not isolate privileges inside the binary.

## What an approval means

A broker pins the revisions of an explicit set of API resources, or a single fixed GET or disclosure resource. A vault binding selects a stable secret ID and one field. Review pins the current credential version. An operator can explicitly allow an API grant to follow later versions. Standalone environment and file resources remain process-local.

Client and session tokens authenticate API calls on a Unix socket or an optional loopback proxy. Local password and OIDC sign-in both produce a one-request review form on a separate loopback listener. Only the authenticated form can record a decision; only the requesting machine can collect the result.

### One-shot grants

![A pending request lives in memory. An approved grant survives a restart. SQLite commits the spend before Clavigo contacts the provider or releases plaintext.](figures/grant-lifecycle.svg)

### If the connection drops

Consider two failures that look identical to a client waiting for a model list:

- **The broker stops after approval, before committing the spend.** The original client can use `clavigo resume APPROVAL_ID` against the same vault-backed relay, provided the grant has not expired and the binding, credential version and client token still match.
- **The broker commits, then stops before the response arrives.** The client cannot redeem again. The provider might have processed the call, or the broker might have stopped before sending a single byte. A `spend` audit event cannot distinguish those outcomes.

This ordering limits a one-shot grant to **at most one dispatch**. It does not guarantee delivery. `resume` redeems an unused relay grant; it does not fetch a cached response or resume a disclosure.

### Reusable API grants

For [scoped access](ACCESS.md), the client proposes permissions rather than a specific call. The operator selects a subset of the original rules by index and can reduce the duration or count. The client receives confirmation. `POST /access/NAME` and `POST /decision/ID` stay on the Unix socket. Applications call `/broker/NAME/PATH` or `/broker/HOST/PATH` on the Unix socket or loopback proxy. Callers never need a grant ID.

At startup [the router](../internal/broker/api.go) builds an allowlist from the selected API bindings. An alias selects one revision. A host selects candidate revisions, never a URL to dial. After excluding denied resources, [the vault](../internal/vault/access.go) resolves the candidates and charges a use in one write transaction. If a second binding matches, it aborts before decryption or dispatch.

A [session](SESSIONS.md) is a temporary access context; an operation is one exercise of authority. [Session authentication](../internal/broker/session.go) checks the child token against a stored digest and verifies that the parent identity, token and assigned context still match. The client can select an eligible project but cannot assert its own machine or workload.

Browser approvals bind to the client token and identity or session. Administrator grants instead match a [conjunction of subject conditions](../internal/scope/context.go). Isolation excludes all inherited grants. A broker-side resource denial takes precedence over every grant. `Use` checks session validity, revision, recipient, version, expiry, method, path and remaining calls in a single immediate transaction. It selects one complete match and charges only that grant. Two brokers sharing a vault cannot both consume the final use. Revocation prevents the next dispatch; it cannot recall the previous one.

## Shared decisions

A resource names a destination, an upstream identity and the operations a connector can enforce. The operator configures it. The client asks for access by name.

1. Resolve the name to an immutable revision. Show the operator the authenticated client, effective operation, destination, account and limits. Label the client’s reason as unverified.
2. A vault approval persists only if the binding and version still match. Unreviewed requests and browser forms disappear on restart. A one-shot redemption requires the original token and request ID. For API calls, the broker resolves grants from the authenticated context.
3. Remove a one-shot grant or charge the API budget in the same transaction that reads the selected credential. Commit the audit event before contacting the upstream or releasing plaintext. A lost response costs a use.
4. Rotation invalidates pinned grants. Unbinding removes the revision, so recreating a resource of the same name cannot recover its grants. Neither operation stops a request already dispatched.

Sessions do not copy inherited permissions. The next operation sees revocation immediately, although a different grant may still authorize it. Ending a session deletes only its own grants.

Snapshots omit grants and sessions. A restored vault refuses to serve resources until an administrator reviews its bindings and explicitly activates it.

## What the client receives

A resource fixes the result of redemption. A relay returns the upstream response; disclosure returns the credential itself. Both spend a grant before sending anything. The client cannot switch modes. Environment variables and files are [client delivery choices](WORKLOADS.md), not enforceable restrictions on a disclosed value.

## Protocol boundaries

**HTTP:** The administrator fixes either one HTTPS GET or an HTTPS origin for scoped calls. The latter accepts only approved methods and canonical paths, with bounded JSON for writes. The broker rejects encoded or ambiguous targets before routing, constructs a fresh request and injects the bearer. Neither mode accepts a caller-selected origin, forwards caller headers or follows redirects. Only successful response bodies are returned.

**SSH (planned):** One session connects to one pinned host key and account. The broker owns the upstream connection so it can close it on expiry. An interactive shell grants the account’s effective powers. Disabling forwarding does not make that shell read-only.

Both connectors must reject limits they cannot enforce. Define their common Go interface after both paths exist.
