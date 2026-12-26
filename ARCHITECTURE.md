# Code map

[main.go](main.go) routes commands. To audit a vault-backed request, follow these steps:

1. [broker](internal/broker) authenticates machines on the Unix socket and operators on loopback. `approval.go` creates the request; `operator.go` checks the review form and records the decision.
2. [vault](internal/vault) owns SQLite, encryption, recovery and grant accounting. In `binding.go`, `Authorize` checks the reviewed version and `Spend` commits consumption before returning the selected field. `manage.go` is the separate host administration entry point.
3. `dispatch` in [approval.go](internal/broker/approval.go) either passes the bearer to [relay](internal/relay) for a fixed HTTPS GET or returns plaintext to the authenticated disclosure client. The relay has no vault dependency.
4. [client](internal/client) handles the Unix socket, process launch and file handoff. It shares [credential](internal/credential) input limits and validation with the server, but imports neither broker nor vault.

[Integration tests](integration) build the root command and exercise it across process boundaries. Package boundaries help review dependencies; they do not isolate privileges inside the binary.

## What an approval means

One broker process pins a resource revision. A vault binding selects a stable secret ID and one field. Its credential version is fixed when the client requests review. Standalone environment and file resources remain process-local.

Machine tokens authenticate clients over a Unix socket. Local password and OIDC sign-in both produce a one-request review form on a separate loopback listener. Only the authenticated form can record a decision; only the requesting machine can collect the result.

![A pending request lives in memory. An approved grant survives a restart. SQLite commits the spend before Clavigo contacts the provider or releases plaintext.](docs/figures/grant-lifecycle.svg)

### If the connection drops

Consider two failures that look identical to a client waiting for a model list:

- **The broker stops after approval, before committing the spend.** The original client can use `clavigo resume APPROVAL_ID` against the same vault-backed relay, provided the grant has not expired and the binding, credential version and client token still match.
- **The broker commits, then stops before the response arrives.** The client cannot redeem again. The provider might have processed the call, or the broker might have stopped before sending a single byte. A `spend` audit event cannot distinguish those outcomes.

This ordering limits a grant to **at most one dispatch**. It does not guarantee delivery. `resume` redeems an unused relay grant; it does not fetch a cached response or resume a disclosure.

## Shared decisions

A resource names a destination, an upstream identity and the operations a connector can enforce. The operator configures it. The client asks for access by name.

1. Resolve the name to an immutable revision. Show the operator the authenticated client, effective operation, destination, account and limits. Label the client’s reason as unverified.
2. A vault approval persists only if the binding and version still match. Unreviewed requests and browser forms disappear on restart. The client must present its original token and request ID to redeem an unused grant.
3. Delete the matching, unexpired grant and read its selected credential in one SQLite write transaction. Commit the spend event before contacting the upstream or releasing plaintext. A lost response costs a use.
4. Rotation removes outstanding grants. Unbinding removes the revision, so recreating a resource of the same name cannot recover its grants. Neither operation stops a request already dispatched.

A grant answers “may I start?” A session is the work that can still be stopped. A standing approval can outlive a session without becoming a permanent client token.

Snapshots omit grants. A restored vault refuses to serve resources until an administrator reviews its bindings and explicitly activates it.

## What the client receives

A resource fixes the result of redemption. A relay returns the upstream response; disclosure returns the credential itself. Both spend a grant before sending anything. The client cannot switch modes. Environment variables and files are [client delivery choices](WORKLOADS.md), not enforceable restrictions on a disclosed value.

## Protocol boundaries

**HTTP:** Start with one fixed HTTPS GET per session. Build a fresh request from the registered URL and inject one configured header. Accept no caller URL, headers or body. Do not follow redirects. Return the status, content type and body, not upstream cookies. No provider SDK is needed.

**SSH:** One session connects to one pinned host key and account. The broker owns the upstream connection so it can close it on expiry. An interactive shell grants the account’s effective powers. Disabling forwarding does not make that shell read-only.

Both connectors must reject limits they cannot enforce. Define their common Go interface after both paths exist.
