# Scoped API access

An administrator binds a credential to an HTTPS origin. A client proposes the operations it needs. An operator approves all or part of that proposal. From then on, the broker checks each call without reopening the browser.

![The agent asks for two reads and a rerun. The operator removes the rerun and lowers both limits. Two reads go through; the rerun is blocked.](docs/figures/scoped-access.svg)

## Register the origin once

On the broker host, use an [initialized vault](VAULT.md) and [operator and client settings](README.md#approve-a-model-listing). Substitute a trusted CI service for the example origin. Use a distinct random token for each client. To share access across clients or restrict it to a project, configure [sessions and membership](SESSIONS.md).

```bash
clavigo secrets put projects/website/ci
clavigo resources api builds projects/website/ci value https://ci.example.com
clavigo server builds --vault
```

The origin includes the scheme, host and optional port, **no trailing slash or path**. The selected field must contain a bearer token. Registering an origin creates no grants. Use `resources bind` instead if the client must never propose a different operation from one fixed GET.

## Let the agent propose a scope

In the client environment, set `CLAVIGO_SOCKET` and either `CLAVIGO_CLIENT_TOKEN` or `CLAVIGO_CLIENT_TOKEN_FILE`. Do not give the client vault access.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

The review link goes to stderr. Approval creates a grant for the current session, or for the authenticated client if no session is active. In the browser, uncheck the rerun permission and reduce the limits to `15m` and `10`. The reason explains intent; the checked rules determine access. The operator cannot increase either limit or add a new rule to this proposal.

```bash
clavigo access list
clavigo call builds GET /runs
clavigo call builds GET /runs/42/jobs
# Rejected if no grant permits reruns:
printf '%s' '{}' | clavigo call builds POST /runs/42/rerun
```

The broker finds one grant that covers the entire call. It tries session grants first, then personal browser approvals, then administrator-issued grants. Within a tier it uses the earliest expiry first, with permanent grants last. A missing permission returns 403 without triggering another prompt. Request additional access explicitly.

## Choose the lifetime and budget

`clavigo access request NAME --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]`

Repeat `--allow` for additional operations. The defaults are five minutes and one use. A session deadline always caps the lifetime of a grant it requests.

| Duration | Uses | Effect |
| --- | --- | --- |
| `5m` | `1` | At most one matching call in five minutes |
| `30m` | `50` | Stop at the first limit reached |
| `2h` | `unlimited` | Any number of matching calls for two hours |
| `permanent` | `unlimited` | Standing access until revoked or invalidated |

For example, a reporting job can request standing read access once during setup:

```bash
clavigo access request builds --duration permanent --uses unlimited \
  --reason 'Build dashboard' --allow 'GET /runs'
```

The grant clock starts at approval, separately from the review deadline. Durations use Go units such as `30s`, `15m` or `24h` (one second to 87,600 hours). A numeric budget covers all rules combined. Failed upstream requests count; rejected calls do not. Budgets limit dispatches, not provider charges, tokens or calls per minute.

## Know what a rule permits

- Quote each rule to protect wildcards from shell expansion. Propose 1–32 rules. Methods and paths are case-sensitive.
- `GET /runs/42` is exact. `GET /runs/*/jobs` matches one segment, including a nonnumeric name. `GET /runs/**` matches descendants at any depth but not `/runs` itself. `GET /**` covers every non-root path. Request `/` separately.
- Paths accept ASCII letters, digits, `_`, `-`, `~` and interior dots. Empty segments, trailing slashes except `/`, percent escapes, query strings and traversal are rejected. No regular expressions or arbitrary request headers.
- `GET` and `DELETE` take no body. `POST`, `PUT` and `PATCH` read one JSON value from stdin, up to 1 MiB. **A write rule allows any valid JSON body** at the matching path. Even a single use does not bind a particular body. Do not approve it if the payload needs separate review.
- The broker sets the bearer header and sends JSON as `application/json`. It does not follow redirects, forward upstream cookies or return upstream error bodies. Calls have a 30-second upstream timeout.

## Inspect and revoke

On the broker host, `clavigo grants list` shows current API grants, including IDs, recipients, rules, remaining uses and expiry (UTC). `clavigo grants revoke ID` stops new calls under that grant. Unbinding the resource revokes all its grants. Neither cancels calls already dispatched.

By default, grants pin the reviewed secret version. The operator may explicitly allow a grant to follow replacements, including rollback. Use this only when **every replacement represents the same upstream identity and authority**. Clavigo cannot verify that property of an opaque token. To change accounts, unbind first and request fresh access.

Run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestScopedAPI$' ./integration` after `go mod download` to exercise the flow against a local TLS service.
