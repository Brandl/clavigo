# Scoped API access

[Documentation](README.md) · [Sessions](SESSIONS.md) · [Security](SECURITY.md)

An administrator binds a credential to an HTTPS origin. A client proposes the operations it needs. An operator approves all or part of that proposal. From then on, the broker checks each call without reopening the browser.

![The agent asks for two reads and a rerun. The operator removes the rerun and lowers both limits. Two reads go through; the rerun is blocked.](figures/scoped-access.svg)

## Register the origin once

On the broker host, use an [initialized vault](VAULT.md) and [operator and client settings](README.md#broker-settings). Substitute a trusted CI service for the example origin. If you finished the account-free walkthrough, stop its broker and run `clavigo resources unbind builds` first to free the example name. Use a distinct random token for each client. To share access across clients or restrict it to a project, configure [sessions and membership](SESSIONS.md).

```bash
clavigo secrets put projects/website/ci
clavigo resources api builds projects/website/ci value https://ci.example.com
clavigo server --vault builds
```

The origin includes the scheme, host and optional port, **no trailing slash or path**. The selected field must contain a bearer token. Registering an origin creates no grants. Use `resources bind` instead if the client must never propose a different operation from one fixed GET.

## Connect an ordinary HTTP client

Suppose a script needs to read CI runs and publish reports. Register the second service, then start **one** broker instead of the single-resource command above. The startup list selects which API resources are served. Unlisted vault resources are not routes.

```bash
clavigo secrets put projects/website/reports
clavigo resources api publishing projects/website/reports value https://reports.example.com
CLAVIGO_PROXY_LISTEN=127.0.0.1:8788 clavigo server --vault builds publishing
```

The proxy is off by default on TCP. The optional listener accepts only `127.0.0.1:PORT` and serves only `/broker/` routes. The operator UI remains separate, normally on `127.0.0.1:8787`. Use the exact proxy IP and port in the URL. This is local HTTP, **not a remote TLS endpoint**.

In a client shell, request the permissions if they have not already been granted. Use a disposable test service in place of each example domain.

```bash
clavigo access request builds --allow 'GET /runs' --reason 'Collect build results'
clavigo access request publishing --allow 'POST /reports' --reason 'Publish the summary'

# Read the token from the environment, not a command-line argument.
proxy() {
  printf 'Authorization: Bearer %s\n' "$CLAVIGO_CLIENT_TOKEN" | \
    curl --noproxy '*' -fsS -H @- "$@"
}
proxy http://127.0.0.1:8788/broker/ci.example.com/runs
proxy http://127.0.0.1:8788/broker/publishing/reports \
  -H 'Content-Type: application/json' --data '{"build":42,"result":"passed"}'
```

For clients with Unix socket support, skip `CLAVIGO_PROXY_LISTEN` and use `proxy --unix-socket "$CLAVIGO_SOCKET" http://clavigo/broker/builds/runs` instead of the first call. Both transports use the same grants. The examples assume `CLAVIGO_CLIENT_TOKEN` is set; `clavigo session run` supplies a temporary one to its child. A raw HTTP client does not read `CLAVIGO_CLIENT_TOKEN_FILE` automatically.

### How the broker selects a credential

| Base URL suffix | Meaning |
| --- | --- |
| `/broker/builds` | Pin the request to the resource named `builds`. |
| `/broker/ci.example.com` | Find served bindings for exactly this registered host, including the port if specified. |

The broker strips the routing prefix and checks the remaining method and path. For example, `/broker/builds/runs` requires `GET /runs` for a read. If two accounts share a host, the authenticated context and operation must select exactly one eligible binding. No match returns `403`; ambiguity returns `409` without spending a use. An unknown route returns `404`. Prefer a named alias when the account must stay fixed even as grants change.

Clavigo constructs a fresh request, sets the upstream bearer, and does not forward caller authorization, cookies or custom headers. The [method, path and payload limits](#know-what-a-rule-permits) still apply. The proxy does not support arbitrary SDK protocols, query strings or custom authentication schemes.

To test without external accounts, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestApplicationProxy$' ./integration` after `go mod download`. The test uses two local HTTPS services.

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
