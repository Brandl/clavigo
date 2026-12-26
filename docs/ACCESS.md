# Scoped API access

[Documentation](README.md) · [Sessions](SESSIONS.md) · [Security](SECURITY.md)

An administrator binds a credential to an HTTPS origin. A client proposes the operations it needs. An operator approves all or part of that proposal. From then on, the broker checks each call without prompting again.

![The agent asks for two reads and a rerun. The operator removes the rerun and lowers both limits. Two reads go through; the rerun is blocked.](figures/scoped-access.svg)

## Register the origin once

Start with [standalone setup](README.md#standalone-setup) or an explicitly configured [vault](VAULT.md). Substitute a trusted CI service for the example origin. If you finished the account-free walkthrough, run `clavigo lock` and choose a different name for the real service. Unbinding a resource does not remove its secret. Use a distinct random token for each client. To share access across clients or restrict it to a project, configure [sessions and membership](SESSIONS.md).

```bash
clavigo resources api builds https://ci.example.com --unlock
```

Enter a new bearer token at the hidden prompt. This stores it at `builds` and creates the API in the same transaction. An existing resource or secret, including a deleted secret, blocks creation. To reuse an existing credential instead, run `clavigo resources api builds projects/website/ci https://ci.example.com` then `clavigo unlock builds`. Add a field name before the URL if the value is not in `value`.

These examples use standalone mode. Run `clavigo lock` before changing the served resource list. For [explicit deployments](README.md#broker-settings) omit `--unlock` when registering. Use `clavigo server NAME [NAME ...]` instead of `unlock`.

The origin includes the scheme, host and optional port, **no trailing slash or path**. The selected field must contain a bearer token. Registering an origin creates no grants. Use `resources bind` instead if the client must never propose a different operation from one fixed GET.

### Restrict a resource to one exact GET

Use `clavigo resources bind status builds value https://ci.example.com/status` to fix the destination. Serve it alone or together with scoped APIs, for example `clavigo unlock status builds`. Keep disclosure on a separate broker. Restricting one binding does not restrict another binding to the same account.

```bash
clavigo access request status --allow 'GET /status'
clavigo curl https://status/status
```

Here `status` in the URL selects the exact binding by alias. Each approval authorizes one request, only for the requesting client or session, no later than the review deadline. Wildcards, extra operations, shared grants, following rotation and child inheritance are not available. The same HTTP interfaces and accounting apply as for a scoped API.

## Call an API from the terminal

With the broker running and [access granted](#let-the-agent-propose-a-scope), use the service URL directly. Substitute your registered service for the fictional host:

```bash
clavigo curl https://ci.example.com/runs/42/jobs
```

`clavigo curl` sends the request to `/broker/ci.example.com/runs/42/jobs` over `CLAVIGO_SOCKET`. It uses the current client or session token. It never dials the URL itself, runs external curl or needs a TCP listener. The broker selects the registered account and injects its credential. A missing grant returns `403` without prompting. If the host matches multiple eligible accounts (`409`), use the registered alias in the host position: `clavigo curl https://builds/runs/42/jobs`. An alias is a broker route, not a DNS name.

For writes, `-d` (`--data`) and `--json` both send JSON and default to POST. `-X` (`--request`) selects another method. For example, with separate permission to rerun a build:

```bash
clavigo curl https://ci.example.com/runs/42/rerun --json '{}'
```

Use `--json @-` to read stdin instead of putting data in process arguments. No file expansion, arbitrary headers, queries or other curl options are supported. The same [request limits](#know-what-a-rule-permits) apply to both interfaces. Successful bodies go to stdout. Errors and redirects produce a nonzero exit status; the client never follows redirects.

### Read a failure before retrying

- `broker: 403 Forbidden`: check `clavigo access list`. If one requestable resource matches, the CLI suggests a minimal `access request` command. It never submits it automatically.
- `broker: 404 Not Found`: check the host or alias. No upstream call was made.
- `upstream: 404 Not Found; use consumed`: the approved request reached the provider. Check the path or object ID.
- `dispatch failed`: a use was committed, but delivery is uncertain. A lost connection to the broker can also leave accounting uncertain. Check before repeating a write.

## Connect an ordinary HTTP client

![One application calls two registered services through the broker. Each service receives only its own credential.](figures/application-proxy.svg)

Suppose a script needs to read CI runs and publish reports. Register the second service, then start **one** broker instead of the single-resource command above. The startup list selects which API resources are served. Unlisted vault resources are not routes.

```bash
clavigo secrets put projects/website/reports
clavigo resources api publishing projects/website/reports https://reports.example.com
CLAVIGO_PROXY_LISTEN=127.0.0.1:8788 clavigo unlock builds publishing
```

Skip this listener if you only use `clavigo curl`. The proxy is off by default on TCP. The optional listener accepts only `127.0.0.1:PORT` and serves only `/broker/` routes. Operator review uses a separate socket or, with OIDC, a separate browser listener. Use the exact proxy IP and port in the URL. This is local HTTP, **not a remote TLS endpoint**.

In a client shell, request the permissions if they have not already been granted. Use a disposable test service in place of each example domain.

```bash
clavigo access request builds --allow 'GET /runs' --reason 'Collect build results'
clavigo access request publishing --allow 'POST /reports' --reason 'Publish the summary'
```

Configure the application once. Set the CI base URL to `http://127.0.0.1:8788/broker/builds` and the reporting base URL to `http://127.0.0.1:8788/broker/publishing`. Both clients should read their bearer token from `CLAVIGO_CLIENT_TOKEN`. The launcher supplies that variable, not the URLs. Applications with fixed variable names need manual configuration today.

For example, save this as `report.py` (Python 3 with `requests`). It expects the CI service to return a JSON array of runs and the reporting service to accept a count:

```python
import os
import requests

with requests.Session() as client:
    client.trust_env = False  # Keep local traffic out of system proxies.
    client.headers["Authorization"] = "Bearer " + os.environ["CLAVIGO_CLIENT_TOKEN"]
    broker = "http://127.0.0.1:8788/broker"
    runs = client.get(f"{broker}/builds/runs", timeout=35)
    runs.raise_for_status()
    count = len(runs.json())
    report = client.post(f"{broker}/publishing/reports", json={"count": count}, timeout=35)
    report.raise_for_status()
    print(f"Reported {count} builds")
```

Run the report before the approvals expire:

```bash
clavigo session run -- python report.py
```

Each default approval covers one call. For recurring reports, choose a [longer lifetime and budget](#choose-the-lifetime-and-budget). Clients with Unix socket support can use `CLAVIGO_SOCKET` instead of enabling TCP. Both transports enforce the same grants.

### How the broker selects a credential

| Base URL suffix | Meaning |
| --- | --- |
| `/broker/builds` | Pin the request to the resource named `builds`. |
| `/broker/ci.example.com` | Find served bindings for exactly this registered host, including the port if specified. |

The broker strips the routing prefix and checks the remaining method and path. For example, `/broker/builds/runs` requires `GET /runs` for a read. If two accounts share a host, the authenticated context and operation must select exactly one eligible binding. No match returns `403`; ambiguity returns `409` without spending a use. An unknown route returns `404`. Prefer a named alias when the account must stay fixed even as grants change.

Clavigo constructs a fresh request, sets the upstream bearer, and does not forward caller authorization, cookies or custom headers. The [method, path and payload limits](#know-what-a-rule-permits) still apply. The proxy does not support arbitrary SDK protocols, query strings or custom authentication schemes.

To test without external accounts, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestApplicationProxy$' ./integration` after `go mod download`. The test uses two local HTTPS services.

## Let the agent propose a scope

Standalone clients need no environment setup. For an explicitly configured client, set `CLAVIGO_SOCKET` and either `CLAVIGO_CLIENT_TOKEN` or `CLAVIGO_CLIENT_TOKEN_FILE`. Do not give the client vault access.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

The review command or OIDC link goes to stderr. Approval creates a grant for the current session, or for the authenticated client if no session is active. Run `clavigo review` on the operator host, select only the read rules and reduce the limits to `15m` and `10`. The reason explains intent; the selected rules determine access. The operator cannot increase either limit or add a new rule to this proposal.

The approval receipt shows the actual scope, expiry and budget. Removed rules may still be covered by independent grants. Use `--json` on `access request` and `access list` for automation. Review instructions stay on stderr.

Check `clavigo access list`, then [call the API](#call-an-api-from-the-terminal) or run your application. With only the approved rules, `GET /runs/42/jobs` goes through and `POST /runs/42/rerun` returns `403`.

The broker finds one grant that covers the entire call. It tries session grants first, then personal approvals, then administrator-issued grants. Within a tier it uses the earliest expiry first, with permanent grants last. A missing permission returns 403 without triggering another prompt. Request additional access explicitly.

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
- `GET` and `DELETE` take no body. `POST`, `PUT` and `PATCH` require one JSON value, up to 1 MiB. With `clavigo curl`, supply it inline or use `--json @-` for stdin. **A write rule allows any valid JSON body** at the matching path. Even a single use does not bind a particular body. Do not approve it if the payload needs separate review.
- The broker sets the bearer header and sends JSON as `application/json`. It does not follow redirects, forward upstream cookies or return upstream error bodies. Calls have a 30-second upstream timeout.

## Inspect and revoke

On the broker host, `clavigo grants list` shows current API grants, including IDs, recipients, rules, remaining uses and expiry (UTC). `clavigo grants revoke ID` stops new calls under that grant. Unbinding the resource revokes all its grants. Neither cancels calls already dispatched.

By default, grants pin the reviewed secret version. The operator may explicitly allow a grant to follow replacements, including rollback. Use this only when **every replacement represents the same upstream identity and authority**. Clavigo cannot verify that property of an opaque token. To change accounts, unbind first and request fresh access.

Run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestScopedAPI$' ./integration` after `go mod download` to exercise the flow against a local TLS service.
