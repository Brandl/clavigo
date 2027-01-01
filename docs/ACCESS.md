# Scoped API access

[Documentation](README.md) · [Sessions](SESSIONS.md) · [Security](SECURITY.md)

An administrator binds a credential to an HTTPS origin. A client proposes the operations it needs. An operator approves all or part of that proposal. From then on, the broker checks each call without prompting again.

![The CLI and a reporting script spend two calls from one ten-call grant. A denied rerun costs nothing.](figures/shared-http.svg)

## Register the origin once

Start with [standalone setup](README.md#standalone-setup) or an explicitly configured [vault](VAULT.md). Substitute a trusted CI service for the example origin. If you finished the account-free walkthrough, run `clavigo lock` and choose a different name for the real service. Unbinding a resource does not remove its secret. Use a distinct random token for each client. To share access across clients or restrict it to a project, configure [sessions and membership](SESSIONS.md).

```bash
clavigo resources add builds https://ci.example.com --unlock
```

Enter a new bearer token at the hidden prompt. This stores it at `builds` and creates the API in the same transaction. An existing resource or secret, including a deleted secret, blocks creation. To reuse an existing credential instead, run `clavigo resources add builds --secret projects/website/ci --https https://ci.example.com` then `clavigo unlock builds`. For a named field, insert `--field FIELD` before `--https`. Use `resources inspect builds` to check the binding without revealing its value.

These examples use standalone mode. Run `clavigo lock` before changing the served resource list. For [explicit deployments](README.md#broker-settings) omit `--unlock` when registering. Use `clavigo serve NAME [NAME ...]` instead of `unlock`.

An origin is `https://host[:port]` with **no trailing slash, path, query or fragment**. The field must contain a valid bearer token. Registration grants nothing. A client can now [propose rules](#let-the-agent-propose-a-scope) for that origin.

For one read, run `clavigo access request builds --allow 'GET /runs/42/jobs'`. In a separate trusted terminal, run `clavigo access review`. For a single exact GET with one use and a duration of at most five minutes, `grant` accepts the displayed limits and pins the credential version. `edit` opens the full review. This shortcut does not prevent the client from asking for a different operation later.

### Restrict a resource to one exact GET

If the client must **only** be able to request service health, use a fixed binding instead of serving the general API. This example reuses the secret stored at `builds` above. Stop the standalone broker first and serve only the new binding. Restrictions on one binding never constrain another binding to the same account.

```bash
clavigo lock
clavigo resources add health --secret builds --field value --get https://ci.example.com/status
clavigo unlock health
```

Request the exact operation. In the operator terminal use `clavigo access review` and type `approve` for the fixed GET. The requester can then make the call:

```bash
clavigo access request health --allow 'GET /status'
clavigo curl https://health/status
```

`health` selects the binding by alias. Each approval is pinned to one version and the requesting client or session. The use expires at the earliest of the original request deadline, the approved duration or session expiry. The shorter deadline for **deciding** does not limit an already approved grant. No wildcards, extra rules, standing access, shared grants, following rotation or child inheritance are allowed. To resume the scoped examples, run `clavigo lock` then `clavigo unlock builds`.

## Call an API from the terminal

With the broker running and [access granted](#let-the-agent-propose-a-scope), use the service URL directly. Substitute your registered service for the fictional host:

```bash
clavigo curl https://ci.example.com/runs/42/jobs
```

`clavigo curl` sends the request to `/broker/ci.example.com/runs/42/jobs` over `CLAVIGO_SOCKET` or through a [private HTTPS gateway](ARCHITECTURE.md#remote-api-clients). It uses the current client or session token. It never dials the provider directly or runs external curl. The broker selects the registered account and injects its credential. A missing grant returns `403` without prompting. If the host matches multiple eligible accounts (`409`), use the registered alias in the host position: `clavigo curl https://builds/runs/42/jobs`. An alias is a broker route, not a DNS name. Use it only with `clavigo curl` or as a route under `/broker/`, never as an ordinary direct URL.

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

Suppose a script needs to read CI runs and publish reports. With `builds` already registered, stop the single-resource broker, register the second service and serve both together. Use disposable test services in place of the example domains. Only named resources are served.

```bash
clavigo lock
clavigo resources add publishing https://reports.example.com
CLAVIGO_PROXY_LISTEN=127.0.0.1:8788 clavigo unlock builds publishing
```

Skip this listener if you only use `clavigo curl`. The proxy is off by default on TCP. The optional listener accepts only `127.0.0.1:PORT` and serves only `/broker/` routes. Operator review uses a separate socket or, with OIDC, a separate browser listener. Use the exact proxy IP and port in the URL. This is local HTTP, **not a remote TLS endpoint**.

Request each permission you lack in the parent shell. Each command waits for its own decision in the operator terminal. For the POST, keep the single rule, five minutes, one call and pinned version, then type `grant`. Only do this if any JSON report body is acceptable.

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
    def call(method, route, **kwargs):
        response = client.request(method, f"{broker}/{route}", timeout=35,
                                  allow_redirects=False, **kwargs)
        if not 200 <= response.status_code < 300:
            spent = response.headers.get("Clavigo-Use", "not confirmed")
            raise RuntimeError(f"HTTP {response.status_code}; use: {spent}")
        return response

    runs = call("GET", "builds/runs").json()
    if not isinstance(runs, list):
        raise ValueError("Expected a JSON array of builds")
    count = len(runs)
    call("POST", "publishing/reports", json={"count": count})
    print(f"Reported {count} builds")
```

Run the report before the approvals expire:

```bash
clavigo run --session -- python report.py
```

The session inherits eligible scoped grants, not fixed GET approvals. Run `clavigo lock` when finished. Each default approval covers one call. For recurring reports, choose a [longer lifetime and budget](#choose-the-lifetime-and-budget). Clients with Unix socket support can use `CLAVIGO_SOCKET` instead of enabling TCP. Both transports enforce the same grants.

### How the broker selects a credential

| Base URL suffix | Meaning |
| --- | --- |
| `/broker/builds` | Pin the request to the resource named `builds`. |
| `/broker/ci.example.com` | Find served bindings for exactly this registered host, including the port if specified. |

The broker strips the routing prefix and checks the remaining method and path. For example, `/broker/builds/runs` requires `GET /runs` for a read. If two accounts share a host, the authenticated context and operation must select exactly one eligible binding. No match returns `403`; ambiguity returns `409` without spending a use. An unknown route returns `404`. Prefer a named alias when the account must stay fixed even as grants change.

Clavigo constructs a fresh request, sets the upstream bearer, and does not forward caller authorization, cookies or custom headers. The [method, path and payload limits](#know-what-a-rule-permits) still apply. The proxy does not support arbitrary SDK protocols, query strings or custom authentication schemes.

To test without external accounts, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestApplicationProxy$' ./integration` after `go mod download`. The test uses two local HTTPS services.

## Let the agent propose a scope

Standalone clients and clients set up with [`clavigo connect`](ARCHITECTURE.md#remote-api-clients) need no environment settings. For an explicitly configured API client, choose `CLAVIGO_SOCKET` or `CLAVIGO_BROKER` and set either `CLAVIGO_CLIENT_TOKEN` or `CLAVIGO_CLIENT_TOKEN_FILE`. Do not give the client vault access.

In the [review walkthrough](README.md#request-and-narrow-access), the operator removes a write and reduces both limits. An operator cannot add rules or increase limits. Approval applies to the requesting session or, outside a session, the authenticated client.

Check the receipt for the approved scope, expiry and budget. `clavigo access list` also shows independent grants, which may cover a removed rule. For automation, append `--json` to either access command. Review instructions stay on stderr.

The broker finds one grant that covers the entire call. It tries session grants first, then personal approvals, then administrator-issued grants. Within a tier it uses the earliest expiry first, with permanent grants last. A missing permission returns 403 without triggering another prompt. Request additional access explicitly.

## Choose the lifetime and budget

`clavigo access request NAME --allow 'METHOD /path' [--duration 5m] [--uses 1] [--reason TEXT]`

Repeat `--allow` for additional operations. The defaults are five minutes and one use. The proposal is limited to 16 KiB, including a single-line reason of at most 512 bytes. Keep secrets out of the reason. A session deadline always caps the lifetime of a grant it requests.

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

The scoped grant clock starts at approval, separately from the pending request and open review deadlines. Durations use Go units such as `30s`, `15m` or `24h` (one second to 87,600 hours). A numeric budget covers all rules combined. Failed upstream requests count; rejected calls do not. Budgets limit dispatches, not provider charges, tokens or calls per minute.

## Know what a rule permits

- Quote each rule to protect wildcards from shell expansion. Propose 1–32 rules. Methods and paths are case-sensitive.
- `GET /runs/42` is exact. `GET /runs/*/jobs` matches one segment, including a nonnumeric name. `GET /runs/**` matches descendants at any depth but not `/runs` itself. `GET /**` covers every non-root path. Request `/` separately.
- Paths are at most 384 bytes. Segments accept ASCII letters, digits, `_`, `-`, `~` and dots except at the start or end of a segment. Empty segments, trailing slashes except `/`, percent escapes, query strings and traversal are rejected. No regular expressions or arbitrary request headers.
- `GET` and `DELETE` take no body. `POST`, `PUT` and `PATCH` require one JSON value, up to 1 MiB. With `clavigo curl`, supply it inline or use `--json @-` for stdin. **A write rule allows any valid JSON body** at the matching path. Even a single use does not bind a particular body. Do not approve it if the payload needs separate review.
- The broker sets the bearer header and sends JSON as `application/json`. It does not follow redirects, forward upstream cookies or return upstream error bodies. Calls have a 30-second upstream timeout.

## Check a permission without making a request

```sh
clavigo access check builds GET /runs/42/jobs
clavigo access check builds POST /reports --json
```

Use a resource name and a concrete path. The client checks the current broker session’s active grants in spend order. It shows the first matching grant, remaining uses and expiry. A denial exits nonzero; JSON includes `allowed` and, on denial, `reason`. A connection error is not a permission decision. The check never contacts the upstream, reserves access, consumes a use or asks for approval. The broker rechecks on dispatch. This tests permission, not request-body validity or whether the provider accepts the credential.

## Inspect and revoke

On the broker host, `clavigo access list --all` shows current API grants, including IDs, recipients, rules, remaining uses and expiry (UTC). `clavigo access revoke ID` stops new calls under that grant. Unbinding the resource revokes all its grants. Neither cancels calls already dispatched.

By default, grants pin the reviewed secret version. The operator may explicitly allow a grant to follow replacements, including rollback. Use this only when **every replacement represents the same upstream identity and authority**. Clavigo cannot verify that property of an opaque token. To change accounts, unbind first and request fresh access.

Run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestScopedAPI$' ./integration` after `go mod download` to exercise the flow against a local TLS service.
