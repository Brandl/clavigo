# Sessions and inherited access

[Documentation](README.md) · [API access](ACCESS.md) · [Security](SECURITY.md)

A bakery maintains two projects on the same workstation: `bakery` takes online orders and `stock` tracks ingredients. Order confirmation emails stopped arriving after a deployment. An assistant needs to check the build service, read the bakery’s deployment history and inspect one diagnostic report. It doesn't need the CI token or access to every project on the workstation.

A **session** is the context in which a process runs. A **grant** is permission to perform an operation. The same grant can serve many sessions, and a session can use several grants. The caller names the resource, not the grant.

![The bakery and stock sessions inherit the workstation’s service status permission. Only bakery can read bakery builds. An isolated session inherits neither and can receive its own temporary diagnostic permission.](figures/session-contexts.svg)

These examples apply to **vault-backed API resources**. Fixed GET and disclosure resources still require individual client approvals. Machine and workload names are operator assignments to client tokens, not hardware or process attestation.

## Broker host: establish membership

Use the [vault setup](VAULT.md) and [broker environment](README.md#broker-settings). Register the trusted CI origin as `builds` using [resources api](ACCESS.md#register-the-origin-once). The examples use fictional CI routes; substitute your service's actual paths.

If you used the quickstart, its client is named `build-helper`. For this example use that same client and assign the workload label `diagnostics`. Set the following **on the broker**, not in the repository:

```bash
export CLAVIGO_CONTEXTS='{
  "build-helper": {
    "machine": "dev-box",
    "workload": "diagnostics",
    "projects": ["bakery", "stock"]
  }
}'
```

This says which projects the client may enter. It grants no API operations by itself. A client without a mapping has no machine, workload or eligible projects. To block a named resource for a client, include `"deny": ["builds"]` in its mapping. The block takes precedence over every grant. Restart the affected brokers after changing their environment.

### Set standing permissions

```bash
clavigo grants add builds machine:dev-box permanent unlimited 'GET /status'
clavigo grants add builds project:bakery permanent unlimited 'GET /bakery/runs'
clavigo server --vault builds
```

`grants add RESOURCE SUBJECT DURATION USES RULE...` is a host administration command. Each rule is a quoted method and path. These grants pin the current secret version. `permanent` removes the time limit; it does not override rotation, unbinding or revocation.

| Subject | Who can use it outside isolation? |
| --- | --- |
| `global` | All authenticated clients of this resource, including future ones |
| `machine:dev-box` | Clients the operator assigns to that machine, even without a project |
| `identity:build-helper` | The named client, including after reissuing its client token |
| `workload:diagnostics` | Clients assigned that workload |
| `project:bakery` | Sessions that have entered the bakery project |
| `project:bakery,machine:dev-box,workload:diagnostics` | Sessions satisfying **all three** conditions |

Multiple grants provide alternatives. Adding a narrower grant does not restrict a broader one. To tighten access, revoke the broader grant. A finite request count is shared across every eligible caller, not reset for each session.

## Client: use the context

Give the launcher the broker socket and the `build-helper` client token. No vault files are needed. A machine-wide operation works directly:

```bash
clavigo call builds GET /status
```

Enter a project for a shell. The same session token works with [ordinary HTTP clients](ACCESS.md#connect-an-ordinary-http-client) and the CLI:

```bash
clavigo session run --project bakery --duration 30m -- sh
# Inside the new shell:
clavigo access list
clavigo call builds GET /bakery/runs
exit
```

`clavigo access list` reports the current identity, context and matching grants for the API broker on `CLAVIGO_SOCKET`. `remaining: -1` means unlimited. Expiry values are Unix nanoseconds; `0` means no grant deadline. Switching directories inside a running session does not switch projects. Exit the shell to end the session.

### Discover a project from a folder

In the launcher's trusted environment, map canonical absolute paths to names. For example, suppose both checkouts live under `/home/demo/projects`:

```bash
export CLAVIGO_PROJECTS='{"/home/demo/projects/bakery":"bakery","/home/demo/projects/stock":"stock"}'
cd /home/demo/projects/bakery/src
clavigo session run -- sh
clavigo access list
exit
```

The nearest mapped ancestor wins after resolving symlinks. `--project` overrides discovery; `--isolated` skips it. Without a match, no project is selected. The broker still checks the requested project against the authenticated client's membership. Changing the map cannot add membership.

Clavigo does not read repository configuration or verify checkout contents. A replacement checkout at the same path will suggest the same project. Do not map directories controlled by untrusted users. Anyone with the parent token can explicitly select any permitted project, regardless of directory.

### Start with no inherited access

For the diagnostic report, launch a separate shell from the parent environment:

```bash
clavigo session run --isolated --duration 15m -- sh
```

Inside it, `clavigo access list` initially shows no grants. Even `/status` is unavailable. Request only the report:

```bash
clavigo access request builds --allow 'GET /diagnostics/42' \
  --duration 10m --uses 1 --reason 'Check the failed confirmation email step'
clavigo call builds GET /diagnostics/42
exit
```

The operator sees the session as the recipient. Approvals requested inside **any** session stay with that session and never outlive it. Outside a session, a browser approval belongs to the original client name and token and can be inherited by its non-isolated sessions. Only a vault administrator can grant access to a whole project or machine.

## End or revoke access

- `clavigo sessions list` and `clavigo sessions end ID` inspect and end sessions on the vault host. Ending one removes its own grants without consuming or revoking shared permissions.
- `clavigo grants list` and `clavigo grants revoke ID` manage grants. The next call rechecks access, including in an already running process. A different matching grant may still authorize it.
- Sessions default to one hour, with a minimum of one second and a maximum of 24 hours. Normal launcher exit requests cleanup. A crashed launcher can leave a session usable until expiry or administrative termination. A normal broker restart preserves sessions; backup recovery does not.
- Expiry and revocation block new calls. They do not kill processes, cancel calls already dispatched or recall data.

**A session is not an OS sandbox.** The launcher replaces `CLAVIGO_*` settings with a socket and a short-lived session token. Other environment variables, files, mounts and same-user process access can still expose credentials. A child token cannot create another session, but a process that obtains the parent token can. Run untrusted agents under separate OS controls.

To verify these boundaries locally, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestSessionAccess$' ./integration` after `go mod download`.
