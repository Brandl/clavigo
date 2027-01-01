# Sessions and inherited access

[Documentation](README.md) · [API access](ACCESS.md) · [Security](SECURITY.md)

A bakery maintains two projects on the same workstation: `bakery` takes online orders and `stock` tracks ingredients. Order confirmation emails stopped arriving after a deployment. An assistant needs to check the build service, read the bakery’s deployment history and inspect one diagnostic report. It doesn't need the CI token or access to every project on the workstation.

A **session** is the context in which a process runs. A **grant** is permission to perform an operation. The same grant can serve many sessions, and a session can use several grants. Callers supply the service URL or resource name, never a grant ID.

![The bakery and stock sessions inherit the workstation’s service status permission. Only bakery can read bakery builds. An isolated session inherits neither and can receive its own temporary diagnostic permission.](figures/session-contexts.svg)

These examples apply to **scoped API resources**. Fixed GETs use the same HTTP interface but require individual approvals that never pass to child sessions. Disclosure requires a separate handoff. Machine and workload names are operator assignments to client tokens, not hardware or process attestation.

## Broker host: establish membership

In a fresh shell, build the binary and follow [Broker settings](README.md#broker-settings) for a disposable explicit configuration instead of standalone setup. Use the fresh vault so earlier approvals don’t affect the comparison. Register a fictional API and assign the `build-helper` client to both projects. Set membership on the broker, never in the checkout.

```bash
printf %s 'disposable-example' | clavigo resources add builds https://ci.example.com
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

These subject grants apply to client socket and gateway identities only. [Paired machines](DIRECT.md) and their sessions require separate personal API approvals, even for an operation granted to `global`.

```bash
clavigo access grant builds machine:dev-box --duration permanent --uses unlimited --allow 'GET /status'
clavigo access grant builds project:bakery --duration permanent --uses unlimited --allow 'GET /bakery/runs'
clavigo serve builds &
broker=$!
printf 'Operator terminal: CLAVIGO_OPERATOR_FILE=%q ./clavigo access review\n' "$CLAVIGO_OPERATOR_FILE"
```

`access grant RESOURCE SUBJECT --allow RULE` is a host administration command. Repeat `--allow` for additional rules. Grants default to one use in five minutes and pin the current version unless you specify `--follow-rotation`. `permanent` removes the time limit; it does not override rotation, unbinding or revocation.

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

After `Listening`, keep the printed operator command for the diagnostic step. A second terminal does **not** inherit the operator file setting. Do not copy the client token or vault settings into it.

For this disposable exercise, continue in the parent shell. The launcher needs only the socket and the `build-helper` token. It gives the child `CLAVIGO_SOCKET` and a temporary `CLAVIGO_CLIENT_TOKEN`, not an application base URL. Start with the inventory project:

```bash
clavigo shell --project stock --duration 30m
```

Inside the shell, check what the inventory project can do, then try to read the other project’s builds:

```bash
clavigo status
clavigo access list
clavigo curl https://ci.example.com/bakery/runs
exit
```

Expect `Mode: connected`, project `stock`, only `GET /status` and a local `403 Forbidden` for the other project’s runs. `clavigo curl` automatically uses the shell’s session token. Back in the parent shell, compare the online store:

```bash
clavigo shell --project bakery --duration 30m
```

Run `clavigo access list` inside this shell. Both `GET /status` and `GET /bakery/runs` should appear. Type `exit`. Don’t repeat the read here: this project is authorized, so the broker would try to contact the fictional CI service.

For everyday work, launch the application directly instead of opening a shell. For example, with the [reporting script and its services configured](ACCESS.md#connect-an-ordinary-http-client), run `clavigo run --session --project bakery -- python report.py`. The script needs its own matching permissions; the two grants above are just for comparing projects.

`clavigo access list` reports the current identity, context and matching grants for the API broker on `CLAVIGO_SOCKET` or [the HTTPS gateway](ARCHITECTURE.md#remote-api-clients) selected by `CLAVIGO_BROKER`. The child keeps that endpoint, not the parent token. Interactive sessions print identity, project and expiry to stderr. `clavigo shell` uses the absolute path in `SHELL`, defaulting to `/bin/sh`. For automation, `clavigo access list --json` reports `remaining: -1` for unlimited uses and Unix nanoseconds for expiry; `0` means no grant deadline. Switching directories inside a running session does not switch projects. Exit the shell to end the session.

### Discover a project from a folder

Optional: if both checkouts live under `/home/demo/projects`, map their canonical absolute paths in the parent environment. Substitute your own paths. Only `shell` and `run --session` perform discovery, not `cd`, `access list` or an HTTP request.

```bash
export CLAVIGO_PROJECTS='{"/home/demo/projects/bakery":"bakery","/home/demo/projects/stock":"stock"}'
cd /home/demo/projects/bakery/src
clavigo shell
clavigo access list
exit
```

The nearest mapped ancestor wins after resolving symlinks. `--project` overrides discovery; `--isolated` skips it. Without a match, no project is selected. The broker still checks the requested project against the authenticated client's membership. Changing the map cannot add membership.

Clavigo does not read repository configuration or verify checkout contents. A replacement checkout at the same path will suggest the same project. Do not map directories controlled by untrusted users. Anyone with the parent token can explicitly select any permitted project, regardless of directory.

### Start with no inherited access

For the diagnostic report, launch a separate shell from the parent environment:

```bash
clavigo shell --isolated --duration 15m
```

Inside it, `clavigo access list` initially shows no grants. Even `/status` is unavailable. Request only the report:

```bash
clavigo access request builds --allow 'GET /diagnostics/42' \
  --duration 5m --uses 1 --reason 'Check the failed confirmation email step'
```

In a second trusted terminal at the repository root, run the operator command printed at startup. Verify `Isolated session`, the endpoint and `GET /diagnostics/42`, then type `grant`. In the isolated shell, run `clavigo access list`. Expect only the report with one use remaining. Type `exit` to discard that unused permission. Back in the parent shell, `clavigo access list` shows only the machine grant.

The operator sees the session as the recipient. Approvals requested inside **any** session stay with that session and never outlive it. Outside a session, a scoped approval belongs to the original client name and token and can be inherited by its non-isolated sessions. Only a vault administrator can grant access to a whole project or machine.

## End or revoke access

To triage a suspected incident, run `clavigo audit --summary --since 1h` and narrow it with `--identity`, `--project` or `--secret`. The summary groups recorded deliveries by actor, recorded project, operation type, resource and stable credential version. `--json` returns one array. No command text is decrypted. Use the ordinary timeline to investigate individual events.

- **Borrow:** review the provider credential for rotation. Committed delivery does not prove the program ran or copied the value. Review all affected consumers before revoking a shared credential.
- **Broker or sign:** review the operations and their consequences. These events alone do not indicate that a credential was disclosed.
- **Unknown identity of a credential:** older records can lack a stable secret ID. Do not assume today's binding identifies a past version. An empty report is not evidence that no other exposure occurred.

On the vault host, use `clavigo sessions list` to see live sessions. To investigate completed operations after a session ends, use `clavigo audit --project bakery --action use`. The filter matches the recorded session project, not the current directory or the project named in a grant.

- `clavigo sessions list` and `clavigo sessions end ID` inspect and end sessions on the vault host. Ending one removes its own grants without consuming or revoking shared permissions.
- `clavigo access list --all` and `clavigo access revoke ID` manage grants. The next call rechecks access, including in an already running process. A different matching grant may still authorize it.
- Sessions default to one hour, with a minimum of one second and a maximum of 24 hours. Normal launcher exit requests cleanup. A crashed launcher can leave a session usable until expiry or administrative termination. A restart preserves sessions subject to the original parent configuration; backup recovery does not. In standalone mode the broker’s 30-minute lifetime is independent of the session. A one-hour session cannot make calls while the broker is locked.
- Expiry and revocation block new calls. They do not kill processes, cancel calls already dispatched or recall data.

**A session is not an OS sandbox.** The launcher replaces `CLAVIGO_*` settings with a socket and a short-lived session token. Other environment variables, files, mounts and same-user process access can still expose credentials. A child token cannot create another session, but a process that obtains the parent token can. Run untrusted agents under separate OS controls.

Stop the example broker from the parent shell with `kill "$broker"; wait "$broker"`. Remove the two disposable directories from Broker settings. For [plaintext delivery](WORKLOADS.md), `clavigo borrow` is a separate command: it gives the application the upstream credential, not a session token.

To verify these boundaries locally, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 -run '^TestSessionAccess$' ./integration` after `go mod download`.
