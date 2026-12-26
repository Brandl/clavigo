# Clavigo

**A self-hosted secrets manager and access broker for developers, applications and AI agents.**

![A developer, coding agent and build job navigate scattered password vaults, .env files, SSH keys, CI secrets and kubeconfig. With Clavigo they ask for named resources backed by operator approval and an encrypted vault.](docs/figures/overview.svg)

You rotate an API key in your password manager. The app on your laptop still works. The build breaks. A week later you find the old key in a `.env` file on another machine.

Now a coding agent needs to debug the build. Giving it your shell may also give it the credentials `ssh` and `kubectl` use for entirely different projects. **Which of those does it actually need?**

Clavigo gives you one place to organize and version secrets, and a common way to ask for access. You choose the secret paths. Callers use a registered URL or resource name. A resource can let an agent make a specific request without seeing the key, or let an application borrow a value after you explicitly approve disclosure.

[Try it locally](docs/README.md#try-it-locally) · [Agent guide](docs/AGENT-GUIDE.md) · [Documentation](docs/README.md) · [Security boundaries](docs/SECURITY.md) · [Roadmap](docs/PLAN.md)

**Prototype: use disposable credentials.** Standalone mode trusts your OS account. To restrict an untrusted agent, keep the broker, vault and operator terminal outside its control. `clavigo help agents` works offline, even before setup.

## What the agent asks for

Suppose the build failed with `model_not_found`. The agent needs to check which models your project can use. Your project key also permits paid inference. Rather than export it into the agent’s shell, you register `openai-models` as a single GET to the model list endpoint.

```console
$ clavigo access request openai-models --allow 'GET /v1/models' \
    --reason 'Check which models the project can use'
Waiting for approval: clavigo review
Request ID: …
```

In a trusted terminal on the broker host, run `clavigo review` and enter your operator password. If several requests are waiting, choose the expected client and operation. **The agent supplies the reason. Clavigo supplies the destination and credential version.** Check both before deciding.

```text
Allow one GET "https://api.openai.com/v1/models" for this recipient only.
Type approve or deny:
```

With OpenID Connect, the operator reviews the same request in a browser:

![The review screen shows client build-helper, resource openai-models, the selected credential version, the exact GET destination, separate decision and request deadlines, and the unverified reason.](docs/figures/approval.png)

Denying gives the agent no grant. Approving permits one exact GET. Approval itself makes no provider call. The agent uses the grant with:

```bash
clavigo curl https://api.openai.com/v1/models
```

Clavigo supplies the bearer token and returns the model list. The agent cannot change the path, follow a redirect through the broker or reuse this approval.

[Walk through the model listing](docs/README.md#approve-a-model-listing)

## When one request isn’t enough

A build investigation may take dozens of calls. Register the CI service’s HTTPS origin and let the agent propose its own scope. You don’t have to predict every endpoint or approve each call.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

![The operator removes the rerun permission and reduces the duration and call count. Clavigo checks each call against the approved scope.](docs/figures/scoped-access.svg)

For this example the operator keeps rules `1,2`, shortens the duration to `15m` and allows `10` calls total. The two reads share that budget. A client can request standing access with `--duration permanent --uses unlimited`. It still authenticates on every call. Inside a session, access ends with the session even if the request says `permanent`.

[Set up scoped API access](docs/ACCESS.md) · [Understand what a rule permits](docs/ACCESS.md#know-what-a-rule-permits)

## Call the API without the key

Once the read is approved, a developer or coding agent can inspect the job directly:

```bash
clavigo curl https://ci.example.com/runs/42/jobs
```

[Clavigo’s curl command](docs/ACCESS.md#call-an-api-from-the-terminal) uses the private broker socket. No API key, authorization header or local HTTP listener is needed in the terminal. The broker still authenticates the caller and checks every operation.

![The terminal and a script each read the same job list. The broker spends two of ten shared uses and sends the CI key only to the registered service.](docs/figures/shared-http.svg)

A denied rerun costs no uses. A permitted request that fails upstream still costs one. **A request limit is not a spending limit** for a paid API.

## Use your existing HTTP client

Suppose a reporting script reads build results from one API and posts a summary to another. It can use the same local proxy for both. The script presents its Clavigo token; the broker sends a different provider key to each service.

[Configure the reporting script](docs/ACCESS.md#connect-an-ordinary-http-client) once to use the broker’s endpoints and read its token from the environment. With access in place, run the report:

```bash
clavigo session run -- python report.py
```

The script receives a temporary token. Clavigo does not yet configure endpoints or translate token variables for you.

## Same machine, different projects

A bakery uses the same workstation for its online store and inventory system. Both projects need to check whether the build service is up. Only the store project needs its deployment history. A vault administrator can grant the first permission to the machine and the second to the project.

```bash
clavigo shell --project bakery
```

![The bakery and stock projects inherit machine access, but not each other’s project permissions. An isolated session can ask for its own temporary access.](docs/figures/session-contexts.svg)

The broker must already allow the client to enter `bakery`. Inside the shell, `clavigo status` shows your identity, project and session expiry. Check `clavigo access list` for the current scope and remaining calls, or use `clavigo access list --json` from an agent. Type `exit` to leave the session.

**Clavigo finds the grant for each operation.** A session can select a project from a local directory map or start with no inherited permissions. The broker decides which projects a client may enter. Machine labels are operator assignments to tokens, not proof of physical location.

[Set up sessions, project membership and directory discovery](docs/SESSIONS.md)

## Brokering and borrowing

Moving a key from `.env` into an encrypted vault protects it on disk. What happens after a process reads it? A program that receives a static key can keep a copy, even if you immediately revoke its vault access.

**Broker the request** when the caller only needs the result. **Lend the credential** when the caller must authenticate for itself.

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

For example, the bakery’s shipping SDK reads `SHIPPING_API_KEY` and cannot change its service URL. After an administrator registers and serves a separate disclosure resource, the client can ask for one handoff:

```bash
clavigo run --secret shipping:SHIPPING_API_KEY -- python print_labels.py
```

After the operator verifies the recipient and types `disclose` in `clavigo review`, Clavigo replaces itself with Python. The variable is available to the script and its children, not exported to your shell. **One approval means one handoff, not one use of the key.** To invalidate a copy, revoke or rotate the key at the provider.

[Deliver credentials to processes and containers](docs/WORKLOADS.md)

## Try it locally

Clavigo builds as one Go binary with an embedded approval page and a SQLite vault. No external database or identity provider is required. From the repository root on Linux with Go 1.26:

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
CGO_ENABLED=0 GOPROXY=off go test -v -count=1 -run '^TestApplicationProxy$' ./integration
```

The test makes real calls to two local HTTPS fixtures. To try the approval flow without a provider account, use a fresh shell on a trusted account. The following example uses a fictional service and stops at a deliberate denial:

```bash
export PATH="$PWD:$PATH"
clavigo init
printf %s 'disposable-example' | clavigo resources api builds https://ci.example.com --unlock
clavigo status
clavigo curl https://ci.example.com/runs
```

**Expect `403 Forbidden`.** Registration creates a secret and an API named `builds`. `--unlock` starts a local broker for up to 30 minutes. Neither step grants access. Continue at [the access request](docs/README.md#request-and-narrow-access) to approve two reads and reject a rerun. Don’t repeat registration.

Run `clavigo lock` when finished. Closing the terminal does not stop the broker. Next time, `clavigo unlock` lets you pick resources. Unexpired grants survive a lock. [Recovery](docs/VAULT.md#recover-without-reviving-access) requires your master password and `~/.clavigo/vault.key`.

Today clients connect locally over a Unix socket or opt-in loopback HTTP. Remote agents, application profiles, SSH and Kubernetes brokering are [planned](docs/PLAN.md).

## What you still have to trust

Read the [confidentiality and cryptography review](docs/CONFIDENTIALITY.md) for what is encrypted, what remains visible and the open release gates.

- **The broker host.** An agent that controls the host can bypass approval. A Clavigo session is not an OS sandbox.
- **The registered destination.** An upstream can echo a credential in a successful response. Only bind credentials to services you trust.
- **The client identity.** A token identifies its holder, not the program described in the reason.
- **The recipient of a disclosure.** Expiry stops a late handoff, not later use of a copy.

[Manage and recover the vault](docs/VAULT.md) · [Review trust boundaries](docs/SECURITY.md) · [Trace a request through the code](docs/ARCHITECTURE.md)
