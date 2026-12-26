# Clavigo

**A self-hosted secrets manager and access broker for developers, applications and AI agents.**

![A developer, coding agent and build job navigate scattered password vaults, .env files, SSH keys, CI secrets and kubeconfig. With Clavigo they ask for named resources backed by operator approval and an encrypted vault.](docs/figures/overview.svg)

You rotate an API key in your password manager. The app on your laptop still works. The build breaks. A week later you find the old key in a `.env` file on another machine.

Now a coding agent needs to debug the build. Giving it your shell may also give it the credentials `ssh` and `kubectl` use for entirely different projects. **Which of those does it actually need?**

Clavigo gives you one place to organize and version secrets, and a common way to ask for access. You choose the paths. Callers use resource names. A resource can let an agent make a specific request without seeing the key, or let an application borrow a value after you explicitly approve disclosure.

[Try it locally](docs/README.md#try-it-locally) · [Documentation](docs/README.md) · [Security boundaries](docs/SECURITY.md) · [Roadmap](docs/PLAN.md)

## What the agent asks for

Suppose the build failed with `model_not_found`. The agent needs to check which models your project can use. Your project key also permits paid inference. Rather than export it into the agent’s shell, you register `openai-models` as a single GET to the model list endpoint.

```console
$ clavigo request openai-models --reason 'Check which models the project can use'
Waiting for approval: http://127.0.0.1:8787/approve/…
```

Open the link on the broker host and sign in. The agent wrote the reason. **Clavigo supplies the destination and credential from the registered resource.** Compare them before you approve.

![The review screen shows client build-helper, resource openai-models, the selected credential version, the exact GET destination, a deadline and the unverified reason.](docs/figures/approval.png)

Choose **Deny** and no request reaches the provider. Choose **Approve once** and Clavigo adds the bearer token, makes the GET and returns the model list. The agent cannot substitute a different URL, follow a redirect through the broker or reuse the approval.

[Walk through the model listing](docs/README.md#approve-a-model-listing)

## When one request isn’t enough

A build investigation may take dozens of calls. Register the CI service’s HTTPS origin and let the agent propose its own scope. You don’t have to predict every endpoint or approve each call.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

![The operator removes the rerun permission and reduces the duration and call count. Clavigo checks each call against the approved scope.](docs/figures/scoped-access.svg)

A client can request standing access with `--duration permanent --uses unlimited`. It still authenticates on every call. Inside a session, access ends with the session even if the request says `permanent`.

[Set up scoped API access](docs/ACCESS.md) · [Understand what a rule permits](docs/ACCESS.md#know-what-a-rule-permits)

## Use your existing HTTP client

Suppose a reporting script reads build results from one API and posts a summary to another. It can use the same local proxy for both. The script presents its Clavigo token; the broker sends a different provider key to each service.

![One application authenticates to Clavigo. The broker checks each operation, selects the build or report key and stops ambiguous requests locally.](docs/figures/application-proxy.svg)

With the [application listener enabled](docs/ACCESS.md#connect-an-ordinary-http-client) and a matching grant, an ordinary HTTP client can read the job list:

```bash
printf 'Authorization: Bearer %s\n' "$CLAVIGO_CLIENT_TOKEN" | \
  curl --noproxy '*' -fsS -H @- http://127.0.0.1:8788/broker/ci.example.com/runs/42/jobs
```

`ci.example.com` identifies a registered HTTPS origin. Use `/broker/builds/` instead to select the resource by name. The equivalent CLI command is `clavigo call builds GET /runs/42/jobs`.

## Same machine, different projects

A bakery uses the same workstation for its online store and inventory system. Both projects need to check whether the build service is up. Only the store project needs its deployment history. A vault administrator can grant the first permission to the machine and the second to the project.

```bash
clavigo call builds GET /status
clavigo session run --project bakery -- python report.py
```

![The bakery and stock projects inherit machine access, but not each other’s project permissions. An isolated session can ask for its own temporary access.](docs/figures/session-contexts.svg)

**Callers name the resource. Clavigo finds the grant.** A session can select a project from a local directory map or start with no inherited permissions. The broker decides which projects a client may enter. Machine labels are operator assignments to tokens, not proof of physical location.

[Set up sessions, project membership and directory discovery](docs/SESSIONS.md)

## Brokering and borrowing

Moving a key from `.env` into an encrypted vault protects it on disk. What happens after a process reads it? A program that receives a static key can keep a copy, even if you immediately revoke its vault access.

**Broker the request** when the caller only needs the result. **Lend the credential** when the caller must authenticate for itself.

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

For example, the bakery’s shipping SDK reads `SHIPPING_API_KEY` and cannot change its service URL. Register a separate disclosure resource for the shipping key:

```bash
clavigo run --secret shipping:SHIPPING_API_KEY -- python print_labels.py
```

After you choose **Disclose credential**, Clavigo replaces itself with Python. The variable is available to the script and its children, not exported to your shell. **One approval means one handoff, not one use of the key.** To invalidate a copy, revoke or rotate the key at the provider.

[Deliver credentials to processes and containers](docs/WORKLOADS.md)

## Try it locally

Clavigo builds as one Go binary with an embedded approval page and a SQLite vault. No external database or identity provider is required. From the repository root on Linux with Go 1.26:

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
CGO_ENABLED=0 GOPROXY=off go test -v -count=1 -run '^TestApplicationProxy$' ./integration
```

The test starts two local HTTPS services and verifies which credential reaches each one. To make the approval decision yourself, follow the [account-free walkthrough](docs/README.md#try-it-locally).

**This is a prototype. Use disposable credentials.** One process serves multiple scoped APIs, or one fixed GET or disclosure resource. The proxy uses a Unix socket or opt-in loopback HTTP. Remote agents, automatic application profiles, SSH and Kubernetes brokering are [planned](docs/PLAN.md), not available today.

## What you still have to trust

- **The broker host.** An agent that controls the host can bypass approval. A Clavigo session is not an OS sandbox.
- **The registered destination.** An upstream can echo a credential in a successful response. Only bind credentials to services you trust.
- **The client identity.** A token identifies its holder, not the program described in the reason.
- **The recipient of a disclosure.** Expiry stops a late handoff, not later use of a copy.

[Manage and recover the vault](docs/VAULT.md) · [Review trust boundaries](docs/SECURITY.md) · [Trace a request through the code](docs/ARCHITECTURE.md)
