# Clavigo

**A self-hosted secrets manager and access broker for developers, applications and AI agents.**

![A developer, coding agent and build job navigate a tangle of password vaults, .env files, SSH keys, CI secrets and kubeconfig. With Clavigo they ask for named resources through the same CLI, backed by operator approval and an encrypted vault.](docs/figures/overview.svg)

You rotate an API key in your password manager. The app on your laptop still works. The build breaks. A week later you find the old key in a `.env` file on another machine.

Now a coding agent needs to debug the build. Giving it your shell may also give it the credentials `ssh` and `kubectl` use for entirely different projects. **Which of those does it actually need?**

Clavigo gives you one place to organize and version secrets, and a common way to ask for access. You choose the paths. Callers use resource names. A resource can let an agent make a specific request without seeing the key, or let an application borrow a value after you explicitly approve disclosure.

[Try it locally](#try-it-without-an-account) · [Use a real API](#approve-a-model-listing) · [Review the security model](#what-you-still-have-to-trust)

## What the agent asks for

Suppose the build failed with `model_not_found`. The agent needs to check which models your project can use. Your project key also permits paid inference. Rather than export it into the agent’s shell, you register `openai-models` as a single GET to the model list endpoint.

```console
$ clavigo request openai-models --reason 'Check which models the project can use'
Waiting for approval: http://127.0.0.1:8787/approve/…
```

Open the link on the broker host and sign in. The agent wrote the reason. **Clavigo supplies the destination and credential from the registered resource.** Compare them before you approve.

![Clavigo’s review screen shows client agentic, resource openai-models, version 1 of providers/openai/dev, the exact GET destination, a deadline and the unverified reason.](docs/figures/approval.png)

Choose **Deny** and no request reaches the provider. Choose **Approve once** and Clavigo adds the bearer token, makes the GET and writes the model list to the agent’s stdout. The agent cannot substitute a different URL, follow a redirect through the broker or reuse the approval.

## When one request isn’t enough

A build investigation may take dozens of calls. You can register just the CI service’s HTTPS origin and let the agent propose its own scope. You don’t have to predict every endpoint or approve each call.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
clavigo call builds GET /runs/42/jobs
```

![The operator removes the rerun permission and reduces the duration and call count. Clavigo checks each call against the approved scope.](docs/figures/scoped-access.svg)

A client can request standing access with `--duration permanent --uses unlimited`. It still authenticates on every call. Inside a session, access ends with the session even if the request says `permanent`.

[Set up scoped API access](ACCESS.md) · [Understand what a rule permits](ACCESS.md#know-what-a-rule-permits)

## Same machine, different projects

A bakery uses the same workstation for its online store and inventory system. Both projects need to check whether the build service is up. Only the store project needs its deployment history. A vault administrator can grant the first permission to the machine and the second to the project.

```bash
clavigo call builds GET /status
clavigo session run --project bakery -- clavigo call builds GET /bakery/runs
```

![The bakery and stock projects inherit machine access, but not each other’s project permissions. An isolated session can ask for its own temporary access.](docs/figures/session-contexts.svg)

**Callers name the resource. Clavigo finds the grant.** A session can select a project from a trusted local directory map or start with no inherited permissions. The broker decides which projects a client may enter. Machine labels are operator assignments to tokens, not proof of physical location.

[Set up sessions, project membership and directory discovery](SESSIONS.md)

## Brokering and borrowing

Moving a key from `.env` into an encrypted vault protects it on disk. What happens after a process reads it? A program that receives a static key can keep a copy, even if you immediately revoke its vault access.

**Broker the request** when the caller only needs the result. **Lend the credential** when the caller must authenticate for itself.

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

For example, a reporting script uses a vendor SDK that reads `NEWSDATA_API_KEY` and makes several requests. Instead of rewriting the script or putting the key in `.env`, register a separate disclosure resource and run:

```bash
clavigo run --secret newsdata:NEWSDATA_API_KEY -- python report.py
```

After you choose **Disclose credential**, Clavigo replaces itself with Python. The variable is available to the script and its children, not exported to your shell. For software that reads a file, use `clavigo materialize newsdata /run/app-secrets/newsdata` on Linux tmpfs. The consumer must remove the file. See [workload delivery](WORKLOADS.md) for a runnable example and container setup.

**One approval means one handoff, not one use of the key.** The recipient can copy the plaintext and use it after the approval expires. Approve disclosure only if you trust that client with everything the credential permits. To invalidate a copy, revoke or rotate the key at the provider.

## What can I use it for?

| Task | What you authorize | Status |
| --- | --- | --- |
| Give a project ongoing API access | Client-proposed methods and paths, with optional time and use limits | Available |
| Let an agent fetch a build report | One HTTPS GET to a fixed URL with a bearer token | Available |
| Run a vendor SDK without a persistent `.env` file | Plaintext delivery to a client launching a process | Available |
| Start a container without baking a key into the image | Plaintext delivery to a client writing a Linux tmpfs file | Available |
| Let an agent run one paid inference | One POST with a reviewed body and streamed response | Planned |
| Investigate an incident over SSH | A time-limited shell without handing over the private key | Planned |

Each broker process serves **one named resource**. Clients connect over a Unix socket. The operator reviews requests on a loopback address. See the [roadmap](PLAN.md) for remote clients, unattended workloads and canary credentials.

## Organizing secrets

A **secret** stores values. A **resource** defines what a client can ask Clavigo to do with them. A **grant** authorizes a particular client to use that resource. Knowing a secret’s path grants no access.

Paths are yours to structure. Start with `openai`, split by environment, or group credentials by customer. No project, workspace or environment is required.

```text
openai
providers/openai/development
providers/openai/production
customers/acme/production/database
github
github/personal
github/automation
```

- Paths are case-sensitive. Separate segments with `/`. Leading or trailing slashes, empty segments, `.` and `..` are invalid.
- Folders are implied. Adding `github/personal` makes `github` browsable. `github` can also hold a secret of its own. A branch disappears when neither it nor its descendants contain a secret.
- Each secret has a stable ID. Moving it preserves its history and resource bindings. A move changes where you find it, not who may use it.

A single key uses the field `value`. Use `put PATH --json` for related values that rotate together, such as a username and password. Each resource selects one field. An HTTPS relay and a disclosure can reference the same field, but each requires its own binding and approval.

See [Managing the vault](VAULT.md) for rotation, rollback, deletion and recovery.

## Try it yourself

Use disposable credentials while evaluating this prototype. The examples run the operator and client under the same account for convenience. That setup does not isolate a vault from an untrusted agent.

### Try it without an account

From the repository root on Linux with Go 1.26, Bash and OpenSSL, run the [relay integration test](integration/integration_test.go). It starts a real client, broker and local HTTPS service. It automates the operator’s decisions and checks that denied and expired requests never reach the service.

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go test -v -count=1 -run '^TestRelay$' ./integration
```

To make the decision yourself, try a **disclosure** with a disposable value. In a fresh shell, choose a local operator password of at least 12 characters when prompted:

```bash
CGO_ENABLED=0 go build -o clavigo .
work=$(mktemp -d)
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
printf %s 'local-example' > "$work/input"
./clavigo init "$work/operator.json"
CLAVIGO_OPERATOR_FILE="$work/operator.json" \
CLAVIGO_CLIENTS="{\"demo\":\"$CLAVIGO_CLIENT_TOKEN\"}" \
./clavigo server example --disclose-file "$work/input" &
broker=$!
```

After `Listening`, run this twice. Open each printed link on the broker host and sign in.

```bash
./clavigo run --secret example:APP_KEY -- sh -c 'test "$APP_KEY" = local-example && echo "Application received the value"'
```

First choose **Deny**. The application never starts. Next choose **Disclose credential**. The child shell confirms it received the expected value. Your calling shell never exported `APP_KEY`.

Stop the broker with `kill "$broker"; wait "$broker"` and remove the temporary directory. For a container version, see [workload delivery](WORKLOADS.md).

### Approve a model listing

This Bash walkthrough uses a temporary vault. Choose a local operator password at `init`. At `secrets put`, enter a disposable OpenAI project key restricted to reading models. The only upstream call is `GET /v1/models`.

```bash
CGO_ENABLED=0 go build -o clavigo .
work=$(mktemp -d)
export CLAVIGO_VAULT="$work/vault.db"
export CLAVIGO_KEY_FILE="$(mktemp -d)/vault.key"
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
./clavigo init "$work/operator.json"
./clavigo vault init
./clavigo secrets put providers/openai/dev
./clavigo resources bind openai-models providers/openai/dev value https://api.openai.com/v1/models
CLAVIGO_OPERATOR_FILE="$work/operator.json" \
CLAVIGO_CLIENTS="{\"agentic\":\"$CLAVIGO_CLIENT_TOKEN\"}" \
./clavigo server openai-models --vault &
broker=$!
```

Once the broker reports `Listening`, run:

```bash
./clavigo request openai-models --reason 'Check which models the project can use'
```

Open the printed link and sign in. Before choosing **Approve once** or **Deny**, check three things:

- **Who asked?** Expect `agentic`, the name assigned to the client token. The reason is supplied by the client. It cannot prove which program is running.
- **What will leave the broker?** Expect a GET to `https://api.openai.com/v1/models`. If the button says **Disclose credential**, stop. That action would give the client the key itself.
- **Which credential?** Expect `providers/openai/dev`, field `value`, version 1 for a new vault. If you meant to use another account, deny the request and check the binding.

The link alone authorizes nothing. The CLI writes the model list to stdout and prompts or errors to stderr. A failed upstream call still [spends the approval](ARCHITECTURE.md#what-an-approval-means).

Run `kill "$broker"` to stop. If the broker restarted after approval but before dispatch, the same client can run `./clavigo resume APPROVAL_ID` using the last segment of the link. Spent approvals cannot be replayed. To reset the local password, stop the broker, initialize a new operator file and restart with that file.

### Use OpenID Connect instead

Omit `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

The default review address is `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Pending reviews expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). Give each entry in `CLAVIGO_CLIENTS` a different random token. Only the server needs the full map.

For an opt-in live test, set `CLAVIGO_TEST_OPENAI_KEY` and run `go test -count=1 -run '^TestOpenAI$' ./integration -live-openai`. The test approves its own model listing. It does not run inference.

## What you still have to trust

- **The broker host.** If the agent can read the unlock key and database, inspect broker memory or replace the binary, it can bypass the approval screen. Keep the broker under separate administrative control.
- **The registered destination.** A malicious endpoint can echo the bearer token in a successful response. Only bind credentials to services you trust to receive them.
- **The client identity.** A token identifies its holder, not the program described in the reason. Anyone with the same token and socket access can ask as that client.
- **The recipient of a disclosure.** A process can copy a key before exiting. Expiry stops a late handoff, not later use of a copy.

See [Trust boundaries](SECURITY.md) before deciding where to run Clavigo.

## How it fits together

Clavigo builds as one Go binary with an embedded approval page. SQLite keeps credential versions and grant consumption on the broker host, so a local installation needs neither a database server nor an external identity provider. The CLI manages the vault; the browser reviews individual operations or reusable scopes.

To audit a request, start with [client authentication and dispatch](internal/broker/approval.go), follow [the transaction that spends the grant](internal/vault/binding.go), then inspect [the HTTPS request sent upstream](internal/relay/https.go). The [architecture guide](ARCHITECTURE.md) explains what happens if the broker crashes between those steps.

Run the offline suite after downloading dependencies with `CGO_ENABLED=0 GOPROXY=off go test -count=1 ./...`.
