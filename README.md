# Clavigo

Clavigo lets you approve how an application or agent uses a credential. If it only needs the result of a request, **broker the request**. If it must authenticate for itself, **lend it the credential**.

## Brokering and borrowing

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

Suppose an agent needs to check which OpenAI models your project can use. Your key also permits paid inference. Giving the agent the key grants more access than the task requires.

**Brokering:** You register `openai-models` as `GET https://api.openai.com/v1/models`. The agent asks by name:

```bash
clavigo request openai-models --reason 'Check model availability'
```

You review the authenticated client, destination and deadline in a browser. The reason is the client’s own explanation. If you approve, Clavigo adds the bearer token and returns the model list. The client cannot change the URL, follow a redirect through the broker or ask it to return the key. Only register endpoints you trust: a successful response could itself contain credentials.

**Borrowing:** A reporting script uses a vendor SDK that reads `NEWSDATA_API_KEY` and makes several requests. Instead of rewriting the script or putting the key in `.env`, register a separate disclosure resource and run:

```bash
clavigo run --secret newsdata:NEWSDATA_API_KEY -- python report.py
```

After you choose **Disclose credential**, Clavigo replaces itself with Python. The variable is available to the script and its children, not exported to your shell. For software that reads a file, use `clavigo materialize newsdata /run/app-secrets/newsdata` on Linux tmpfs. The consumer must remove the file. See [workload delivery](WORKLOADS.md) for a runnable example and container setup.

**One approval means one handoff, not one use of the key.** The recipient can copy the plaintext and use it after the approval expires. Approve disclosure only if you trust that client with everything the credential permits. To invalidate a copy, revoke or rotate the key at the provider.

| Task | Choose | What you authorize |
| --- | --- | --- |
| Let a coding agent fetch the latest build report | Broker | One GET to the registered report URL |
| Run an existing SDK that authenticates its own requests | Borrow into an environment variable | Release the key to the client launching the process |
| Start a container that expects a credential file | Borrow into tmpfs | Release the bytes to the client writing the file |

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

## What runs today

Each broker process serves **one named resource** from a shared SQLite vault, an environment variable or a file. Clients use a Unix socket. The operator opens a loopback URL on the broker host. The vault is managed through the local CLI, not the browser. Use disposable credentials while evaluating this prototype.

### Try it without an account

With Go 1.26 on Linux, run `go mod download`, then `CGO_ENABLED=0 GOPROXY=off go test -v ./...`. The tests run the CLI, broker, HTTPS upstream and OIDC provider locally.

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

The default review address is `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Requests expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). Give each entry in `CLAVIGO_CLIENTS` a different random token. Only the server needs the full map.

For an opt-in live test, set `CLAVIGO_TEST_OPENAI_KEY` and run `go test -count=1 -run '^TestOpenAI$' ./integration -live-openai`. The test approves its own model listing. It does not run inference.

[Code map and design](ARCHITECTURE.md) · [Trust boundaries](SECURITY.md) · [Roadmap](PLAN.md)
