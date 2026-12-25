# Clavigo

Clavigo lets you approve how an application or agent uses a credential. If it only needs the result of a request, **broker the request**. If it must authenticate for itself, **lend it the credential**.

## Brokering and borrowing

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

## Organizing secrets (planned)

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

Use the default field `value` for a single key. Keep fields that must rotate together in one version. For example, these two records illustrate the planned vault model, not server configuration:

```yaml
path: providers/openai/development
fields:
  value: <api-key>
---
path: customers/acme/production/database
description: Reporting account
fields:
  username: reporting
  password: <password>
```

A resource selects only the fields it needs. Two resources could use the same OpenAI key: one brokers model listings, another discloses the key to a trusted development tool. Permission to use the first would never imply permission to use the second. Before rotating a secret, you should be able to see every resource that depends on it.

The planned CLI follows the same paths. `inspect` shows metadata, not plaintext.

```text
clavigo secrets put openai
clavigo secrets move openai providers/openai/development
clavigo secrets list providers/openai
clavigo secrets inspect providers/openai/development
clavigo secrets history providers/openai/development
```

## What runs today

The prototype serves **one resource per broker process**, either a fixed HTTPS GET or a file-backed disclosure. Resource names are flat; the vault and `secrets` commands above are not implemented. Clients use a Unix socket and the operator opens a loopback URL on the broker host. Use disposable credentials: anyone who can inspect the broker process can read them.

### Try it without an account

With Go 1.26 on Linux, run `go mod download`, then `CGO_ENABLED=0 GOPROXY=off go test -v ./...`. The tests run the CLI, broker, HTTPS upstream and OIDC provider locally.

### Approve a model listing

In Bash, create a private directory and choose a local operator password. Use a temporary OpenAI project key restricted to reading models. The only upstream call is `GET /v1/models`.

```bash
CGO_ENABLED=0 go build -o clavigo .
work=$(mktemp -d)
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
./clavigo init "$work/operator.json"
read -rsp 'OpenAI project key: ' key; echo
CLAVIGO_OPERATOR_FILE="$work/operator.json" \
CLAVIGO_CLIENTS="{\"agentic\":\"$CLAVIGO_CLIENT_TOKEN\"}" \
CLAVIGO_UPSTREAM_TOKEN="$key" \
./clavigo server openai-models https://api.openai.com/v1/models &
broker=$!
unset key
```

Once the broker reports `Listening`, run:

```bash
./clavigo request openai-models --reason 'Check which models the project can use'
```

Open the printed link, sign in and choose **Approve once** or **Deny**. The link alone authorizes nothing. The CLI writes the model list to stdout and prompts or errors to stderr. A failed upstream call still spends the approval.

Run `kill "$broker"` to stop. Restarting invalidates all requests and approvals. To reset the local password, stop the broker, initialize a new file and restart with that file.

### Use OpenID Connect instead

Omit `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

The default review address is `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Requests expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). Give each entry in `CLAVIGO_CLIENTS` a different random token. Only the server needs the full map.

For an opt-in live test, set `CLAVIGO_TEST_OPENAI_KEY` and run `go test -count=1 -run '^TestOpenAI$' -live-openai`. The test approves its own model listing. It does not run inference.

[Design](ARCHITECTURE.md) · [Trust boundaries](SECURITY.md) · [Roadmap](PLAN.md)
