# Clavigo documentation

[Project overview](../README.md) · [Security boundaries](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Code map](ARCHITECTURE.md#code-map) · [Roadmap](PLAN.md)

| I want to… | Start here |
| --- | --- |
| See an approval without a provider account | [Try it locally](#try-it-locally) |
| Make one fixed request with a disposable key | [Approve a model listing](#approve-a-model-listing) |
| Use curl or an existing HTTP client with several APIs | [Application proxy](ACCESS.md#connect-an-ordinary-http-client) |
| Approve operations for a limited time or until revoked | [Scoped API access](ACCESS.md) |
| Share permissions across machines, projects or sessions | [Sessions and inherited access](SESSIONS.md) |
| Organize, rotate or recover credentials | [Vault administration](VAULT.md) |
| Understand why a request used a particular account | [Follow one API call](ARCHITECTURE.md#follow-one-api-call) |
| Compare planned standalone, remote and hybrid deployments | [Where the local agent fits](ARCHITECTURE.md#where-the-local-agent-fits) |
| Supply a credential to a process or container | [Workload delivery](WORKLOADS.md) |

## Try it locally

Use Linux, Go 1.26, Bash and OpenSSL. Run from the repository root in a fresh shell. These examples use the same OS account for the broker and client. That is convenient for evaluation, **not isolation from an untrusted process**. Use only disposable values.

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
```

The [application proxy test](../integration/proxy_test.go) starts a broker and two local HTTPS services. It checks which credential reaches each service and whether an ambiguous route spends a grant. No external API key is needed.

```bash
CGO_ENABLED=0 GOPROXY=off go test -v -count=1 -run '^TestApplicationProxy$' ./integration
```

### Broker settings

The operator password authorizes reviews. A separate random token identifies the requesting client. Neither is the vault unlock key or the credential used upstream.

```bash
work=$(mktemp -d)
keys=$(mktemp -d)
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_VAULT="$work/vault.db"
export CLAVIGO_KEY_FILE="$keys/vault.key"
export CLAVIGO_OPERATOR_FILE="$work/operator.json"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
export CLAVIGO_CLIENTS="{\"build-helper\":\"$CLAVIGO_CLIENT_TOKEN\"}"
clavigo init "$CLAVIGO_OPERATOR_FILE"
clavigo vault init
```

Choose a password of at least 12 characters. For a real deployment keep the key and database in separate private locations. Only the broker needs the operator file and `CLAVIGO_CLIENTS` map. Give clients the socket and their own `CLAVIGO_CLIENT_TOKEN` or `CLAVIGO_CLIENT_TOKEN_FILE`, never both token sources.

### Review a scope without calling an upstream

Imagine a build helper needs to investigate a failed job. Register a fictional CI origin and a dummy credential. No connection is made to that origin when requesting or reviewing access.

```bash
printf %s 'disposable-example' | clavigo secrets put website/ci
clavigo resources api builds website/ci value https://ci.example.com
clavigo server --vault builds &
broker=$!
```

After `Listening`, run:

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

Open the printed link on the broker host and sign in. Uncheck the rerun permission and reduce the budget to 10 calls. Choose **Grant API access**. Inspect the result:

```bash
clavigo access list
clavigo call builds GET /unapproved
```

Expect the two read rules and 10 remaining uses. The second command should fail with `403` locally. Run `clavigo access list` again: no use was charged. Stop the broker before trying another example on the same socket.

```bash
kill "$broker"; wait "$broker"
```

To make real requests, use the [proxy guide](ACCESS.md) with a service you control, or try the optional example below. For an account-free plaintext handoff, see [workload delivery](WORKLOADS.md#try-a-disclosure-without-a-vault).

## Approve a model listing

This optional walkthrough uses the [broker settings](#broker-settings) above. Enter a disposable OpenAI project key restricted to reading models at the hidden prompt. The only upstream call is `GET /v1/models`.

```bash
clavigo secrets put providers/openai/dev
clavigo resources bind openai-models providers/openai/dev value https://api.openai.com/v1/models
clavigo server openai-models --vault &
broker=$!
```

After `Listening`, run:

```bash
clavigo request openai-models --reason 'Check which models the project can use'
```

Check the authenticated client (`build-helper`), the exact GET destination, the field `value` and the credential version. The reason is unverified. If the button says **Disclose credential**, stop: that would hand the client the key itself.

Choose **Deny** or **Approve once**. The CLI writes successful results to stdout and prompts or errors to stderr. If a vault broker restarts after approval but before dispatch, the original client can try `clavigo resume APPROVAL_ID` using the last segment of the link. A failed upstream call still [spends the approval](ARCHITECTURE.md#if-the-connection-drops).

Stop the broker with `kill "$broker"; wait "$broker"`. Revoke the disposable key at the provider. Remove only the temporary directories created above, then close the test shell.

## Operator authentication

The review UI defaults to `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Pending reviews expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). This is separate from the lifetime of an approved API grant. To reset a local password, stop the broker, initialize a new operator file and restart with that file.

For OpenID Connect, unset `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

## Verify the build

After `go mod download`, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 ./...` and `CGO_ENABLED=0 GOPROXY=off go vet ./...`. The [integration suite](../integration) builds the CLI and runs real local services. [Podman](WORKLOADS.md#start-a-process) and live provider tests are opt-in.

For the live test, set `CLAVIGO_TEST_OPENAI_KEY` securely and run `go test -count=1 -run '^TestOpenAI$' ./integration -live-openai`. The test approves its own model listing. It does not run inference.
