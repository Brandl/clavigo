# Clavigo documentation

[Project overview](../README.md) · [Security boundaries](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Code map](ARCHITECTURE.md#code-map) · [Roadmap](PLAN.md)

| I want to… | Start here |
| --- | --- |
| Assess what the vault protects and what it exposes | [Confidentiality and cryptography review](CONFIDENTIALITY.md) |
| Use Clavigo as an agent or recover from a failed call | [Agent guide](AGENT-GUIDE.md) · `clavigo help agents` |
| See an approval without a provider account | [Try it locally](#try-it-locally) |
| Make one fixed request with a disposable key | [Approve a model listing](#approve-a-model-listing) |
| Call a registered API from the terminal | [clavigo curl](ACCESS.md#call-an-api-from-the-terminal) |
| Run a report that uses two APIs | [Application proxy](ACCESS.md#connect-an-ordinary-http-client) |
| Approve operations for a limited time or until revoked | [Scoped API access](ACCESS.md) |
| Share permissions across machines, projects or sessions | [Sessions and inherited access](SESSIONS.md) |
| Organize, rotate or recover credentials | [Vault administration](VAULT.md) |
| Understand why a request used a particular account | [Follow one API call](ARCHITECTURE.md#follow-one-api-call) |
| Compare planned standalone, remote and hybrid deployments | [Where the local agent fits](ARCHITECTURE.md#where-the-local-agent-fits) |
| Supply a credential to a process or container | [Workload delivery](WORKLOADS.md) |

## Try it locally

Use Linux, Go 1.26 and Bash. `clavigo curl` is built in. The full integration suite also uses system curl to test an independent client. Run from the repository root in a fresh shell. These examples use the same OS account for the broker and client. That is convenient for evaluation, **not isolation from an untrusted process**. Use only disposable values.

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
```

The [application proxy test](../integration/proxy_test.go) starts a broker and two local HTTPS services. It alternates `clavigo curl` and ordinary HTTP requests against a three-use grant, checks all three audit records and verifies that neither interface can make a fourth call. No external API key is needed.

```bash
CGO_ENABLED=0 GOPROXY=off go test -v -count=1 -run '^TestApplicationProxy$' ./integration
```

### Standalone setup

```bash
clavigo init
```

Choose and confirm a strong, unique master passphrase (12–1024 bytes). `clavigo init` creates a private `~/.clavigo` directory with a vault, password-protected key file, local operator and random client token for `local`. It refuses to overwrite an existing setup.

Use the same password for vault administration, broker startup and terminal approval. The running broker does not prompt on each API call. **Recovery requires both the password and `vault.key`.** Store the key separately from [backups](VAULT.md#recover-without-reviving-access).

Keep this setup on a trusted account. If an agent must not be able to read the key, use [explicit broker settings](#broker-settings) and separate OS permissions instead.

### Check what is running

`clavigo status` shows the standalone vault, whether its broker is running and, while unlocked, the served resources and deadline. `clavigo status --json` is for automation. Inside a session or with explicit client settings, status contacts that broker and shows the authenticated identity and context instead. A connection failure never switches to local administration.

`clavigo unlock` lists registered resources after authentication. Enter the numbers you need, separated by commas. Enter alone cancels. To skip the picker, use `clavigo unlock NAME [NAME ...]`. One background broker runs for up to 30 minutes. `clavigo resources list` shows registered names to the administrator. The clock does not reset with use. Closing your terminal is **not** a lock. Run `clavigo lock` before leaving or changing the resource list. Locking stops the standalone broker, not other installations or direct password-authenticated administration. It does not revoke grants, expire sessions or undo dispatches. Once unlocked again, unexpired permissions still apply.

### Review a scope without calling an upstream

Imagine a build helper needs to investigate a failed job. Register a fictional CI origin and a dummy credential. No connection is made to that origin when requesting or reviewing access.

```bash
printf %s 'disposable-example' | clavigo resources api builds https://ci.example.com --unlock
clavigo status
```

This creates a new secret and API named `builds` together. It never replaces an existing secret or binding. Without piped input, Clavigo prompts for the bearer token without echo. `--unlock` is standalone only: reuse this one password entry to start the broker for `builds`, not to approve access or administer the vault later. Omit the flag to register without starting. For an existing secret, [specify its path](ACCESS.md#register-the-origin-once).

In the same terminal, try `clavigo curl https://ci.example.com/runs`. In a fresh vault the broker returns `403` and suggests a one-operation request. For this investigation, propose a wider scope instead:

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

Leave the request waiting. In a second trusted terminal on the broker host, run `clavigo review` (use `./clavigo` from the repository if needed). Enter your master password. Select `1,2` to omit the rerun permission, press Enter to keep the duration, enter `10` calls and press Enter to keep the credential pinned. Check the summary and type `grant`. The client prints the approved rules, removed rule, expiry and budget. Inspect current access:

```bash
clavigo access list
```

Expect the two read rules, no rerun permission and 10 remaining uses. Try the operation you removed:

```bash
clavigo curl https://ci.example.com/runs/42/rerun --json '{}'
clavigo access list
```

Expect `403 Forbidden` and all 10 uses remaining. The broker rejects the operation without contacting the fictional service. Run `clavigo lock` before trying another example.

To make real requests, use the [terminal guide](ACCESS.md#call-an-api-from-the-terminal) with a service you control, or try the optional example below. For an account-free plaintext handoff, see [workload delivery](WORKLOADS.md#try-a-disposable-disclosure).

## Approve a model listing

This optional walkthrough uses the standalone setup above. Enter a disposable OpenAI project key restricted to reading models at the hidden prompt. The only upstream call is `GET /v1/models`.

```bash
clavigo secrets put providers/openai/dev
clavigo resources bind openai-models providers/openai/dev value https://api.openai.com/v1/models
clavigo unlock openai-models
```

In the same terminal, request one use:

```bash
clavigo access request openai-models --allow 'GET /v1/models' \
  --reason 'Check which models the project can use'
```

Check the authenticated client (`local` in standalone mode), the exact GET destination, the field `value` and the credential version. The reason is unverified. If the button says **Disclose credential**, stop: that would hand the client the key itself.

Run `clavigo review` in your operator terminal. Type `deny` to stop or `approve` to issue a one-use grant. After approval, make the call:

```bash
clavigo curl https://api.openai.com/v1/models
```

The CLI writes the response to stdout and errors to stderr. An unused grant survives a restart until its deadline. Check `clavigo access list` before trying again. A failed upstream call still [spends the approval](ARCHITECTURE.md#if-the-connection-drops).

Run `clavigo lock`. Revoke the disposable key at the provider. The standalone vault persists after the shell closes.

## Broker settings

For an explicitly managed installation, use a separate shell and private paths instead of standalone defaults. This example uses disposable directories, OpenSSL and an **unwrapped key** for unattended startup. Protect that key with separate OS permissions. Set up OS access to the socket separately if the client runs under a different account.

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

After registering resources, start `clavigo server NAME [NAME ...]` in the foreground. Stop with Ctrl-C or your service manager. Standalone `unlock` and `lock` reject explicit broker settings.

Give clients only the socket and their own `CLAVIGO_CLIENT_TOKEN` or `CLAVIGO_CLIENT_TOKEN_FILE`. Never give them the vault, unlock key or client map. Explicit socket, credential, vault or operator settings disable standalone defaults, even if incomplete. Listener addresses and project mappings alone do not.

## Operator authentication

Local approvals use a separate owner-only Unix socket beside the operator file (`operator.json.sock`). Run `clavigo review` to inspect the only pending request or choose from a numbered list. For a known request, `clavigo review ID` selects it directly. Verify the client, credential, destination and operation before deciding. A single exact API GET for one use within five minutes offers `grant`, `edit` or `deny`. `grant` pins the displayed version. Nothing is approved by default. Use the same `CLAVIGO_OPERATOR_FILE` as the broker, or standalone defaults. Use a private directory, not a workload mount. Every review requires fresh terminal authentication. Never paste passwords into web pages or pass them to the requester. Type `disclose` only to release plaintext.

Only OIDC enables the browser listener, default `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Pending reviews expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). An [open review](SECURITY.md#implemented-proof-of-concept-an-open-review-can-go-stale) expires after two minutes for HTTP access or one minute for disclosure, never later than the request. Review again if still pending. These deadlines are separate from the lifetime of an approved API grant. In explicit deployments you can replace the operator file while the broker is stopped. This replaces both review identities. Old password-verifier files are unsupported. It does not change the vault password or recover a lost key.

For OpenID Connect, unset `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

## Verify the build

After `go mod download`, run `CGO_ENABLED=0 GOPROXY=off go test -count=1 ./...` and `CGO_ENABLED=0 GOPROXY=off go vet ./...`. The [integration suite](../integration) builds the CLI and runs real local services. [Podman](WORKLOADS.md#start-a-process) and live provider tests are opt-in.

For the live test, set `CLAVIGO_TEST_OPENAI_KEY` securely and run `go test -count=1 -run '^TestOpenAI$' ./integration -live-openai`. The test approves its own model listing. It does not run inference.
