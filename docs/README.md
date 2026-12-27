# Clavigo documentation

[Project overview](../README.md) · [Security boundaries](SECURITY.md) · [Architecture](ARCHITECTURE.md) · [Code map](ARCHITECTURE.md#code-map) · [Roadmap](PLAN.md) · [Contributing](../.github/CONTRIBUTING.md)

| I want to… | Start here |
| --- | --- |
| Use one vault from two machines | [Pair a machine, rotate and borrow](DIRECT.md) |
| See what changed or upgrade a vault | [Changelog](CHANGELOG.md) · [Release policy and offline upgrades](RELEASES.md) |
| Trace a disclosure, denial or grant use | [Review access history](VAULT.md#review-access-history) · [Investigate a suspicious launch](VAULT.md#investigate-a-suspicious-launch) |
| Replace a `.env` file and launch an existing application | [Import, project mappings and profiles](VAULT.md#replace-a-dotenv-file) |
| Share one credential across existing projects | [Consolidate existing projects](VAULT.md#consolidate-existing-projects) |
| List secrets or check older versions | [Inspect vault metadata](VAULT.md#check-what-is-in-the-vault) |
| Manage Ed25519 key versions | [Host-only key management](VAULT.md#managed-ed25519-keys) |
| Sign a test receipt and verify it offline | [Review one detached signature](VAULT.md#sign-a-test-receipt-without-sharing-the-key) |
| Verify a public TUF fixture | [Offline interoperability test](RELEASES.md#check-a-public-tuf-fixture) |
| Rotate an application credential | [Store and rotate](VAULT.md#store-and-rotate) |
| Back up the vault or recover it on another host | [Backup and recovery](VAULT.md#recover-without-reviving-access) |
| Choose a standalone or managed broker | [Setup, client access and shutdown](ARCHITECTURE.md#standalone-or-server) |
| Start, inspect or lock the local broker | [Standalone setup](#standalone-setup) · [Check what is running](#check-what-is-running) |
| Connect a CLI to a broker on another machine | [Direct pairing](DIRECT.md#connect-directly) · [API-only HTTPS gateway](ARCHITECTURE.md#remote-api-clients) |
| Review a pending request | [Terminal and OIDC review](#operator-authentication) |
| Use Clavigo as an agent or recover from a failed call | [Agent guide](AGENT-GUIDE.md) · `clavigo help agents` |
| See an approval without a provider account | [Try it locally](#try-it-locally) |
| Make one fixed request with a disposable key | [Approve a model listing](#approve-a-model-listing) |
| Call a registered API from the terminal | [clavigo curl](ACCESS.md#call-an-api-from-the-terminal) |
| Run a report that uses two APIs | [Application proxy](ACCESS.md#connect-an-ordinary-http-client) |
| Approve operations for a limited time or until revoked | [Scoped API access](ACCESS.md) |
| Share permissions across machines, projects or sessions | [Sessions and inherited access](SESSIONS.md) |
| Understand why a request used a particular account | [Follow one API call](ARCHITECTURE.md#follow-one-api-call) |
| Assess what the vault protects and what it exposes | [Confidentiality and cryptography review](CONFIDENTIALITY.md) |
| Compare standalone with planned remote and hybrid deployments | [Where the local agent fits](ARCHITECTURE.md#where-the-local-agent-fits) |
| Supply a credential to a process or container | [Workload delivery](WORKLOADS.md) |

## Try it locally

Use Linux or macOS with Go 1.26.12 or later and Bash. `clavigo curl` is built in. The full integration suite also uses system curl to test an independent client. Run from the repository root in a fresh shell. These examples use the same OS account for the broker and client. That is convenient for evaluation, **not isolation from an untrusted process**. Use only disposable values.

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
```

### Standalone setup

```bash
clavigo init
```

Choose and confirm a strong, unique master passphrase (12–1024 bytes). `clavigo init` creates a private `~/.clavigo` directory with a vault, password-protected key file, local operator and random client token for `local`. It refuses to overwrite an existing setup.

Use the same password for vault administration, broker startup and terminal approval. The running broker does not prompt on each API call. **Recovery requires both the password and `vault.key`.** Store the key separately from [backups](VAULT.md#recover-without-reviving-access).

**For an existing application**, [import its `.env` file](VAULT.md#replace-a-dotenv-file). If multiple projects use the same credential, [share a vault path](VAULT.md#consolidate-existing-projects). Neither workflow requires starting the broker.

**For an agent that only needs an API response**, continue below to try scoped access. To keep the agent away from the vault, use [explicit broker settings](#broker-settings) and separate OS permissions.

### Check what is running

`clavigo status` shows the configured vault path and whether the standalone broker is running. A locked broker is normal when you only use `clavigo secrets` or `clavigo run -- COMMAND`. Status does not open the vault or verify the password. While the broker is unlocked, status also shows the served resources and deadline. `clavigo status --json` is for automation. Inside a session, after [`clavigo connect`](ARCHITECTURE.md#remote-api-clients) or with explicit client settings, status contacts that broker and shows the authenticated identity and context instead. A connection failure never switches to local administration.

After registration, `clavigo unlock` lists resources. Enter their numbers separated by commas, or press Enter to cancel. To skip the picker, use `clavigo unlock NAME [NAME ...]`. Serve HTTP and signing resources together, or **one disclosure resource alone**.

The background broker runs for up to 30 minutes. Use does not reset the clock. Run `clavigo lock` before leaving or changing the resource list. Closing the terminal is **not** a lock. Locking stops only this broker, not other installations or direct administration. It does not revoke grants, expire sessions or undo dispatches.

![A ten-minute lock interrupts access, but a grant can still be used after unlock until its original deadline.](figures/standalone-lifetime.svg)

### Review a scope without calling an upstream

Register a fictional CI service and a dummy key. Neither registration nor review contacts the service.

```bash
printf %s 'disposable-example' | clavigo server resources add builds https://ci.example.com --unlock
clavigo status
```

This creates the `builds` secret and API and starts the standalone broker. It grants no access. For other ways to register an API, see [origin setup](ACCESS.md#register-the-origin-once).

In the same terminal, try `clavigo curl https://ci.example.com/runs`. In a fresh vault the broker returns `403` and suggests a one-operation request.

### Request and narrow access

**Requester terminal.** For this investigation, propose a wider scope than the suggested read:

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

**Operator terminal.** Leave the request waiting. In a second trusted terminal on the broker host, run `./clavigo access review` from the repository. Enter your master password. If several requests are pending, select the matching one. Check the recipient, destination and credential version.

| Prompt | Answer | Effect |
| --- | --- | --- |
| Rule numbers | `1,2` | Keep both reads and omit reruns |
| Duration | `15m` | Halve the requested lifetime |
| Total calls | `10` | Share ten calls across both reads |
| Follow future credentials? | `n` | Pin this version |
| Decision | `grant` | Issue only the permissions in the summary |

**Requester terminal.** Read the receipt, then check current access:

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
clavigo server resources add --get openai-models providers/openai/dev value https://api.openai.com/v1/models
clavigo unlock openai-models
```

In the same terminal, request one use:

```bash
clavigo access request openai-models --allow 'GET /v1/models' \
  --reason 'Check which models the project can use'
```

Run `./clavigo access review` in your second terminal. Check the authenticated client (`local`), the exact GET destination, the field `value` and the credential version. The reason is unverified. If asked to `disclose`, deny the request: that would hand the client the key itself.

For this fixed GET, type `deny` to stop or `approve` to issue a one-use grant. After approval, make the call in the requester terminal:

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
export CLAVIGO_CLIENT_TOKEN_FILE="$work/build-helper"
(umask 077; openssl rand -hex 32 > "$CLAVIGO_CLIENT_TOKEN_FILE")
export CLAVIGO_CLIENTS="{\"build-helper\":\"$(cat "$CLAVIGO_CLIENT_TOKEN_FILE")\"}"
clavigo server init --operator "$CLAVIGO_OPERATOR_FILE"
clavigo server init
```

Keep this shell open. [Start the server and connect a client](ARCHITECTURE.md#server) or continue with the resource in your chosen guide. Never share the entire `$work` directory: it also holds the database and operator identity.

## Operator authentication

Use standalone defaults or the broker’s `CLAVIGO_OPERATOR_FILE` in a private directory outside workload mounts. Each `clavigo access review` authenticates over the adjacent owner-only socket and asks for the operator password. Never give it to the requester or enter it on a web page.

Select a pending request, or use `clavigo access review ID` directly. Check the client, credential, destination and operation. Nothing is approved by default.

| Request | Positive decision in the terminal |
| --- | --- |
| Administrator-fixed GET | `approve` for one exact call |
| Scoped API | `grant` for the displayed rules and limits |
| Plaintext handoff | `disclose` only if the recipient may keep the value |
| [Detached test signature](VAULT.md#sign-a-test-receipt-without-sharing-the-key) | Terminal only: check the recipient and public key, supply an independently reviewed file and type `sign` only after a match. Approval and collection share a one-minute window. |

Type `deny` to reject. Closing a review without deciding is not a denial.

Pending requests expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). [Open reviews expire sooner](SECURITY.md#review-deadlines). Reopen the request if it is still pending. Replacing an explicit operator file while the broker is stopped replaces both review identities, not the vault key or password.

Only OpenID Connect enables the browser listener, default `127.0.0.1:8787` (`CLAVIGO_LISTEN`). For this explicit deployment, unset `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

![OIDC review for a fixed GET: recipient, credential version, destination and the requester’s unverified reason.](figures/approval.png)

## Verify the build

[Run the offline checks](../.github/CONTRIBUTING.md#run-the-checks). The [integration suite](../integration) builds the CLI and runs real local services. [Podman](WORKLOADS.md#start-a-process) and live provider tests are opt-in.

For the live test, set `CLAVIGO_TEST_OPENAI_KEY` securely and run `go test -count=1 -run '^TestOpenAI$' ./integration -live-openai`. The test approves its own model listing. It does not run inference.
