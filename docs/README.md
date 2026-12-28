# Clavigo v0.4 development guide

[Project](../README.md) · [Changes](CHANGELOG.md) · [Upgrades](RELEASES.md) · [Security](SECURITY.md) · [Roadmap](PLAN.md)

**Source builds only.** Use disposable credentials. These commands describe this checkout, not the original alpha tag. If you have an existing installation, start with `clavigo status` and [check compatibility](RELEASES.md#upgrade-a-vault). Do not initialize a second vault to fix a connection problem.

## Choose a task

| Goal | Start here |
| --- | --- |
| Find scattered credentials, duplicates and stale references | [Scan and consolidate](VAULT.md#consolidate-existing-projects) |
| Replace a `.env` file without changing the app | [Import, profiles and cleanup](VAULT.md#replace-a-dotenv-file) |
| Update a shared key once or undo a mistake | [Versions](VAULT.md#check-what-is-in-the-vault) · [Rotation](VAULT.md#store-and-rotate) |
| Connect another computer | [Pair and grant access](DIRECT.md) |
| Give an agent a result without giving it a key | [Scoped HTTP requests](ACCESS.md) · [Agent guide](AGENT-GUIDE.md) |
| Run software with narrower permissions | [Sessions](SESSIONS.md) · [HTTP clients](ACCESS.md#connect-an-ordinary-http-client) |
| Give a process or container the actual value | [Environment and file delivery](WORKLOADS.md) |
| Sign a file, verify it or manage keys | [Managed keys](VAULT.md#managed-ed25519-keys) · [Restricted signing](VAULT.md#restrict-a-disposable-key-to-one-tuf-role) |
| Check what an application might have received | [Exposure history](VAULT.md#investigate-a-suspicious-launch) |
| Change a password or recover after a failure | [Password changes](VAULT.md#change-the-password) · [Restore safely](VAULT.md#recover-without-reviving-access) |
| Run a permanent broker | [Deployment choices](ARCHITECTURE.md#standalone-or-server) · [Unattended unlocking](VAULT.md#unattended-unlocking) |
| Evaluate the design | [Architecture](ARCHITECTURE.md) · [Confidentiality](CONFIDENTIALITY.md) · [Tests](#verify-the-build) |

## Try it locally

From the repository root on Linux or macOS with Go 1.27.5 or later:

```sh
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
clavigo --version
```

You can run `clavigo scan DIRECTORY` before setup. It walks only the chosen tree; it does not open a vault. Pick **one** setup per account:

- Create a vault with `clavigo init` as described below.
- To use someone else’s vault, [connect to it](DIRECT.md) instead. Pairing grants no access by itself.

### Standalone setup

Run `clavigo init` in a clean shell. Choose a unique password of 12–1024 bytes. It protects the vault key and derives a separate operator identity. Store the protected `~/.clavigo/vault.key` separately from [encrypted backups](VAULT.md#recover-without-reviving-access). You need both the key file and its password.

Try a trusted application with a disposable value:

```sh
work=$(mktemp -d)
cd "$work"
printf '%s\n' 'SHIPPING_TOKEN=disposable-example' > .env
clavigo scan .
clavigo import bakery/store .env --preview
clavigo import bakery/store .env
clavigo secrets list bakery
mv .env .env.saved
unset SHIPPING_TOKEN
clavigo run -- sh -c 'test -n "$SHIPPING_TOKEN" && echo received'
```

Check the command and mapping before typing `disclose`. Expect `received`. The app **borrows** plaintext. Its children can inherit it. `clavigo.toml` contains references, not permission. Your import prefix can be any valid vault path. No server is needed.

### Check what is running

`clavigo status` reports the location and broker state without opening your secrets. A locked broker is normal. After `connect`, it checks the saved endpoint and identity instead. A failed connection never selects another vault.

For **brokering**, the application asks Clavigo to perform a permitted operation. The upstream credential stays with the broker. `clavigo unlock` lets you pick resources; `clavigo unlock builds` selects one directly. Serve API and signing resources together, or a single plaintext resource alone. `clavigo lock` stops this local broker. It does not revoke grants or recall plaintext.

![A ten-minute lock interrupts access, but a grant can still be used after unlock until its original deadline.](figures/standalone-lifetime.svg)

### Review a scope without calling an upstream

Use a new standalone vault and two terminals on the same trusted account. This demonstrates review, **not isolation**. Both terminals need `clavigo` on `PATH`. The following example makes no successful upstream calls.

**Requester terminal:**

```sh
printf %s 'disposable-example' | clavigo resources add builds https://ci.example.com --unlock
clavigo status
clavigo curl https://ci.example.com/runs
```

The short registration creates the secret and its HTTPS binding, then serves it for up to 30 minutes. It grants nothing. Expect `403` on the read. Next time, use `clavigo unlock builds` instead of registering again.

### Request and narrow access

**Requester terminal:**

```sh
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

**Operator terminal:** run `clavigo access review`. Enter the password, select the request and verify the requester, account and origin. Keep rules `1,2`, enter `15m` and `10`, answer `n` to following future versions and confirm `grant` only after checking the summary.

**Requester terminal:**

```sh
clavigo curl https://ci.example.com/runs/42/rerun --json '{}'
clavigo access list
clavigo lock
```

Expect another `403` and ten remaining calls: the write was never authorized. Expiration ends permission, not the provider credential. A dispatched request can spend a use even if the response is lost. [Investigate before retrying](ARCHITECTURE.md#if-the-connection-drops).

## Broker settings

For an explicitly managed **Unix socket** broker, start in a fresh shell. This disposable setup uses Bash and OpenSSL. Run it instead of standalone setup, not as a second step. It deliberately enables unattended startup. Skip the two `service.key` lines for password-protected foreground use.

```bash
umask 077
work=$(mktemp -d)
keys=$(mktemp -d)
export CLAVIGO_VAULT="$work/vault.db"
export CLAVIGO_KEY_FILE="$keys/vault.key"
export CLAVIGO_OPERATOR_FILE="$work/operator.json"
clavigo init
clavigo vault unattended enable "$keys/service.key"
export CLAVIGO_KEY_FILE="$keys/service.key"
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN_FILE="$work/build-helper"
openssl rand -hex 32 > "$CLAVIGO_CLIENT_TOKEN_FILE"
export CLAVIGO_CLIENTS="{\"build-helper\":\"$(cat "$CLAVIGO_CLIENT_TOKEN_FILE")\"}"
```

Keep this terminal open for [starting the broker](ARCHITECTURE.md#server). Only the service needs the raw key. Never share `$keys` or `$work` with an application. In a real deployment, keep protected owner files separate from the service and use persistent paths. For remote machines use [direct TLS](DIRECT.md), not these Unix client settings.

## Operator authentication

`clavigo access review [ID]` checks one request. On the host, use standalone defaults or the broker’s `CLAVIGO_OPERATOR_FILE`. From another machine, use a [paired operator terminal](DIRECT.md#review-from-a-paired-terminal). The password stays on the reviewing machine. Never enter it in an agent’s terminal or a web page.

| Request | What to verify | Confirm |
| --- | --- | --- |
| Fixed GET | Account and exact URL | `approve` |
| Scoped API | Recipient, rules, lifetime and total calls | `grant` |
| Plaintext | The recipient may keep the value | `disclose` |
| Signature | Trusted public key and independently reviewed file | `sign` |

Type `deny` to reject. Closing a review is not a denial. Pending requests normally expire in five minutes; [open reviews expire sooner](SECURITY.md#review-deadlines). Reopening invalidates the previous review. Direct TUF signing requires a different paired operator machine.

For browser review of API operations, explicitly configure OIDC instead of the terminal listener. Unset `CLAVIGO_OPERATOR_FILE` for that service and set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID`, `CLAVIGO_OIDC_SUBJECT` and, for confidential clients, `CLAVIGO_OIDC_CLIENT_SECRET`. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Keep `CLAVIGO_LISTEN` on loopback. Failed discovery never enables another authentication method. Signing requires terminal review.

![A fixed GET in the OIDC reviewer shows the recipient, version, destination and unverified reason.](figures/approval.png)

## Verify the build

Follow the [contributor checks](../.github/CONTRIBUTING.md#run-the-checks). On Linux with rootless Podman and `docker.io/nginxinc/nginx-unprivileged:stable-alpine` already present, run `sh integration/container.sh` for the network-isolated CLI suite and `sh integration/recovery.sh` for destructive recovery in disposable containers. Neither uses your vault. Automated terminal input is not human usability evidence.
