# Clavigo architecture

> **v0.5 development:** The direct broker can serve [individual machine grants](DIRECT.md#testing-machine-grants) and joint TUF signers without a vault key. Project launches, general-purpose signing and interactive API approvals still use an unlocked broker. Do not deploy this build or bind existing signing keys.

### Disposable signing tests

Schema 11 records the operator authority fingerprint at pairing. The client saves the same fingerprint in `authority.pin`. This trusts the pinned TLS endpoint at enrollment, not an independent check of the initial authority. No old pairing acquires a fingerprint automatically.

Joint generation seals a fresh seed to the executor and then to the requester. Only the joint envelope is written, in the same transaction as the resource and its audit history. The authenticated context includes the policy, public key, version and resource revision. Registration cannot convert an existing key. Losing either private key can strand that identity. An offline conversion is under test. There is no supported migration, recovery or rebinding command yet.

The direct listener for joint signers and machine grants starts without the vault key or password. It exposes neither project management nor a host review socket. Before contributing, the requester verifies the paired authority’s signed approval against the exact local bytes, public key, request, resource and deadlines. The executor checks both devices, policy, ciphertext and role counter again before releasing a signature. A captured inner envelope can be reused by an executor that bypasses these checks. This is not threshold signing.

### Delegation cutover audit

The server must be able to restart and spend an existing grant **without** the owner and **without** a key that opens the vault. The enrolled recipient keeps its private key; the server can store the signed, sealed grant. A manifest is a request, never proof of project identity. Scoped operation is not an alternative way to unlock the vault.

| Boundary | Current dependency | Required before cutover |
| --- | --- | --- |
| Startup | [`newBroker`](../internal/broker/approval.go) opens a service or binding with a vault-wide cipher. [`unlockKey`](../internal/vault/key.go) rejects raw keys. Foreground password entry still unlocks everything. | Start with no owner key or password. Confine old keys to explicit offline conversion. |
| Enrollment and approval | [Pairing](../internal/vault/pairing.go) proves machine identity. [Operator review](../internal/broker/remote_review.go) authenticates a decision, not a delegation key or secret inventory. | Independently authenticate recipient and server keys, issuer and current inventory. Require the exact signed field versions and operation. Never upgrade existing permissions into decryption rights automatically. |
| Writes and borrowing | [Remote writes](../internal/vault/remote.go) deliver values to the TLS endpoint. [Project borrowing](../internal/vault/borrow.go) decrypts fields on the server. | Encrypt at the writer; deliver sealed versions for local decryption. Keep plaintext out of the storage service, including import and rotation. |
| API calls and signing | [API spend](../internal/vault/access.go) and [managed signing](../internal/vault/sign.go) rely on local vault authority. | Require requester participation and check live identity, resource, version, expiry, revocation and budget before execution. Preserve purpose restrictions, separate signing review and seed-free recovery. Do not route managed keys through ordinary owner recovery. |
| Recovery | [Backups](../internal/vault/backup.go) remove live authority. Old keys and historical database copies remain sensitive. | Verify conversion and recovery after interruption. Never restore spent grants; reject stale state or require independent reconciliation. Retire old copies only after verification. Rewrapping the old key is not a cryptographic cutover. |

**Acceptance test:** restart the service and recipient separately with the owner offline. Exercise borrowing and brokering, including denial after expiry, revocation and exhaustion. Check that the idle service alone cannot decrypt an unused delegated field, its siblings or a replacement version. The current service fails this custody requirement. A client on the same host under the same administrator is not an independent compromise boundary.

#### Signing identity preservation

[TestConvertedTUF](../integration/conversion_test.go) exercises the [offline converter](../internal/migration/signing.go) through four [explicit update steps](RELEASES.md#signing-custody-rehearsal). This narrow case requires a stopped schema 9 source with exactly three active, requester-bound TUF keys, one version each, no ordinary credentials and no encrypted command details. The destination must be a fresh, stopped vault with separately paired requester and reviewer. The owner signs the source and destination file hashes, authority, root digest, secret IDs and versions, public identities, policies, replacement resource names and revisions, participant names and certificate fingerprints, and deadline. The [root check](../internal/migration/root.go) checks the three Ed25519 keys and their role IDs against an independently supplied trust anchor before opening the source key.

The converter takes both service locks and exclusive SQLite locks. It leaves the source in place and writes only joint envelopes in the destination transaction. Source event sequences, key IDs, public keys, original binding revisions, certificate pins and role counters are preserved. Old machines are retired; new bindings use fresh names and revisions. Each staged envelope must be opened by the requester and then checked against the public key by the executor without issuing a signature. A failed check aborts the transaction.

The test interrupts each role before commit and checks the committed database after the converter exits. It also exercises final refusal, a corrupted contribution, substituted role and replay. It removes the original disposable files before restarting the real broker and verifies a signed repository with stock go-tuf. The requester runs in a separate process over a [one-shot TLS 1.3 channel](../internal/migration/channel.go) on loopback. The converter checks the approved machine certificate. The requester checks the paired server certificate, authority pin, local root, signed plan and role order. It reconstructs the decryption context rather than accepting one from the converter. This channel uses a separate protocol, not a broker route. The owner CLI checks the pairing pin and the exact empty paired database locally, shows the plan on a terminal and requires explicit confirmation. The owner signs the plan and the paired reviewer signs that decision with its machine key. Both the converter and requester verify the two proofs. The owner process uses a separate directory and never loads the server operator file. The test drives that terminal and removes the destination key file before starting the converter. The harness controls all processes and provisions the operator file; separate processes are not separate administrators. Neither independent administration nor physical loss, storage failure or stale-database recovery is demonstrated. The original source and raw key remain sufficient for signing until retired. No deployment should rely on this test as a recovery procedure.

The earlier [crash rehearsal](../internal/vault/custody_rehearsal_test.go) uses three disposable schema 9 TUF keys, a certificate-bound requester and nonzero role counters. A child process converts the encrypted seeds in one SQLite transaction using only the two recipients’ public keys and the fixture’s old vault key. The parent checks each staged envelope against public identities pinned before conversion. Refusing the third check rolls back all three changes. Twelve process exits test recovery before and after each conversion, verification and commit. Before commit the old keys must work; after commit the test removes the old key file and requires both participants.

The [signing rehearsal](../internal/vault/custody_sign_test.go) then supplies the worker contribution to a test-only seed opener and exercises the existing signing decision, policy checks, version accounting and audit transaction for each role. Signatures must verify under the original public keys. Neither the fixture converter nor its opener is compiled into Clavigo.

A successful database commit alone cannot establish that the real endpoints hold the intended private keys. Production must verify the staged identities with both participants **before** retiring the original custody. The [requester subprocess](../internal/vault/custody_worker_test.go) generates and keeps its own private recipient key. The parent pins its certificate via a private test pipe, checks possession over mutual TLS and uses that same certificate in all three signing bindings. Only the nested contribution returns from the requester. The converter receives no recipient private keys. The parent still controls the test environment and verifies the staged keys; this is process separation, not independent hosts or a production approval protocol. The test does not cover power loss, real device loss or rollback after a new signature. Ordinary backups omit signing seeds and cannot reverse this conversion.

### Grant identity provisioning

New installations generate independent keys for owner recovery (X25519), grant issuance (Ed25519) and broker execution (X25519). The first two are random and password-wrapped together using a separate Argon2id domain and fresh salt. The envelope authenticates a fingerprint of all three public keys. A password change rewraps the same owner keys. The executor key is available to the broker; it is neither the review TLS key nor the legacy vault key.

Initialization establishes ownership. The broker does not offer remote owner registration. Independent storage and renewal of authority and inventory pins are still required before serving grants. Possession of an operator file alone is not evidence that its public keys are trusted.

Paired decisions require both a fresh operator login and a grant-issuer signature. The paired terminal fetches the password-wrapped authority only after authentication. It signs the review snapshot and selected limits locally. The broker reconstructs the snapshot under the pending-request lock and checks the signature before recording a decision. A new review changes the proof, invalidating earlier signatures. HTTP payloads are not part of this review; signing requests include the exact message digest.

This authenticates a decision, not a credential release. It does not replace the grant envelopes below. The operator file still supplies the broker's trust anchor, and the broker can still unlock the whole database.

### Experimental envelopes

For individual machine grants the host owner unlocks the selected version and seals a copy of one field with a fresh data key. The original vault ciphertext remains under the administrative key. The signed catalog covers the resource revision, recipient certificate, credential path, field, version and ciphertext digest. The owner currently builds it from the local database during issuance, not an independently maintained inventory. The client pins authority at pairing. This protects against an idle broker reading an unused credential, not an attacker controlling the host during approval.

For borrowing the server opens the outer layer and the machine decrypts locally. For brokering the order is reversed. The final participant can retain a contribution or plaintext. Time limits, budget, identity and revocation require online enforcement; signatures alone cannot protect the ledger against rollback.

#### One grant, two participants

The [execution protocol](../internal/grant/execution.go) is internal. These are message semantics, not public routes or extra commands. There is no separate broker grant. A broker identity key on its own authorizes nothing.

1. **Issue and install.** The owner checks the catalog pin including the resource revision, recipient keys and inventory. Each signed field version belongs to one policy ID. Installation checks the issuer and executor key and creates one shared budget. A repeated ID cannot replenish it.
2. **Borrow.** The client identifies a grant, exact field version and attempt. The executor checks live authority and commits the use before opening the outer layer. The client verifies the ticket against its intended operation and independently trusted issuer before opening the inner layer locally.
3. **Broker.** The requester first obtains an offer without spending a use. It verifies the grant, recipient keys, origin, method and path, then returns its contribution with the operation. The executor rechecks everything, commits the use, decrypts and sends the request through the existing HTTPS relay. Only the provider result goes back. Normal JSON content can vary within the approved operation.
4. **Account and revoke.** One immediate SQLite transaction checks current state, decrements the budget and records a unique attempt per grant. Failed audit writes roll back the debit. Lost responses do not restore uses. Revocation removes active tickets and retains the grant ID. An offer is not a reservation. The contribution itself is reusable sensitive material, not proof of freshness.

The [live resolver](../internal/vault/delegation.go) rechecks enrollment, certificate, binding, activation and the current version under the accounting lock. A debit also requires the remaining budget plus recorded uses to equal the signed limit. The [CLI test](../integration/delegation_test.go) uses a paired broker, real HTTPS upstream and independent client processes. It removes the password-protected key file during execution. Schema 12 adds the ledger; normal opens never create tables. Backup and restore remove tickets and replay state, retaining exposure events.

[Documentation](README.md) · [Trust boundaries](SECURITY.md) · [Roadmap](PLAN.md) · [Code map](#code-map)

A bakery uses the same CI provider for its online store and inventory system. A coding agent investigating a failed checkout deployment needs the store’s build logs. It doesn't need the CI token, the inventory account or permission to rerun a deployment.

The agent runs `clavigo curl https://ci.example.com/runs/42/jobs`. The URL identifies a service, but **it doesn't tell Clavigo which account to use or whether the caller is allowed to use one at all**.

This guide follows that request through the working broker. The CLI can use a local socket, [a private API gateway](#remote-api-clients) or [a direct, mutually authenticated vault connection](DIRECT.md). [Routing across multiple brokers](#where-the-local-agent-fits) is still a design proposal.

[Standalone or server](#standalone-or-server) · [Runtime](#what-runs-today) · [Approvals](#what-an-approval-means) · [Sessions](#how-a-session-gets-its-permissions) · [Request trace](#follow-one-api-call) · [Failure semantics](#why-the-broker-spends-before-dispatch) · [Recovery](#what-survives-a-restart-or-restore) · [Future deployments](#where-the-local-agent-fits)

## Standalone or server

Choose **standalone** for your own projects. Choose **server** when a service manager should control the broker’s lifetime or clients need separate identities. Both support the same Unix socket protocol and approval rules. `serve` needs explicit TLS settings to listen on the network. A separate process alone does not isolate a client.

The examples below are alternatives. Start with `clavigo` on your `PATH` and no `CLAVIGO_*` settings. They use a fictional CI service and stop before sending an upstream request.

### Standalone

Run `clavigo init` once. It creates a password-protected vault, operator identity and client `local` under `~/.clavigo`. [Importing a `.env` file and launching a trusted app](VAULT.md#replace-a-dotenv-file) require no broker. For API access, register a disposable credential and start the broker:

```bash
printf %s 'disposable-example' | clavigo resources add builds https://ci.example.com --unlock
clavigo status
```

Check that `builds` is listed. The broker runs in the background for at most 30 minutes, even if you close the terminal. [Verify access](#verify-access) from the same account, then run `clavigo lock`. Next time, run `clavigo unlock builds` rather than registering again.

### Server

**Broker terminal.** Follow [Broker settings](README.md#broker-settings) once in a fresh shell. That exercise creates a separate disposable vault, an operator and a client named `build-helper`. The operator password authenticates reviews. It **does not encrypt the server’s raw vault key**. Anyone with the database and key can bypass review.

In that same shell, register the resource, print the temporary directory path (not the token) and start the foreground process:

```bash
printf %s 'disposable-example' | clavigo resources add builds https://ci.example.com
printf 'Demo directory: %s\n' "$work"
clavigo serve builds
```

**Client terminal.** For this exercise, open a clean terminal under the same trusted account. Enter the printed directory path when prompted. The client needs only its own token file and the broker socket:

```bash
printf 'Demo directory: '
read -r work
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN_FILE="$work/build-helper"
clavigo status
```

Expect the identity `build-helper`. Explicit socket, credential, vault or operator settings disable standalone defaults, even when incomplete. A failed connection never switches to your personal vault.

**Operator terminal.** In another clean, trusted terminal, enter the same path. Leave this terminal ready for the review below.

```bash
printf 'Demo directory: '
read -r work
export CLAVIGO_OPERATOR_FILE="$work/operator.json"
```

After [verifying access](#verify-access), press Ctrl-C in the broker terminal. To restart, rerun `clavigo serve builds` there. For a managed installation, use persistent private paths and have the service manager start and stop that foreground command, not `unlock` or `lock`. Keep the vault, key, client map and operator files outside the client’s reach. [Separate the client’s mounts](WORKLOADS.md#start-a-process) before testing an untrusted workload.

### Direct vault clients

For [one vault across machines](DIRECT.md), the broker listens on a private address instead of the client socket. It terminates TLS itself. Do not share the broker private key with a gateway.

`clavigo connect HTTPS_ORIGIN` negotiates the pairing protocol (`clavigo-pair/3` via ALPN) on that port. The client verifies the broker certificate and hostname. The broker checks a new self-signed Ed25519 client leaf and TLS proof of possession. Its single URI SAN binds the independently generated X25519 recipient public key. Before displaying a code, the client must open a random HPKE challenge bound to this TLS 1.3 connection via an exporter. A challenge from another connection is invalid. The private recipient key stays in `recipient.key` on the client. This proves possession at enrollment, not workload isolation, grant issuance or owner approval of a catalog. There is no pairing v1 fallback. This connection cannot carry HTTP requests. A server-generated code selects the pending request for a local vault administrator. Approval is single-use, bound to the certificate fingerprint and valid only within the original five-minute window. Only the initiating connection can submit its bearer digest to finish. A restart loses that connection, not a completed enrollment.

The client pins the verified server leaf and checks `/status` on a new connection before saving the connection settings. All HTTP operations require an enrolled TLS certificate and the corresponding bearer or child session. The broker rechecks enrollment on each request. Only this listener serves remote vault operations. A host operator approves project disclosures; a requesting machine cannot issue grants.

### Remote API clients

To keep the provider key on the server, run an API broker there and put a private HTTPS gateway in front of its **client Unix socket**. The CLI authenticates the gateway with the system certificate trust store. The gateway can also [require a machine certificate](#enroll-a-client-at-the-gateway). The broker independently authenticates the client or session bearer. It does not interpret forwarded identity headers.

**On the broker host:** give the gateway a dedicated socket directory, separate from the vault, client tokens and operator files. Forward to an HTTP-only broker, never a socket serving signing resources. Never mount the review socket or forward a disclosure broker, OIDC listener or loopback application proxy. The gateway can read bearer tokens, API bodies and responses. Treat it as trusted infrastructure and keep request details out of logs.

Restrict the listener to the private network. Preserve methods, raw paths, `Authorization`, `Location` and `Clavigo-*` response headers. Disable caching, redirects, retries and upstream connection reuse. Allow up to 16 minutes for a pending decision. Retrying even a GET can spend another use. Test that the endpoint is unreachable from outside the private network.

**On a new client:** get the gateway origin and a client token file from the administrator, not from a checkout. Use a regular file owned by your account, mode `0600`, in a private directory. In a clean shell, substitute both values below:

```bash
clavigo connect https://broker.example.com "$HOME/.config/clavigo/build-helper"
clavigo status --json
clavigo access list --json
```

`connect` verifies the gateway certificate and authenticates the token before saving the origin and absolute file paths in `~/.clavigo/connection.toml`. It does not copy the token, store provider credentials or grant access. It refuses temporary sessions and never replaces an existing `~/.clavigo`. Future shells use that file automatically. The broker authenticates the current contents of the token file on each invocation.

For an explicitly managed process, set `CLAVIGO_BROKER` and `CLAVIGO_CLIENT_TOKEN_FILE` together instead. Explicit broker, socket, client, operator or vault settings ignore all saved defaults, even when incomplete. Setting both a broker and socket is an error. A broken saved connection, missing token or unreachable broker never selects a standalone vault.

Check `broker` and `identity` before [requesting access](#verify-access). The operator still reviews on the broker host. `clavigo curl` takes the **provider URL**, not the gateway URL. `run --session` and `shell` pass the selected gateway and a temporary token to the child. No proxy environment variables, redirects or fallback broker are used.

This connection supports API operations only. It cannot import a project, administer the vault, approve requests or deliver plaintext via `borrow` or `borrow --file`. Closing a shell does not remove a saved connection. To forget it, remove only `~/.clavigo/connection.toml` and use `rmdir ~/.clavigo` if empty. This neither deletes the token file nor revokes the token or standing grants.

### Enroll a client at the gateway

Use mutual TLS when a copied bearer alone must not open the remote interface. **The gateway must enforce this.** Protect its Unix socket from direct client access. In this example the gateway admits one enrolled device. With multiple devices, a shared list of trusted certificates does not bind each bearer to a specific device.

1. On the client, generate a fresh TLS key and client certificate. Use a private directory and an owner-only PEM file containing both the certificate and its matching private key. Keep the key on the client.
2. Give the gateway administrator only the public certificate. Verify its SHA-256 fingerprint over a separately authenticated channel. Configure the private route to require a verified client certificate and pin the enrolled leaf. Confirm that a token alone and a different certificate cannot reach the broker.
3. On a new client, supply the PEM path at setup:

```bash
clavigo connect https://broker.example.com "$HOME/.config/clavigo/build-helper" "$HOME/.config/clavigo/machine.pem"
clavigo status --json
```

For an existing saved connection, set `machine_file` in `~/.clavigo/connection.toml` to the absolute PEM path. Explicit clients set `CLAVIGO_MACHINE_FILE` alongside their broker and token settings. The CLI requires TLS 1.3 and refuses to send the bearer if the server does not request the certificate. Session children inherit the PEM path and must be able to read it. This proves possession of a software key, not hardware identity.

Renew before expiry. To revoke access, block the certificate at the gateway, terminate existing connections and revoke the client token and grants at the broker. Changing a gateway pin alone does not invalidate a broker session or stop a request already in flight.

### Verify access

In the client terminal (your ordinary shell for standalone), request one read:

```bash
clavigo access request builds --allow 'GET /runs/42/jobs'
```

While it waits, run `clavigo access review` in the operator terminal (a second trusted shell for standalone). Check the recipient, CI origin, path and one-use limit before typing `grant`. Back in the client terminal, run `clavigo access list`. Expect one remaining read. Listing it does not contact the fictional provider or spend the use.

Starting a broker grants no access. Stopping it does not revoke grants or reset budgets. [Grant deadlines keep running](#what-survives-a-restart-or-restore).

## What runs today

A developer replacing a `.env` file can use [personal project mode](VAULT.md#replace-a-dotenv-file) without starting a broker. The [CLI](../project.go) resolves the nearest manifest once. The [vault](../internal/vault/project.go) checks the selected paths, asks for a terminal decision, then rechecks secret IDs and versions in the transaction that records `disclose` events. It closes the vault before replacing the launcher with the program. An event records authorized release, not proof that the program started. Connected clients cannot select this route.

One Go binary runs as the administrator CLI, client, operator terminal or broker. SQLite runs inside the process that opens the vault. No database service or external identity provider is required.

Both setups can serve named HTTP and detached signing resources together, **or** one disclosure resource alone. The following diagram traces an HTTP operation.

![The operator, client CLI and application use distinct broker interfaces. The host administrator manages SQLite directly. The broker commits the use before sending a bearer to the registered service.](figures/broker-boundaries.svg)

| Interface | Who uses it | What it can do |
| --- | --- | --- |
| Private Unix socket, `CLAVIGO_SOCKET` | Authenticated clients | Check identity with `GET /status`. Request access, manage the current session, inspect grants, make calls or request a signature. In disclosure mode, request and collect a handoff. |
| Private direct TLS, `CLAVIGO_TLS_LISTEN` | Pairing clients or enrolled machines | Pair on a separate TLS protocol. Use mutual TLS plus bearer authentication for project, API and signing operations. |
| Optional loopback HTTP, `CLAVIGO_PROXY_LISTEN` | Applications with a client or session token | Call `/broker/…` only. No session creation, approval forms or vault administration. |
| Private review socket beside `CLAVIGO_OPERATOR_FILE` | Local operator | List pending requests, inspect one and decide. `clavigo access review [ID]` authenticates both peers with TLS 1.3. No password crosses this socket. |
| Loopback review UI, `CLAVIGO_LISTEN` | OIDC operator only | Authenticate through the identity provider and decide one request. The review link is not a bearer credential. |
| Host CLI with database and key files | The vault administrator | Manage secrets and bindings, issue shared grants, revoke access and recover the vault. These operations do not require operator approval. |

[`clavigo curl`](../internal/client/curl.go) translates a provider URL into a `/broker/` request on the client socket, directly or through the HTTPS gateway. It does not need the optional application listener. The application listener and Unix socket use the **same authorization and dispatch code**. Adding a local HTTP endpoint lets existing clients use the broker without creating another way to grant access. The listener is off by default. Local HTTP does not authenticate the server; prefer the private socket on shared hosts.

The Unix socket also carries **control operations** such as issuing a child session and submitting a proposal. Keeping these off the application listener reduces the exposed interface. It does not turn a parent token into a restricted token: a holder with socket access can still exercise its full authority. Give an application a child session when it should not be able to start one itself.

The administrator is deliberately outside the client authorization model. A user who controls the database and unlock key can read the credentials or change their destinations. Running both sides under the same unrestricted OS account is useful for evaluation, not a way to contain an untrusted agent.

## Execution model: design decisions

Standalone means **no external service required**, not unrestricted direct vault access for applications. The [local lifecycle](../lifecycle.go) separates startup, authorization and shutdown:

1. **Register.** [New API setup](../internal/vault/setup.go) commits the secret and its binding in one transaction. If a subsequent `--unlock` fails, the registration remains. Check `status` and retry `unlock`, not registration.
2. **Unlock.** The CLI passes the password through a private inherited pipe, waits for listener readiness and returns. The broker holds an exclusive kernel lock on the private directory. `unlocked.json` records resource names and a deadline, not key material. The CLI does not start a broker on a failed API call.
3. **Inspect.** Standalone `status` checks the directory lock and reads the lease. A stale file alone is insufficient. Connected `status` authenticates through the selected socket or gateway. Neither result proves the caller has access to a particular operation.
4. **Lock.** The CLI removes the lease and waits for the directory lock to be released. The broker checks the lease every 250 ms and stops after 30 minutes even if busy. [Grant deadlines keep running](README.md#check-what-is-running). A lock neither revokes a grant nor recalls a committed operation.

For protected local use, the broker should run under a separate OS identity. An unavailable broker must never trigger direct vault access, a change of identity or routing to a different broker.

All deployments should share one decision and execution path. Transport adapters authenticate peers, parse inputs and render results. The broker owns review proofs, grant selection and authorization; the vault commits spending before dispatch. Keep the current review and application interfaces separate until a replacement preserves those boundaries. See [server security](SECURITY.md#server-security-authenticate-separately-authorize-every-operation).

## What an approval means

A resource, a grant and a session answer different questions. Consider the bakery’s CI account:

| Object | Example | What it determines |
| --- | --- | --- |
| Secret | `bakery/ci`, version 3, field `value` | Which bytes authenticate upstream. A stable internal ID survives path changes. |
| Resource | `store-builds` → `https://ci.example.com` | The destination, selected secret field and delivery mode. Rebinding creates a new revision. |
| Identity | `build-helper` | Which configured client token authenticated the caller. |
| Session | Project `bakery`, expires in 30 minutes | The context in which this process can exercise permissions. |
| Access request | Read jobs and rerun builds | What the client proposes. The supplied reason is not an enforceable restriction. |
| Grant | `GET /runs/*/jobs`, 10 uses, 15 minutes | What was actually authorized, for whom and for how long. |
| Operation | `GET /runs/42/jobs` | A single attempt to use that authority. |

The secret path is for organization. The resource name is for callers. A grant ID is for administration and accounting. Changing `bakery/ci` to `providers/ci/bakery` does not require changing the application or its permissions.

### What a resource permits

| Binding | What the operator authorizes | What reaches the caller |
| --- | --- | --- |
| Fixed GET | One request to an administrator-selected URL | The successful response, not the injected header |
| Scoped API | Matching operations against a registered origin, possibly until revoked | Each successful response, subject to a fresh access check |
| Disclosure | One handoff of the selected field | Plaintext the recipient can retain and reuse |
| Detached signing | One exact message for a pinned, active Ed25519 version | A raw signature, not the private key |

These are separate bindings, not options a caller can switch between. Both HTTP types use `access request`, `clavigo curl` and the same grant table. A fixed GET adds an administrator ceiling: one exact operation, one use, original recipient only, pinned version and expiry no later than the original request deadline. A shared administrator grant cannot override it. A reporting SDK that cannot use a custom endpoint may need [disclosure](WORKLOADS.md). Choosing an environment variable or a file changes delivery, not the recipient's authority. Clavigo cannot recall a copy.

### How a proposal becomes a grant

An administrator can issue a shared **scoped** API grant directly. Otherwise a client asks for access through the client interface. The broker records the authenticated context, resource revision, current credential version, proposal and request deadline. Pending requests live in memory.

For HTTP access, `POST /access/NAME` returns a review location. The client prints a terminal command and request ID or an OIDC link on stderr, then waits on `POST /decision/ID`. The local terminal uses `GET /review` on the **operator socket**, not the client socket. Listing returns summaries without issuing proofs. The selection refers to a stable ID, never a row number in a changing queue.

Opening a request after authentication issues a [short-lived proof](SECURITY.md#review-deadlines) for that ID, replacing any previous proof. Terminal and OIDC decisions go through [the same checks](../internal/broker/decision.go). The operator can remove scoped rules and reduce limits, not supply new rules. Fixed GETs offer only approval or denial. Disclosure uses `POST /disclosures/NAME`, a distinct `disclose` decision and `POST /collect/ID`, not an HTTP grant.

At approval, Clavigo checks the binding and reviewed secret version again. If the credential changed during review, the client must ask again. A scoped grant starts its own clock at approval. For example, a **five-minute pending request** can have a **two-minute decision window** and result in a **thirty-minute grant**. A session grant cannot outlive its session. A fixed GET or disclosure must also be used before the original request expires.

For [detached signing](VAULT.md#sign-a-test-receipt-without-sharing-the-key), `POST /sign/NAME/PUBLIC` supplies the expected raw public key in hex and the message in the body. The broker keeps a copy in the pending request. Only the authenticated operator terminal can approve it. `POST /signature/ID` takes no replacement bytes. The same recipient can collect once, before the review deadline. [The vault](../internal/vault/sign.go) checks the resource revision, key, recipient and deadline again, signs the original bytes and commits the audit before returning the signature. A restart loses the request and its approval. No standing API grant or plaintext handoff is involved.

An unmatched API call returns a refusal rather than generating a review prompt. This keeps a retrying application from repeatedly asking the operator for access. General automatic approval policies and configurable resource ceilings are [planned](PLAN.md), not implicit in a resource registration.

## How a session gets its permissions

For socket and gateway clients the broker maps an authenticated client token to a name. The operator may assign that name a machine, workload, eligible projects and resource denials through `CLAVIGO_CONTEXTS`. These are assertions about the token holder, **not proof of physical location, hardware or executable identity**.

`clavigo shell` and `clavigo run --session` use the same launcher. Both can select an explicit project or discover one from the nearest mapped ancestor of the resolved working directory. `CLAVIGO_PROJECTS` is a launcher preference. The broker checks membership independently. Moving to another folder after launch cannot change the active project, and the repository cannot grant itself access.

The launcher passes the child a fresh session token and the same socket or gateway instead of the parent’s `CLAVIGO_*` settings. The vault stores a digest of the random token, the session context and a fingerprint of the issuing client configuration. On each call the broker checks the session against its current configuration. A session token cannot start another session.

### Inheritance is a lookup, not a copy

Suppose `dev-box` has `GET /status`, project `bakery` has `GET /runs/*/jobs`, and the operator gives the current session one use of `GET /diagnostics/42`.

- A different project on `dev-box` can check service health but cannot inherit the bakery's build access.
- An isolated session starts with none of these grants, including global ones. It can ask for its own access.
- Ending the original session removes its diagnostic grant. The machine and project grants belong to their respective subjects and remain available elsewhere.
- Revoking the bakery grant affects the next operation in an already running session. An independent matching grant could still authorize it.

Directly paired machines and their sessions never inherit these administrator grants, including `global`. They use personal API approvals bound to the non-reassignable enrollment or a specific session.

On the socket or gateway, a personal approval outside a session is bound to the original client name **and token**. An administrator grant to `identity:build-helper` matches the configured **name**, including a replacement token. Revoke name-based grants before reassigning an identity. A shared grant's finite budget is shared across all eligible callers.

A compound subject such as `project:bakery,machine:dev-box` requires both conditions. Separate grants are alternatives: adding a narrower grant never shrinks an existing broad grant. Resource denials take precedence. Clavigo never combines the method from one grant with a path or condition from another.

See [Sessions and inherited access](SESSIONS.md) for executable examples and the limits of process isolation.

## Follow one API call

The [HTTP adapter](../internal/broker/call.go) checks the raw target, bounds the input and translates the result to headers, status and a response stream. It passes the authenticated context and a structured operation to [the broker](../internal/broker/api.go), never a caller-selected upstream URL. The broker validates method, path and payload even for [in-process calls](../internal/broker/api_test.go). It reports a committed use separately from an upstream response: a network failure can leave the first true and the second absent.

The bakery and inventory projects each have a separate credential for `ci.example.com`. Both bindings are served by the same broker. `clavigo curl` sends `GET /broker/ci.example.com/runs/42/jobs` over the private socket. A script using the optional loopback listener sends the same method and route:

```http
GET /broker/ci.example.com/runs/42/jobs HTTP/1.1
Host: 127.0.0.1:8788
Authorization: Bearer <Clavigo session token>
```

1. **Authenticate the caller.** Reject missing, duplicate or invalid bearer credentials. A session must still be active and have a matching parent configuration.
2. **Resolve a route, not a destination URL.** At startup the broker builds a table from the administrator's selected bindings. `ci.example.com` looks up candidates; it never tells the broker what host to dial. An alias such as `store-builds` selects only that registered binding. Remove denied resources.
3. **Validate the operation.** Check the raw request target before router normalization. Reject encoded paths, traversal, query strings and unsupported methods. Read and validate any permitted JSON body before spending a use. A matching POST rule authorizes any valid JSON payload within the size limit, not a reviewed body.
4. **Select authority in SQLite.** Recheck session validity in the transaction. For each candidate, check revision, version, recipient, expiry, budget, method and path. One grant must cover the entire operation.
5. **Charge and commit.** Once exactly one binding matches, decrypt the version, select the field, decrement a finite budget and record the use. Return the field to the relay only if the transaction commits.
6. **Dispatch over HTTPS.** Construct a fresh request from the pinned origin and validated path. Set the upstream bearer and, for requests with a body, the JSON content type. Do not copy client credentials, cookies or arbitrary headers. Do not follow redirects. Return successful response bodies, not upstream cookies or error bodies.

### Two grants are different from two credentials

If several grants match **one binding**, Clavigo charges one: session grants first, then personal approvals, then administrator grants. Within a tier, the earliest expiry comes first, with permanent grants last. This is a spending order, not a restriction on broader grants.

If **two bindings** match, the question is which upstream account to use. The broker cannot infer intent from a grant’s expiry or remaining budget.

| Eligible bindings for the requested operation | Result |
| --- | --- |
| No registered route | `404`; nothing is dialed |
| Registered route, no eligible binding | `403`; no approval prompt |
| Only `store-builds` | Use the store credential and charge one matching grant |
| Both `store-builds` and `stock-builds` | `409`; neither key is decrypted and neither budget is charged |

If a job must always use the store account, configure `/broker/store-builds` as its base path. A host route can resolve differently after a grant expires or is revoked. An alias cannot silently switch to the other binding.

The [application proxy test](../integration/proxy_test.go) exercises this distinction with two local TLS services. It also alternates terminal and application requests against one three-use grant. The vault records three `use` events with the same actor and grant ID. Both interfaces reject the next call. See [API access](ACCESS.md) for the exact path grammar, limits and setup.

## Why the broker spends before dispatch

![A pending request lives in memory. An approved one-shot grant survives a restart. SQLite commits the use before Clavigo contacts the provider.](figures/grant-lifecycle.svg)

The vault uses SQLite with immediate write transactions. If two brokers sharing a vault race for the last use, one writer checks and charges it first. The next writer sees the committed state. No transaction stays open while a human reviews a form or a provider responds.

SQLite puts credential versions and consumption records in the same failure domain. The trade-off is that writers serialize, even for unrelated resources. Clavigo keeps network I/O out of that critical section. Sharing a local database between broker processes is not a distributed grant store or a high-availability design.

For fixed and scoped HTTP calls the [adapter](../internal/broker/call.go) sets `Clavigo-Use: committed` when the vault transaction succeeded. It adds `Clavigo-Upstream: response` only when the relay received an upstream response. These are broker-generated headers, not headers copied from either peer. They let the CLI distinguish a local refusal, a dispatch failure and a provider error. If the connection drops before headers arrive the caller cannot infer accounting.

The diagram shows an HTTP grant with one use. Both fixed and scoped HTTP calls decrement a finite budget. A disclosure instead deletes a separate single-use handoff record. An unlimited grant still produces a `use` event. A request rejected before authorization costs nothing; a provider failure after commit costs a use.

### If the connection drops

Two failures look identical to a caller waiting for a model list:

- **Before commit:** an uncommitted spend rolls back. The original client can check `clavigo access list` and use an unspent fixed GET through the normal HTTP route. Pending reviews do not survive restart.
- **After commit:** the provider may have completed the operation, or the broker may have stopped before sending a byte. A `spend` or `use` event proves authorization was consumed, not that the provider acted.

A one-shot grant permits **at most one dispatch**, not guaranteed delivery. The broker does not cache the response. Repeating a scoped POST is a new operation that could duplicate an earlier side effect. A request budget does not provide application-level idempotency.

Revocation has the same boundary. If the use commits first, revocation cannot recall it, even if the network write is still pending. Current revocation and expiry block new uses; they do not stop a running process or cancel in-flight calls.

## What survives a restart or restore

The [vault](VAULT.md) encrypts each version’s values with AES-256-GCM. Authenticated data includes the stable secret ID and version, so moving a path does not require rewriting ciphertext. Every new vault’s [protected key file](../internal/vault/key.go) holds a random 256-bit vault key encrypted with AES-256-GCM. Argon2id derives the wrapping key from the master password using 64 MiB, three passes, four lanes and a version label plus 16 random salt bytes. The header is authenticated. The operator signing key uses an independent salt and label; only its certificate is stored. `passwd` changes the wrapper and operator, not the vault key. Running brokers hold a shared database file lock that blocks owner credential changes. Paths, field names, resource bindings, grant rules and audit metadata remain readable in the live database.

| Change | Effect on authority |
| --- | --- |
| Ordinary restart or standalone lock and unlock | Pending requests disappear. Vault grants, consumed budgets and unexpired sessions persist, subject to current configuration. |
| Move a secret | Its ID and bindings remain unchanged. |
| Rotate or roll back | Both append a version. Pinned grants stop matching. Only API grants explicitly approved to follow replacements continue. |
| Unbind and recreate a name | The new revision cannot use the old grants. Restart the broker to serve the new binding. |
| Restore an encrypted snapshot | No grants or sessions return. Serving stays disabled until explicit administrator review and activation. |

Clavigo cannot tell whether two opaque bearer tokens represent the same account. Following rotation delegates that judgment to whoever writes future versions, including rollbacks. Change accounts by replacing the binding instead.

Initialization creates the [current schema](../internal/storage/current.sql) directly. Only [update.go](../update.go) imports the [offline migration package](../internal/migration/update.go), which owns every historical schema and upgrade step. The [dependency test](../migration_boundary_test.go) checks this boundary across platforms. Both paths use the same file, locking and database primitives. This is code separation within one executable, not process isolation.

An [explicit update](RELEASES.md#update-policy) takes the exclusive service lock and a SQLite exclusive lock before changing the database. It checks the resulting layout against fresh initialization and records the upgrade in the same transaction. Opening or restoring a vault does not install tables or migrate data.

Recovery deliberately differs from restart. A backup can contain a disclosure binding removed yesterday. Even without its old grants, activating it would allow **new** requests for that disclosure. Review the destinations and delivery modes before activation. Copying an old live database bypasses the [recovery procedure](VAULT.md#recover-without-reviving-access) and can resurrect consumed authority.

## Where the local agent fits

**Design direction, not implemented.** The current application listener belongs to the broker. A future local agent would let an application keep the same interface when the broker holding a production credential moves to a separately administered host.

![Planned hybrid deployment: a workstation agent routes development calls to a local broker and production calls over authenticated TLS to an independently managed broker. Each broker authorizes and injects its own credential.](figures/hybrid-brokering.svg)

| Deployment | Where the key lives | Who must be trusted |
| --- | --- | --- |
| Standalone | A local vault. The agent and broker could share a process. | The workstation administrator controls the vault. |
| Remote | Only the remote broker holds the provider credential for brokered calls. | The remote administrator controls binding and authorization. The workstation still sees requests and responses. |
| Hybrid | Development and production bindings belong to different brokers. | Each broker controls its own resources. Route selection must preserve that separation. |

The **agent** would discover context, configure applications, select a broker and manage short-lived connections. The **broker** must independently authenticate the caller, verify delegation, enforce scope, account for use and inject the upstream credential. A statement from the agent that an operation was approved is not sufficient.

Three design constraints follow:

- **Machine authentication is not human approval.** Mutual TLS can identify an enrolled peer. It does not establish who is at the keyboard or which program is running. Sensitive elevation may require fresh human confirmation on a separately trusted device.
- **A remote outage is not permission to fall back.** If the production broker is unavailable, the agent must fail the call. A same-named local resource is not a substitute. Routes spanning administrative domains need explicit ownership.
- **A compromised workstation can still exercise its grants.** It can copy session tokens, alter requests and read responses. Remote brokering limits exposure of the provider key; it does not make the endpoint trustworthy. Explicit disclosure would cross that boundary by design.

Application profiles should configure supported base URLs and token variables. A conventional HTTPS forward proxy cannot inject a header inside an encrypted tunnel. The current design uses an explicit application endpoint, not transparent TLS interception.

### Future protocol connectors

Share identities, context, review, grant accounting and audit semantics. Keep enforcement specific to the protocol. An HTTP broker can check a method and path before dispatch. An SSH broker would need to verify a pinned host key, constrain the account and own the connection so it could terminate a shell. A shell does not become read-only because forwarding is disabled.

The same distinction applies to containers and Kubernetes: a label can describe a workload, but it cannot prove its identity. A connector must reject limits it cannot enforce. The [roadmap](PLAN.md) defers a common connector interface until another protocol demonstrates which behavior is actually shared.

## Code map

Start with [CLI dispatch](../main.go). The following are the shortest audit paths through the implementation:

| Question | Implementation | Boundary test |
| --- | --- | --- |
| What does local setup create? | [Defaults](../standalone.go), [API registration](../internal/vault/setup.go), [broker lifetime](../lifecycle.go) | [Standalone flow](../integration/standalone_test.go), [expiry and socket recovery](../lifecycle_test.go) |
| Which listener accepts which operation? | [Server](../internal/broker/server.go), [client routes](../internal/broker/approval.go) | [Application proxy](../integration/proxy_test.go) |
| Who can approve a proposal? | [Review and decision](../internal/broker/decision.go), [HTTP adapter](../internal/broker/operator.go), [Local identities](../internal/broker/local.go), [Terminal](../internal/broker/terminal.go), [OIDC](../internal/broker/oidc.go) | [Terminal](../internal/broker/terminal_test.go), [mutual TLS](../internal/broker/local_test.go), [OIDC](../integration/oidc_test.go) |
| Can a child switch projects or keep revoked access? | [Launcher](../internal/client/session.go), [broker context](../internal/broker/session.go), [session records](../internal/vault/sessions.go) | [Session access](../integration/session_test.go) |
| Which grant and credential are selected? | [Subject matching](../internal/scope/context.go), [HTTP rules](../internal/scope/http.go), [routing](../internal/broker/api.go), [accounting](../internal/vault/access.go) | [Scoped API](../integration/access_test.go) |
| What leaves the broker? | [Disclosure spend](../internal/vault/binding.go), [HTTPS relay](../internal/relay/https.go), [workload handoff](../internal/client/workload.go) | [Lost response](../integration/integration_test.go), [Linux delivery](../integration/workload_linux_test.go) |
| What survives recovery? | [Current schema](../internal/storage/current.sql), [vault](../internal/vault/vault.go), [versions](../internal/vault/secrets.go), [backup](../internal/vault/backup.go) | [Vault lifecycle](../integration/vault_test.go) |

The [integration suite](../integration) builds the binary and observes real clients, brokers and local services. Go package boundaries make the dependencies easier to inspect; OS accounts, process isolation and independent administration determine who can bypass them.
