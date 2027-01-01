# Security

## Report a vulnerability

If available, use [GitHub’s private vulnerability report form](https://github.com/Brandl/clavigo/security/advisories/new). Otherwise, ask for a private reporting channel without posting details publicly. Don’t open a public issue or pull request with a vulnerability or reproduction.

Include the Clavigo version or commit, operating system, expected access boundary, observed behavior and steps using disposable credentials. Never attach credentials, vaults, key files, backups or unredacted logs. If a real credential was exposed, revoke it at the provider first.

During alpha, fixes target `main`. There are no maintained older release branches.

## Trust boundaries

[Confidentiality and cryptography review](CONFIDENTIALITY.md) · [Open release gates](CONFIDENTIALITY.md#findings-and-release-gates)

[Documentation](README.md) · [Architecture](ARCHITECTURE.md) · [Vault recovery](VAULT.md#recover-without-reviving-access)

Assume a compromised client can exercise all its effective permissions and copy every response. **A machine label is not proof of the machine.** On the client socket it is an assignment to a bearer token. [Direct pairing](DIRECT.md) instead proves possession of a software key. A process that can copy the machine PEM and bearer can impersonate the machine.

![A client holding a project key can list models and run paid inference if the key permits both. A client with a grant for the model list can only run the registered GET.](figures/scope-of-access.svg)

| Trusted party | What it can do |
| --- | --- |
| Broker administrator | Read process memory, replace the binary or alter local audit records. Run the broker outside the requesting agent’s administrative control. |
| Identity provider (OIDC only) | Assert who signed in. The broker accepts the configured subject for its served resources, not a separate operator per resource. |
| Resource administrator | Choose where credentials go. Binding a credential to a new destination requires authority over that credential, not just permission to use it. |
| Upstream service | Receive the credential and potentially echo it. Never register request inspectors or arbitrary relay endpoints. |

## Protect the operator account

`clavigo init` protects the vault key with a master password and derives an independent Ed25519 operator identity with Argon2id. Copying the files permits offline password guessing, so use a strong unique passphrase. The password does not protect a running broker from its administrator. An attacker controlling the account can replace the operator file, alter bindings or capture the password at the next unlock. Do not mount `~/.clavigo` into an agent or copy it to a backup service. Use explicit paths, independent administration and separate OS access for untrusted clients. A project shell changes broker permissions, not filesystem access.

Enter the master password only into a trusted local Clavigo terminal, never a browser. `clavigo access review [ID]` derives the operator key locally for one invocation. A separate Unix socket requires mutually authenticated TLS 1.3. Protect `operator.json`: it contains the broker’s private review key, the operator certificate and salt. Replacing it does not recover the vault. The browser listener exists only in OIDC mode. Failed OIDC authentication never falls back to local review.

For [direct review](DIRECT.md#review-from-a-paired-terminal), the broker returns only the operator salt before human authentication, and only to a currently eligible paired parent. Each list, review or decision uses a new pinned TLS 1.3 connection, machine certificate, bearer and Ed25519 proof over the connection’s dedicated TLS exporter. The broker closes the connection after one request. It also binds the review token to the reviewing machine and checks eligibility again in the decision transaction. A compromised operator terminal can capture a password. Do not review on an untrusted agent’s machine.

An OIDC approval link can appear in history or a notification preview. Opening the link alone neither grants access nor contacts the provider. The operator must sign in and submit an explicit decision. The broker checks the host, origin and review proof. The OIDC callback uses loopback HTTP; never forward this listener to another machine.

### Password changes and service access

A paired `passwd` can propose a [first operator](RELEASES.md#first-operator-from-a-paired-machine) or [stage grant identities for that same operator](RELEASES.md#stage-grant-identities-for-an-existing-paired-operator) during an explicit migration. The client sends a public certificate, a TLS-bound proof and password-encrypted recovery and issuance keys. It never sends the password, login private key or clear owner keys. The administrator must confirm the independently obtained fingerprint. The public verifier permits offline password guessing. Changing an existing password is a host operation. Stop all brokers first. It verifies both the existing wrapper and the operator identity. [Recovery after interruption](VAULT.md#change-the-password) uses the wrapper on disk to decide which operator file belongs to the committed change. Keep one authoritative operator file; disconnected copies or older binaries cannot enforce changes to it.

**An unattended server can decrypt the entire vault.** Anyone with the database and its unwrapped key can read stored credentials without an active grant. Scope, expiry and usage budgets constrain requests through Clavigo, not someone holding both files. The [experimental grant format](ARCHITECTURE.md) does not change this deployment boundary.

`vault unattended enable` deliberately writes an additional unwrapped key. Protect the file and its directory from clients. Disabling removes one matching copy; it does not erase backups or revoke a stolen copy. A password change alone cannot repair a compromised vault key. Treat credentials in that vault as exposed and rotate them at their providers.

## Pair only known machines

Authenticate the requesting person and compare the code over a channel you trust. A name is a client claim. The code selects a waiting TLS connection, not a login or a transferable credential. `machines approve` requires vault host administration, not just possession of the code. Compare the machine name and certificate fingerprint before typing `pair` on the host terminal. Restrict network reachability: the broker allows 32 simultaneous requests and reserves up to 256 codes per five-minute window per vault. A reachable client can exhaust those limits.

Pairing does not use or enroll a YubiKey, authenticate an operator, confer administrative access or involve an offline signing root. Protect the host administrator account independently. Host administration with the database and unlock key is not a second-person review.

## Limit what a client can do

[`clavigo curl`](ACCESS.md#call-an-api-from-the-terminal) sends a structured request through the private socket or a [trusted HTTPS gateway](ARCHITECTURE.md#remote-api-clients). The gateway sees client and session tokens and can act with their authority. Protect the endpoint setting and certificate trust store just as you protect the token file. Anyone who can modify `~/.clavigo/connection.toml` can redirect future client authentication. Any process running as the same user may read the token and reuse the client’s permissions. The CLI does not execute curl, read `.curlrc` or contact the supplied URL directly. The host can be a registered alias; verify the actual destination at approval. Use `--json @-` for sensitive payloads so they do not appear in command arguments or shell history. The broker and upstream still see the body.

The [application proxy](ACCESS.md#connect-an-ordinary-http-client) uses a private Unix socket or opt-in loopback **HTTP**. Loopback does not authenticate the server. Another local process could bind the port while the broker is stopped and collect tokens. Prefer a socket in an owner-only directory on shared hosts. Bypass system HTTP proxies for local requests. Do not expose this listener through a port forward or public reverse proxy. The application token authorizes all matching grants, not just the service in its configured base URL.

[Gateway mutual TLS](ARCHITECTURE.md#enroll-a-client-at-the-gateway) can require proof of a separate client key before admitting a request. The gateway still sees the bearer. Anyone with direct access to the broker socket can bypass the gateway, and any process able to copy both files can impersonate the client. A `machine` field in `status` is not evidence that a gateway verified a certificate. A directory can suggest a project but cannot authorize it. Anyone with the parent token can enter any assigned project. Isolate the parent account and its token files from untrusted children; [session restrictions](SESSIONS.md) are not an OS sandbox. Revoke name-based grants before reassigning identities, machines or projects.

Review [API scopes](ACCESS.md) as capabilities, not explanations of intent. A GET can expose secrets. A POST may mint new credentials or execute arbitrary operations through a single endpoint. Wildcards may cover future routes. Use a least-privileged provider token and deny any scope whose effects you cannot bound. A grant that follows rotation trusts every future replacement, including rollbacks. Revoke standing grants when retiring a client; removing its token from configuration alone does not delete them.

A disclosure approval gives the client the credential’s full authority, including use outside Clavigo. Revoking the grant cannot recall it. Rotate the upstream credential if the recipient loses trust. Never approve disclosure based on an executable name or a container label.

The [vault](VAULT.md) encrypts each version’s values with AES-256-GCM using Go’s random-nonce API. Authenticated data binds the ciphertext to the secret ID and version. Paths, descriptions, field names, resource bindings and audit metadata remain readable. Protect database integrity: encryption does not defend against an administrator who can rewrite bindings or roll back the database.

In standalone mode the wrapped key and database share a private directory. Keep an independent copy of the wrapped key separate from encrypted snapshots. For an unattended installation, store the raw key separately from both database and backups. Before storing a real credential, demonstrate recovery on a clean host and verify that logs, errors and audit exports contain no secret values.

## Keep signing purposes separate

A [detached signing resource](VAULT.md#sign-a-test-receipt-without-sharing-the-key) signs arbitrary bytes after one terminal review. The operator must compare a separately trusted copy and check the key and recipient. The resulting Ed25519 signature covers only the message. Anyone can reuse it wherever that key is trusted. Never authorize the same key for TUF, release manifests, login or another protocol. Role constraints belong in a separate signing operation and must also be verified by the consumer.

The broker sees the message. Audit events retain its SHA-256, which can identify known or guessable content. The private key is software-held: the unlocked broker and an administrator with the database and unlock key remain trusted. A raw database rollback can restore stale authority. Local revocation cannot recall signatures or update external trust. Use only disposable keys.

## Personal application launches

`clavigo run -- COMMAND` is an administrator disclosing selected vault values to a trusted local program. It is not a broker grant. Anyone who controls the standalone account and knows the master password can also disclose a secret used by an HTTP binding. Broker restrictions protect against requesting clients, not the vault owner.

Treat `clavigo.toml` like code. A checkout can request unexpected paths or change how programs load code through variables such as `PATH` or `LD_PRELOAD`. Review the executable and every mapping, including changes to scripts the executable runs. The review pins secret versions, not the executable, dependencies or contents of the checkout. The program still runs as you. Keep untrusted code outside this account.

## What standalone locking protects

`clavigo resources add NAME HTTPS_ORIGIN --unlock` uses one password entry for registration and startup in one invocation. It does not cache authentication for later commands or grant access. The same standalone lifecycle applies as for `clavigo unlock`, which starts a detached process with a 30-minute lifetime. The broker holds key material in memory. The [lease file](../lifecycle.go) contains names and a deadline, not credentials. `clavigo lock` waits for that process to relinquish the standalone directory. It does not lock other brokers, revoke grants, end sessions or recall plaintext. It also does not prevent an administrator who knows the password from reopening the vault. Interrupted requests may already have spent a use. A process with control of the same OS account can interfere with the broker. For untrusted workloads, use a separately administered account and expose only the client interface.

| If you need to… | Do this |
| --- | --- |
| Stop the standalone broker temporarily | `clavigo lock`, then check `clavigo status` |
| End a child’s context | `clavigo sessions end ID` on the vault host |
| Withdraw one HTTP grant | `clavigo access revoke ID`, then check for other matching grants |
| Invalidate a copied credential | Revoke or rotate it at the upstream provider |

## Server security: authenticate separately, authorize every operation

The useful lesson from `sudo` is that recent authentication can save a prompt, but it never replaces the policy check. Clavigo does not need root privileges to enforce this. It needs exclusive control of its credentials, policy and execution path.

| State | What it establishes | What it does not establish |
| --- | --- | --- |
| Unlocked vault | The broker can decrypt a value. | A caller may use it. |
| Authenticated client | The caller presented a recognized credential. | A particular human is present. |
| Active session | The caller can operate in a particular context. | Permissions are frozen for the session. |
| Authenticated review | An operator can decide one pending request within a deadline. | The operator approved it, or can approve other requests with that proof. |
| Applicable grant | One grant covers this recipient and operation now. | The next call is authorized, or plaintext may be borrowed. |

For example, revoke a build helper’s only project grant while it is running. Its session stays valid, but the next matching call must fail before contacting the provider. The [session integration test](../integration/session_test.go) checks this with a live broker and upstream. Revocation does not undo a dispatch already committed. Other independently applicable grants still count.

### Review deadlines

The [decision handler](../internal/broker/decision.go) limits how long an authenticated terminal or browser review can sit open. The broker chooses the window, not the client. The clock starts when the broker issues the review proof.

| Request | Decide within | If time runs out |
| --- | --- | --- |
| Fixed GET or scoped API access | 2 minutes | Review the same pending request again. |
| Broker disclosure | 1 minute | Review again and explicitly choose disclosure. |
| Detached signing | 1 minute | Both approval and collection must finish within the window. An unapproved request may be reviewed again. |
| Personal `run` | 1 minute | Start the command again and authenticate. |

Personal launches use the same terminal disclosure prompt but no broker proof. The vault checks the deadline inside the release transaction and records the reviewed versions together in the [audit log](VAULT.md#review-access-history). A decision permits one launch, not one use of a copied key.

Only the local mutually authenticated operator interface can list pending requests. Listing does not issue proofs. With just one request, `access review` opens it directly, but still requires an explicit decision. The original request deadline (five minutes by default) always caps the decision window. A new review replaces the previous proof. A stale proof cannot approve **or deny** a request. Run `clavigo access review ID` again or reopen the original OIDC link. This does not extend the request, session or grant. A decision cannot be replayed. The [deadline test](../internal/broker/freshness_test.go) advances a test clock to the exact cutoff and checks rejection, renewed review and replay.

**Review age is not human authentication age.** The local CLI asks for a password on each invocation. A valid client certificate alone does not prove a person typed it recently. An OIDC provider may reuse an existing login. This prototype neither caches human authentication across requests nor proves fresh human presence.

### Hardening targets, not current guarantees

- **Set authentication requirements in policy.** Permit routine calls under an existing grant without prompting. Require fresh authentication for standing access, plaintext release and destination changes. Require stronger, request-bound proof for administrator enrollment and recovery. Reject missing or stale evidence rather than falling back to a weaker method. Direct host administration currently bypasses broker review.
- **Isolate the service.** Run under a dedicated unprivileged OS account that requesters cannot administer. Keep binaries and configuration read-only, limit writable paths to required state, drop unnecessary capabilities, disable core dumps and restrict outbound connections to required services. Use the OS service manager for enforcement. Keep audit records outside the broker’s control. Evaluate hardware-backed key storage separately.
- **Limit incident scope.** Distinguish locking the vault from revoking a session or grant. Plan targeted suspension by identity, machine or resource, including rejection of new requests while suspended. Rotate disclosed or compromised upstream credentials at the provider. A global lock should not be the only response to one compromised client.
- **Separate network handling only when justified.** Today the network handlers and unlocked vault share a process. A separate listener is not privilege separation. A future unprivileged frontend should hold no vault key. A protected executor under a different OS identity must independently verify caller evidence, scope, destination and budget before injecting credentials. Never accept a frontend’s assertion that a call was approved. Test with a compromised frontend before claiming containment.
