# Confidentiality and cryptography review

[Documentation](README.md) · [Trust boundaries](SECURITY.md) · [Recovery](VAULT.md#recover-without-reviving-access)

**Decision: use disposable credentials only.** This is a source review of the prototype and its local integration tests, not an independent audit. It covers the storage, approval and delivery paths in this tree. It does not certify the OS, dependencies, identity provider, browser or upstream services.

## What a copy reveals

| Someone obtains… | What they can see or do |
| --- | --- |
| Live SQLite database | Names, paths, descriptions, field names, destinations, permissions, session metadata and audit history, including exposure flags when enabled. Credential values and [recorded commands](VAULT.md#investigate-a-suspicious-launch) are encrypted. The database is not an encrypted filesystem. |
| [Direct vault](DIRECT.md) machine key and matching bearer | A holder can claim approved project mappings, retain plaintext and exercise any delegated management or audit rights. The TLS endpoint must be the broker, not a gateway. |
| Standalone database, `vault.key` and `operator.json` | The same metadata plus material for offline password guessing. Use a unique high-entropy passphrase. The operator file can impersonate the review server but does not contain the operator signing key or vault key. |
| Standalone `client` file | The bearer for `local`. A holder with socket access can exercise its grants and request more, not approve a request with that token. |
| Standalone `unlocked.json` | Served resource names and the broker deadline, not a credential. A leftover file is not evidence that the broker is running. |
| Explicit unattended key and database | Full credential access. File permissions and independent custody are the protection in this mode. |
| Original `.env` and `clavigo.toml` | Import leaves the original plaintext in place. The generated manifest reveals variable names and vault paths. Local launches put selected values into the process environment. |
| Encrypted snapshot | The snapshot contents require the matching key. A wrapped key also requires the password. A snapshot can restore an obsolete disclosure binding. |
| Client or session bearer | All operations that bearer can authorize, not just the URL configured in one application. A parent can enter assigned projects. |
| Broker host administration | Access to unlocked process memory and the ability to replace code, alter policy or capture later passwords. A local shell is not containment. |
| An approved disclosure or a successful response containing a secret | A copy Clavigo cannot recall. Revoke at the provider if trust is lost. |

## Key and data handling

- **Initialization.** [Standalone setup](../standalone.go) generates a random 32-byte vault key. [Key wrapping](../internal/vault/key.go) derives a separate 32-byte key with Argon2id (64 MiB, three passes, four lanes). The salt includes a versioned label and 16 random bytes. AES-256-GCM protects the vault key and authenticates the header. The [operator identity](../internal/broker/local.go) uses a separate random salt and label. Explicit `server init` writes a raw key instead. Neither mode provides password recovery.
- **Startup.** [Combined registration](../internal/vault/setup.go) writes a new encrypted value and binding atomically. `--unlock` reuses the password within that invocation. [The launcher](../lifecycle.go) passes it to the child over an inherited pipe. The child opens the vault independently. The operator password is not sent over HTTP or stored in the lease. The broker still runs under the trusted user’s OS account.
- **Local review.** [The terminal](../internal/broker/terminal.go) derives an Ed25519 signing key using Argon2id with the same cost parameters, a distinct operator label and independent 16-byte salt. The broker has a random Ed25519 identity. TLS 1.3 authenticates both peers with locally provisioned certificates over an owner-only Unix socket. No password crosses the review socket; no system roots or session tickets are used. Certificates expire after ten years. Reprovision the pair before expiry. This protects operator review only, not the application proxy or client bearer tokens.
- **Review information.** The authenticated local queue exposes client, resource, first rule, additional rule count, deadline and request ID. Opening a request also exposes its reason, credential metadata and a short-lived proof, not its secret value. A short review for one exact GET still requires an explicit decision. OIDC is a separate browser flow. Neither transport proves physical human presence.
- **Values.** [Secret storage](../internal/vault/secrets.go) seals the named fields together with Go's random-nonce GCM API. Authenticated data includes the stable secret ID and version. Moving a path preserves access; rotation and rollback append versions. Deletion does not erase historical ciphertext. A database write is a privileged operation: encryption does not authenticate the entire policy or prevent rollback of a complete database.
- **Detached signatures.** The broker retains the submitted bytes in memory for review. The [vault](../internal/vault/sign.go) opens the Ed25519 seed using a label bound to the key type, secret ID, version and public key. The audit includes a readable SHA-256 digest, not the message, signature or operator’s comparison path. Digests permit correlation and guessing. A managed seed is not hardware-protected.
- **Command history.** Commands are masked against credentials supplied in the launch, then encrypted with the vault key under a separate authenticated label bound to the action, object, actor, launch and credential version. One ciphertext serves all rows of a personal launch. This does not prevent deletion or rollback of events. Unknown secrets may appear in decrypted audit output. A broker only receives full arguments with explicit client reporting and operator opt-in.
- **Backup.** The same vault key protects the [encrypted snapshot](../internal/vault/backup.go) under a distinct authenticated label. The temporary SQLite copy contains readable metadata and sealed values. Grant and session rows are deleted before sealing; this is not forensic erasure of SQLite free pages. Restore clears authority and requires review. Never copy a live database as a substitute.
- **Direct pairing.** The [client](../internal/client/pairing.go) generates an Ed25519 key and a random bearer locally. The [pairing handler](../internal/broker/pairing.go) receives only the public certificate and SHA-256 bearer digest. Normal authenticated requests present the bearer inside mutual TLS. The vault stores the digest, public leaf and readable pairing metadata, not the private key. The code selects a request for the local administrator; it is not an authentication factor.
- **Authorization.** Client tokens are bearer credentials. Session records store a SHA-256 digest of a random child token and a parent configuration fingerprint. These digests and [grant proofs](../internal/vault/binding.go) rely on high-entropy tokens, not human passwords. Manually configured tokens need independent random generation. Do not reuse a provider key as a client token.
- **Dispatch.** The [broker](../internal/broker/api.go) authorizes before dispatch. The [relay](../internal/relay/https.go) constructs a fresh HTTPS request and withholds upstream error bodies, cookies and redirect locations. Redirect status codes can reach callers, but the relay never follows them. A successful body can contain secrets. Endpoint selection, the upstream account and its ability to issue new credentials all matter. Fixed GETs are exact, one-use and pinned; a general POST rule does not review the JSON payload.
- **Process memory.** Some temporary buffers are cleared. Go strings, copies, decoded values, process memory, dumps and swap are not guaranteed to be erased. Environment injection exposes the value to the process and possibly descendants. Linux tmpfs can swap. See [workload delivery](WORKLOADS.md).

## Findings and release gates

| Priority | Finding | Action before relying on it |
| --- | --- | --- |
| High | A compromised terminal, operator account or executable can still capture the password. Mutual TLS authenticates keys, not human presence. | Use a trusted operator environment separate from the requester. Require an independent factor for elevated operations before trusting shared endpoints. |
| High | Database and configuration integrity are trusted. A host administrator can change the recipient, policy or destination. Local audit events are mutable. | Separate administrator and requester accounts. Verify ownership and mount boundaries in each deployment. Require independently retained audit records where accountability matters. |
| High | Approved HTTP operations can return sensitive data or mint credentials; a request count does not bound monetary cost. | Restrict provider-side permissions and billing. Review permitted routes, including wildcard expansion, with the upstream owner. |
| Medium | Secret input, metadata and diagnostics have different confidentiality guarantees. Command arguments, paths, reasons and application logs can persist outside Clavigo. | Keep values out of metadata and arguments. Use hidden prompts or dedicated input streams. Check logs, crash reports, journal files and backup staging on the target OS. |
| Medium | Losing the password or key makes a protected snapshot unusable. Restoring an old live database can restore access. | Rehearse a clean-host restore with separately held key material and current policy. Same-host tests do not satisfy this gate. |

**Descriptor handling:** removing `CLAVIGO_*` variables is not the same as closing inherited descriptors. Client commands now refuse a configured `CLAVIGO_PASSWORD_FD` rather than launching a child with it. This is not a general descriptor sandbox. Supply the descriptor only to trusted administration and broker processes.

## Verification and limits

| Evidence | What it checks |
| --- | --- |
| [Review identities](../internal/broker/local_test.go) and [terminal](../integration/review_test.go) | Unrelated broker and operator identities, missing certificate, socket permissions and non-echoing password entry. |
| [Standalone](../integration/standalone_test.go) and [lifecycle](../lifecycle_test.go) | Wrong and damaged keys, descriptor rejection, atomic registration, selection cancellation, locking, grant persistence, lease expiry and stale socket recovery. |
| [Review selection](../internal/broker/terminal_test.go) and [decision freshness](../internal/broker/freshness_test.go) | Pending versus decided requests, one-read limits, expired proofs and rejection of malformed decisions. |
| [Personal project](../integration/project_test.go) | Literal import, collision rollback, explicit terminal decision, shared path rotation and audit before plaintext handoff. |
| [Vault lifecycle](../integration/vault_test.go) | Known disposable values and their base64 forms in selected outputs, database and snapshot; wrong key, version and secret-ID binding, rotation and restore gating. |
| [Pairing decisions](../internal/vault/pairing_test.go) and [direct clients](../integration/direct_test.go) | Enrollment replay and substitution, configured identity conflicts, separate permissions and revocation. |
| [Managed keys](../internal/vault/managed_test.go), [recovery](../internal/vault/key_recovery_test.go) and [upgrades](../internal/vault/update_test.go) | Ordinary disclosure refused, public history retained, signing seeds removed from pending restores but preserved on live upgrades. This does not detect raw database rollback. |
| [Signature authority](../internal/vault/sign_test.go) and [detached signatures](../integration/sign_test.go) | Exact message comparison, recipient and key version checks, one-use collection, revocation and uncertain delivery. |
| [HTTP clients](../integration/proxy_test.go) and [approval boundaries](../integration/integration_test.go) | Header separation, ambiguity, fixed-scope rejection, lost responses, single-use races, redirects and withheld upstream errors. |
| [Sessions](../integration/session_test.go) and [workloads](../integration/workload_linux_test.go) | Context isolation, expiry, revocation, exact delivery and mount boundaries. The rootless container check requires the opt-in image. |

These checks are positive evidence for the tested paths, not proof of absence of leaks. Repeat after changing the schema, key format, operator authentication, logging or any credential delivery path. Independent review, dependency assessment, clean-host recovery and platform-specific forensic checks remain open.
