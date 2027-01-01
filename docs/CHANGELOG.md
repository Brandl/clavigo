# Changelog

[Downloads and verification](RELEASES.md) · [Roadmap](PLAN.md)

## Footprint

Linux AMD64 source rebuilds, Go 1.26.12, same two-CPU VM. Medians of three runs. [Method](RELEASES.md#release-footprint): broker memory before and after 1,000 local access checks; CPU time for that batch. These are measurements, not published binaries or minimum requirements.

| Revision | Binary | Startup | Authenticated list | CLI peak | Broker RSS | Broker CPU |
|---|---:|---:|---:|---:|---:|---:|
| v0.1.0-alpha.1 | 14.03 MiB | 3.84 ms | 156 ms | 141.8 MiB | 80.2 → 85.6 MiB | 250 ms |
| v0.3 `f82d110` | 14.98 MiB | 4.04 ms | 159 ms | 143.3 MiB | 80.1 → 86.2 MiB | 280 ms |
| Pairing `2d37007` | 15.05 MiB | 3.76 ms | 157 ms | 143.4 MiB | 81.5 → 86.4 MiB | 290 ms |
| Signing and operator permissions `1cf4e74` | 15.10 MiB | 4.08 ms | 158 ms | 143.3 MiB | 80.7 → 86.4 MiB | 280 ms |

**v0.4 packaging rehearsal** (`aec9bfc`, disposable root, Go 1.27.5): one Linux AMD64 run measured 18.13 MiB installed, 7.57 MiB compressed, 7.15 ms startup, 189 ms authenticated list and 147.2 MiB peak CLI memory. Broker RSS was 84.1 → 90.9 MiB, with 290 ms CPU per 1,000 checks. This is not a published release or a same-toolchain comparison.

**v0.4 CLI snapshot** (`f095279`, Go 1.27.5, one run): Linux AMD64 18.16 MiB installed / 7.58 MiB compressed, 5.27 ms startup, 151 ms authenticated list, 147.2 MiB peak CLI, 83.8 → 89.1 MiB broker RSS, 290 ms CPU per 1,000 checks. Linux ARM64 17.00 / 6.92 MiB, macOS Intel 18.32 / 7.60 MiB, Apple silicon 17.24 / 7.09 MiB. Local packaging only.

## Unreleased

### v0.5 in development

- Paired review now requires an owner signature over the reviewed request and selected limits. Upgrade the reviewing client and broker together. This does not yet change how the broker decrypts credentials.
- New operator files separate the grant issuer, recovery and broker execution identities. Password changes retain them. [Existing services](RELEASES.md#existing-services) need a separate custody migration before installing this build.

- New machine pairings require protocol v2. `connect` generates a separate recipient key and proves possession before approval. Existing enrollments receive no new decryption rights.

- Test [machine grants](DIRECT.md#testing-machine-grants) for one borrowed field or an exact HTTPS operation without unlocking the running broker. Schema 12 adds shared usage accounting and replay protection. Project launches still require an unlocked service.
- [Rehearse signing custody conversion](RELEASES.md#signing-custody-rehearsal) through explicit offline updates. The owner verifies the destination locally. The converter needs neither the new vault key nor the owner password.
- Disposable direct TUF signers can start without the vault key. Joint generation writes only the two-party envelope. Resource registration cannot change existing custody.
- New vaults start with the current schema. Historical upgrades run only through `update` and refuse to run while a broker holds the service lock. Schema 11 records authority fingerprints for new pairings; it does not convert existing signing keys.
- `update` backs up local vaults by default, even when the schema stays the same. `--backup-vault=false` explicitly skips the snapshot for installation or database migration.

- Experimental: one owner-issued grant now supports two-party borrowing or HTTPS execution with a shared usage budget across selected fields. [Protocol and limitations](ARCHITECTURE.md#one-grant-two-participants). Not enabled in the CLI or serving vault.

- `secrets consolidate PATH --within DIRECTORY` lets you pick duplicate assignments and preview mappings before applying them. Clavigo rechecks all destinations before writing the first manifest.
- `scan DIRECTORY --field shipping.token` checks a named nested setting in JSON, TOML and YAML without printing values.
- `audit --summary` distinguishes plaintext handoffs from brokered operations and signatures, without decrypting recorded commands.

- `access check NAME METHOD /path` previews current HTTP permission without making the upstream request or spending a use.

- Building from source now requires Go 1.27.5 or later.
- `update` now selects archives from signed TUF targets. Even `--check` saves verified metadata to guard against rollback. The updater embeds [initial trust root v1](RELEASES.md#update-policy). No signed binaries have been published.

### v0.4 in development — one vault, local or shared

- Removed raw vault key creation and loading, paired owner registration and legacy operator upgrade commands. Broker startup requires the master password.

- **Breaking CLI changes.** Use `scan`, `import`, `audit`, `sessions`, `machines`, `resources` and `serve` directly. `secrets set` writes an ordinary version. `keys` manages signing keys and signatures. Resource bindings now name their source and operation. Update scripts and service definitions before restarting. No compatibility aliases.
- `borrow NAME --env VARIABLE -- COMMAND` and `borrow NAME --file PATH` handle one-secret handoffs. Project launches still use `run`.
- Filter [audit history](VAULT.md#review-access-history) by exact secret path or named project. Earlier records without a stored association are not inferred from current bindings.
- `init` always creates a protected vault and operator. [Change the password](VAULT.md#change-the-password) with `passwd`.

### Pairing and signing

- [Pair a workstation](DIRECT.md) with `clavigo connect HTTPS_ORIGIN` and `clavigo machines approve CODE` on the vault host. Direct listeners no longer use manually enrolled certificates, `CLAVIGO_CLIENTS` or `CLAVIGO_CONTEXTS`. API gateways still use separately provisioned credentials.
- Pairing grants no access. Use `machines permissions NAME` to set or clear management and audit permissions separately. Direct clients need personal API approval; shared API grants no longer apply to them.

- Generate and rotate [managed Ed25519 keys](VAULT.md#managed-ed25519-keys) on the vault host. Inspect version states, retire or revoke individual versions and export public keys only.
- Register one version for [detached test signatures](VAULT.md#sign-a-test-receipt-without-sharing-the-key) with `resources add NAME --key PATH --version VERSION --sign`. Each `keys sign` request requires terminal review. `keys verify` works offline. Release signing remains on hold.
- Backups retain public key history but exclude managed private keys. Restore marks all recovered key versions revoked, including versions active when the backup was taken.
- Pairing requires terminal confirmation of the name and fingerprint. Configured gateway and Unix client names become reserved at startup.
- `machines permissions NAME --operator` allows operator authentication from a paired machine. The flag alone grants no administrative access. Run [access review](DIRECT.md#review-from-a-paired-terminal) on the paired terminal to approve or deny API and detached signing requests without a host shell.
- Restrict a new signing key to [one TUF role](VAULT.md#restrict-a-disposable-key-to-one-tuf-role), repository and deadline. Generic signing cannot use it. Direct requests now require a binding with `--requester MACHINE` and approval from a different paired operator device. Existing bindings without a requester are local only.
- Schema 10 [offline upgrades](RELEASES.md#upgrade-a-vault) from schemas 3–9 retire machines and clear grants, pairings and sessions. Existing signing keys, restrictions and counters remain intact. This is not a custody conversion.

## v0.3 — source only, not published

Find duplicate credentials across projects, consolidate them without changing application code, and share a vault across machines. Use disposable credentials only.

**Before upgrading:** Keep the previous binary and key. Stop all vault users, [upgrade the database](RELEASES.md#upgrade-a-vault) on the vault host and update scripts and service definitions for the new commands. Connected workstations do not migrate the server.

### Access and diagnostics

- API grants and requests share `--allow`, `--uses` and `--duration`, defaulting to one call in five minutes. `run --session -- COMMAND` starts a broker session without loading manifest values.
- `vault check` verifies local storage and flags expiring machine certificates, global API permissions and permanent unlimited grants.

### Find and consolidate credentials

- [Scan selected directories](VAULT.md#consolidate-existing-projects) offline for duplicate values, conflicting names and manifest references. Compare against a standalone vault with `scan DIRECTORY --compare` and identify paths not referenced in the scanned tree. Use `secrets inspect PATH --within DIRECTORY` to find local references, see the last recorded project disclosure and count grants affected by rotation.
- Preview `secrets consolidate` before sharing a new path across applications. Keep other credentials separate and original files intact.
- Preview import mappings with `--preview` or append a new named profile with `--profile NAME`.

### Use a private API broker from another machine

- [Connect once](ARCHITECTURE.md#remote-api-clients) with `clavigo connect HTTPS_ORIGIN TOKEN_FILE`. New shells use the saved broker and token file path. Clavigo verifies the connection before saving it and never replaces an existing standalone setup.
- Check identity, request and list permissions, start sessions and make scoped API calls over HTTPS. The broker still checks each operation and charges the same grant budget as a local call. A connection failure never switches to a local vault.
- [Enroll a client certificate at the gateway](ARCHITECTURE.md#enroll-a-client-at-the-gateway) and pass its PEM file as the third argument to `connect`. When configured, the CLI requires TLS 1.3 and refuses to send the bearer if the gateway does not request the certificate.

**Boundary:** The gateway sees client tokens, requests and responses. It verifies the client certificate; the broker authenticates the bearer. Keep plaintext borrowing and vault operations off this gateway.

### One vault, multiple machines

- [Connect directly](DIRECT.md) over mutual TLS with a pinned broker certificate, enrolled machine certificate and matching bearer. Credentials bypass the API gateway. Operators can revoke a machine without restarting the broker.
- Delegate management under a vault prefix. Import `.env` files, list and inspect secrets, review version history, rotate or roll back values, and move, delete or restore secrets remotely.
- Share `clavigo.toml` instead of copying `.env`. Run an unchanged application on another machine after an operator approves its exact mappings. Changed mappings require a new approval.
- Borrow once within five minutes by default. Operators can approve session access, set time and launch limits, or grant permanent access. Inspect permissions with `access list` and revoke them on the host with `access revoke ID`.
- Pin a grant to the reviewed versions or explicitly follow rotations and rollbacks. With rotation following enabled, both machines receive the replacement on their next authorized launch. Running applications retain the old value.
- Filter audit history by actor, elapsed time or recorded argument exposure. Remote audit requires separate vault-wide permission.

**Verification:** Two separately enrolled clients on one test host exercised shared borrowing, rotation and revocation. The offline suite, Go vet, Staticcheck, Podman workload and recovery tests passed. Linux and macOS builds succeeded for AMD64 and ARM64. Independent-host testing and final release verification remain open.

### Updates and recovery

- [Check for a signed update](RELEASES.md#update-policy) with `clavigo update --check`. Self-installation requires a tagged build with a publisher key and a signed release. Development builds cannot replace themselves.
- **Schema 4:** Use the new binary’s `clavigo update --database` to upgrade a stopped schema 3 vault. The updater verifies an encrypted recovery snapshot before changing the database. Normal opens never migrate data. Restore older snapshots with the matching binary first. Backups exclude machine enrollments and borrowing grants. Use disposable credentials.

## v0.1.0-alpha.1 — tagged 2026-12-26

[Source tag](https://github.com/Brandl/clavigo/tree/v0.1.0-alpha.1) · No published binaries for this tag.

### Manage credentials locally

- Import literal `.env` assignments under a chosen vault path. Launch existing applications from reference-only `clavigo.toml` mappings, with separate named profiles.
- Share credentials across projects, inspect version history, rotate or roll back values, and restore encrypted snapshots without reviving grants or sessions.

### Control access

- Approve, narrow or deny HTTP operations. Limit grants by method, path, duration and use count. Revoke access without handing the caller the upstream credential.
- Approve a single plaintext handoff to a process or Linux tmpfs file. Review credential versions and decisions in the audit history, with optional encrypted command details.

**Compatibility:** Requires vault schema 3. Older vaults and snapshots are rejected, not migrated. Use disposable credentials only.
