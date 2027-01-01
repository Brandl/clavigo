# Managing the vault

[Documentation](README.md) · [API access](ACCESS.md) · [Security](SECURITY.md)

Run these commands on the machine that holds the vault. You can manage secrets and launch trusted applications without running a broker. Anyone who can unlock the database can manage all credentials without an independent operator review. Give workloads only their own client token and access to the broker socket. Keep the database, vault key and operator file outside client mounts and source repositories.

## Initialize once

Check [vault compatibility](RELEASES.md) before changing binaries. Never overwrite an existing vault.

For a single trusted account, [standalone setup](README.md#standalone-setup) creates `~/.clavigo/vault.db` and `~/.clavigo/vault.key`. The master password protects a randomly generated 256-bit vault key. The same password derives a separate terminal review key. For new setups, `operator.json` also holds password-protected owner recovery and issuance keys plus a separate executor key. Preserve it securely alongside your recovery materials. These grant identities do not yet protect schema 9 credentials. Replacing the operator file cannot unlock the vault. If this account already has a vault or a connection, check `clavigo status` instead of initializing again.

Vault administration prompts on the controlling terminal, leaving stdin available for piped secret values. In standalone mode, `clavigo unlock` asks which resources to serve and starts a [time-limited broker](README.md#check-what-is-running). Administration still requires the master password. Client calls use their client or session token, never the master password.

For trusted automation, `CLAVIGO_PASSWORD_FD` can name an inherited descriptor numbered 3 or higher. Standalone initialization, vault administration and broker startup can read one password line from that descriptor instead of prompting. For unattended unlock, supply resource names explicitly; the picker needs a terminal. `access review` always requires a trusted terminal. Pass the descriptor number, never a password, in the environment. Client commands reject this setting. Do not supply the descriptor to applications or requesting agents.

For a managed installation, use the same `clavigo init` with [explicit paths](README.md#broker-settings). Every new vault starts password-protected. Already have a service with just an unwrapped key? [Upgrade it in place](RELEASES.md#protect-an-existing-service). Do not initialize a replacement vault.

#Serving and credential changes coordinate through an empty, private `.service.lock` file beside the database. Keep it in place, even when idle. Do not hard-link the database. Stop all older brokers before upgrading; they do not use this lock file.

## Change the password

On the vault host, stop all brokers. For standalone use, run `clavigo lock`. For explicit administration, use the original vault, protected key and operator paths in a clean shell without client settings. Run `clavigo passwd` at a trusted terminal. Enter the current password, then enter the new one twice. This is not a remote password reset. The command checks both the database and operator identity before changing either credential.

The vault key is rewrapped, not rotated. Existing values, versions, managed keys, enrollments and grants stay in place. The operator and local review certificates change. The grant issuer, owner recovery identity and executor key stay the same. A pending file with different grant identities cannot complete a password change. Start the broker with the updated files and test a review. Back up the new protected key. Old copies still unlock the vault with their old password. A leaked key requires a separate incident response.

If interrupted, keep the files together, including `operator.json.pending` if present. With the broker stopped, run `clavigo passwd` again using the password that unlocks the protected key. It completes the matching identity change or cancels an uncommitted change. Never delete the pending file to force review.

### Unattended unlocking

**Legacy full-vault access, not scoped delegation.** The current `vault unattended enable` command writes a second copy of the vault key without password protection. An idle host with that key and database can decrypt every credential. Storing the master password beside the service would have the same problem. For new setups use foreground password entry. This protects the stopped vault, not a running broker.

For an existing installation, first verify an independent recovery path. Stop the service and verify `clavigo vault check` using the protected key and password. If you have only an unwrapped key, follow the [legacy conversion procedure](RELEASES.md) first. Do not remove the only working key.

To retire a verified redundant copy, remove it from the service configuration and run `clavigo vault unattended disable /absolute/path/to/service.key` with the original protected owner configuration. The command checks the key before deleting that file. It cannot revoke other copies. Restart now requires the password. This does **not** convert the vault to two-party encryption.

## Replace a dotenv file

For an application you trust with plaintext, run these commands from its directory after [standalone setup](README.md#standalone-setup). Use disposable values for evaluation.

```bash
clavigo import store .env
clavigo secrets list store
clavigo run -- npm run dev
```

`clavigo import PREFIX FILE` creates one secret per assignment, including nonsecret settings. Each secret has a single field named `value`. Import never sources the file, deletes it or creates broker access.

Choose a [vault path](#organize-secrets) for the prefix. For instance, `clavigo import machineA/backup .env` maps `POSTGRES_Password` to `machineA/backup/POSTGRES_Password` in any checkout. `machineA` is just a name: it does not register a machine or restrict access to one.

`clavigo secrets list machineA/backup` includes the exact path if it holds a secret, plus all descendants. It excludes `machineA/backup2` and `machinea/backup`. Different imports can share a prefix if their full paths are distinct and each directory has its own new manifest.

The new `clavigo.toml` contains paths, not values. Review its metadata before committing it. An existing default manifest or secret path (even a deleted one) stops import. To append a new profile, preview `clavigo import store/test .env.test --profile test --preview`, then omit `--preview`. Existing comments and mappings stay intact. An existing profile is never replaced. All secret writes commit together. The manifest and database are separate files: if interrupted after publication, check `clavigo secrets list` before using the manifest.

### What can I import?

Use a regular file up to 64 KiB with one `NAME=value` per line. Blank lines and full-line `#` comments are ignored. Separate inline comments from values with a space or tab (`REGION=west # local`). Quote a literal `#`. Names use ASCII letters, digits and underscores, cannot start with a digit and cannot start with `CLAVIGO_`. Surrounding whitespace is trimmed. Quote spaces you want to keep. Single quotes preserve literal `$`, `#` and backslashes. Double quotes allow `#` but no expansion or escapes.

Duplicate names, empty values, `export`, multiline strings, substitutions and escape syntax are rejected. An error identifies the line without printing the value. For unsupported files, use `clavigo secrets set PATH` for each required value and write the mappings yourself.

### Choose which values to deliver

```toml
[env]
DATABASE_URL = "store/DATABASE_URL"
SHIPPING_API_KEY = "store/SHIPPING_API_KEY"

[profiles.test]
DATABASE_URL = "store/test/database"
SHIPPING_API_KEY = "store/test/shipping"
```

`clavigo run -- npm run dev` selects `[env]`. `clavigo run --profile test -- npm test` selects **only** `[profiles.test]`. Create the test secrets first. Missing profiles or unavailable secrets stop the launch.

A name mapped anywhere in this manifest comes from the selected table or is absent. If you omit `DATABASE_URL` from `test`, an exported production `DATABASE_URL` cannot fill the gap.

- Default launches inherit other shell variables except `CLAVIGO_*`.
- Named profiles inherit only `HOME`, `PATH`, `LANG`, `TERM`, `TMPDIR`, `USER`, `SHELL` and `TZ` when not managed by the manifest. Set other required variables explicitly. For example, `clavigo run --profile test -- env NODE_ENV=test npm test`.

The nearest `clavigo.toml` in the current directory or its parents wins. A broken or symlinked manifest stops discovery. Run from a trusted checkout. Check the displayed manifest, executable, names, paths and versions. Type `disclose` within one minute to authorize one launch, or `deny` to record a refusal. Enter alone cancels. The deadline limits the decision, not the process lifetime or the provider credential. A rotation during review cancels the entire launch. Each launch requires a master password and a decision in the same terminal. This uses the vault directly, even when the standalone broker is locked. It does not work inside a connected session or with `CLAVIGO_PASSWORD_FD`.

A profile is not a sandbox. Applications can read files under `HOME`, reload `.env` files, use credentials passed in arguments and retain any values they receive. Use a separate account and [brokered access](ACCESS.md) for untrusted agents.

### Retire the old file

Move the original outside the checkout temporarily, unset any exported copies, then exercise the application before deleting your old file. A framework may still load `.env.local` or require a file even if the variables are set. Keep a [recoverable vault backup](#recover-without-reviving-access). If a key reached source control, rotate it at the provider. Import cannot revoke earlier copies.

## Consolidate existing projects

Run `clavigo secrets consolidate shared/shipping --within .` from a trusted terminal to choose a group of identical dotenv values. For each file, enter a prefix for the other variables or press Enter to skip it. Select at least two different application directories. Equal values are candidates, not evidence that projects should share future rotations.

This previews the mappings. Repeat with `--apply` to make a fresh selection, inspect **all** variables being imported and explicitly confirm. Original dotenv files remain untouched. Compare against the explicit form below if you already know the files and variables.

`clavigo scan ~/projects` reads `.env`, `.env.*` and `clavigo.toml` files offline. It groups identical literal values and flags names with conflicting values. These are candidates, not proof of shared ownership. Group numbers apply only to this scan. `--json` includes filenames, variable names and mappings but no values or hashes. Treat the report as private.

The scan skips symlinks, example files, `.git`, `.clavigo`, `.venv`, `node_modules` and `vendor` subdirectories. It reports skipped and malformed files. Select a smaller directory if the inventory limit is reached. Use trusted trees and avoid concurrent edits.

`clavigo scan ~/projects --compare` adds a password-authenticated comparison against the current `value` fields of your standalone vault. It reports matches and missing or deleted manifest paths. This comparison is not exposed to remote clients. To see references to one path alongside its metadata, use `clavigo secrets inspect shared/shipping --within ~/projects`. These are current local file references, not proof of execution or a complete inventory of other machines.

For two applications without manifests, choose a new shared path, then give one **prefix, source file and variable** per application:

```sh
clavigo secrets consolidate shared/shipping \
  store store/.env SHIPPING_KEY \
  inventory inventory/.env TOKEN
```

This previews mappings only. Repeat with `--apply` to read the files again and import. The selected values must match exactly. Other variables stay separate, such as `store/DATABASE` and `inventory/DATABASE`. Each new manifest goes beside its source. All vault paths must be new and, on a direct connection, within the delegated prefix. The combined values must fit in 64 KiB. No original file is deleted. Clavigo rechecks every source and manifest destination before publishing the first file. If another application has created a manifest since preview, inspect it and preview again. Never delete an unexpected manifest to force an import.

**If publication stops midway**, don’t rerun `--apply` immediately. The database and project directories cannot commit together. A local rollback can leave references without secrets; a remote commit can leave secrets without references. Compare each proposed manifest with `clavigo secrets list` before launching an application. Keep the original dotenv files until every application works.

### Share a credential already in the vault

After importing the store’s file, [check the paths](#check-what-is-in-the-vault) before setting up inventory. Matching variable names don’t establish that the applications should use the same account. Even identical values may need separate rotation schedules or permissions.

If both projects should use the same shipping account but different databases, store only the new database URL with `clavigo secrets set inventory/database`. Create `inventory/clavigo.toml` with these references:

```toml
[env]
DATABASE_URL = "inventory/database"
SHIPPING_TOKEN = "store/SHIPPING_API_KEY"
```

The applications can use different variable names for the same key. If inventory already has a manifest, edit its existing mapping instead of adding a second assignment.

Check every profile before moving a shared secret. A move leaves the old path in each manifest. Update those mappings before the next launch. Rotation at the same path needs no edit.

To include a known string setting from structured configuration, use `clavigo scan . --field shipping.token`. It checks that exact nested key in `.json`, `.toml`, `.yaml` and `.yml` files alongside the ordinary dotenv scan. Append `--compare` to look for remaining copies of a vault value. Only the requested field name is printed. The scanner does not interpret arrays, dotted literal keys, YAML aliases, tagged values or multiple YAML documents. Unsupported documents can be skipped. It never rewrites these files. Structured configuration is not scanned by default.

`scan DIRECTORY --compare` also reports paths with a `value` field that have no manifest reference in the selected tree. They may still have consumers elsewhere. Do not delete them based on a scan alone.

Run `clavigo vault check` on the host to verify the database layout, key, SQLite integrity and foreign keys. It flags machine certificates within seven days of expiry, global API grants and permanent unlimited grants for review. It does not authenticate every encrypted version or change permissions.

## Organize secrets

A **secret** stores values. A **resource** selects a field or a managed key version and defines how it can be used. A **grant** authorizes an operation on that resource. Paths organize secrets; they never confer permissions.

```text
builds
bakery/shipping
bakery/shipping/test
inventory/database
providers/openai/dev
```

Paths are case-sensitive. Use `/` between segments. Leading or trailing slashes, empty segments, `.` and `..` are invalid. Folders are implied: `bakery/shipping` can hold its own secret and have descendants. No project or workspace is required. A move changes the path while preserving the stable ID, version history and bindings.

The [short API setup](ACCESS.md#register-the-origin-once) creates a secret and a binding with the same name. They remain distinct: `clavigo secrets set builds` rotates the value, while `clavigo resources remove builds` removes the route without deleting the value. Do not repeat registration to rotate a key.

## Check what is in the vault

`clavigo secrets list` shows paths, current versions and deletion state. To narrow the list, supply a prefix:

```console
$ clavigo secrets list store
PATH                    VERSION  STATE
store/DATABASE_URL      1        active
store/SHIPPING_API_KEY  2        active
```

`clavigo secrets inspect store/SHIPPING_API_KEY` shows field names, the description if present and broker resources. `Broker resources: none` does not mean the secret is unused. Local application mappings live in `clavigo.toml` outside the vault.

`clavigo secrets history store/SHIPPING_API_KEY` lists versions newest first, with UTC creation times and field names. None of these commands prints secret values.

For automation, append `--json`. `list` and `history` return one JSON array each; `inspect` returns one object including the stable secret ID. An empty list is `[]`. A missing path for `inspect` or `history` is an error. For command syntax without opening a vault, run `clavigo secrets --help`.

## Managed Ed25519 keys

To replace a test key without losing the public key for older signatures, use a disposable vault on the host. Do not provision release credentials.

```sh
clavigo keys generate bakery/demo --type ed25519
clavigo secrets inspect bakery/demo
clavigo keys public bakery/demo 1
clavigo keys rotate bakery/demo
clavigo secrets history bakery/demo
clavigo keys revoke bakery/demo 1
clavigo keys retire bakery/demo 2
```

Rotation creates fresh key material and retires the previous active version. A retired version can be revoked. Neither state can return to active through the CLI. `keys public` prints PEM for the specified version or the latest version, even if revoked. Check its state separately. Local revocation cannot notify external verifiers.

Managed keys cannot be borrowed, bound to HTTP or disclosure resources, moved, deleted, overwritten or rolled back through ordinary secret commands. The vault encrypts the seed separately from ordinary fields. This is a software restriction: the host administrator, unlocked process and holder of the database and unlock key remain trusted. `vault backup` removes encrypted signing seeds from the snapshot. Restoring a current-schema snapshot revokes all managed versions locally, even after activation. Public keys remain available. Generate replacement versions with `keys rotate` and authorize their public keys independently. A raw database copy bypasses these recovery safeguards.

### Sign a test receipt without sharing the key

A bakery wants to verify the exact bytes of a receipt later, even without a vault. Use a disposable [standalone setup](README.md#standalone-setup) with the broker locked. Use two fresh terminals under that account with `clavigo` on `PATH`. This tests the workflow, not separation from a process running as you.

**Requester terminal.** For this rehearsal only, first act as the vault owner. Create a dedicated key and register one version. `unlock` makes it available for requests, not for unreviewed signing.

```sh
work=$(mktemp -d) && cd "$work"
clavigo keys generate bakery/receipts --type ed25519
clavigo keys public bakery/receipts 1 > receipts.pem
clavigo resources add receipts --key bakery/receipts --version 1 --sign
clavigo unlock receipts
printf 'Order 42: two loaves\n' > receipt.txt
clavigo keys sign receipts receipts.pem < receipt.txt > receipt.sig
```

Leave the request running. The broker receives the exact 1–65,536 bytes, including any final newline. Its audit records the SHA-256 digest. Do not submit confidential material. The CLI checks the result against the selected public key before writing the 64-byte binary signature to stdout.

**Operator terminal.** Prepare the expected receipt independently. This shell does not inherit `$work`. Run:

```sh
review=$(mktemp -d)
printf 'Order 42: two loaves\n' > "$review/expected.txt"
printf '%s\n' "$review/expected.txt"
clavigo keys public bakery/receipts 1
clavigo access review
```

Check the request ID, recipient `local`, resource, key path, version and public key against the export. Enter the absolute path printed above, not a path supplied by the requester. The terminal checks the length and digest. Type `sign` only after a match, or `deny` to refuse. A mismatch sends no decision. The request can be reviewed again until it expires.

**Requester terminal.** After a successful exit, lock the broker and verify offline:

```sh
clavigo lock
clavigo keys verify receipts.pem receipt.sig < receipt.txt
```

A different receipt must fail. Trust the public key independently: a valid signature does not establish who owns the key, whether it has since been revoked or whether a software release is authorized. A detached signature is reusable. Never register a TUF role or other policy-restricted key for arbitrary detached signing.

On an explicit broker, register the binding on the vault host and serve it with `clavigo serve receipts` and [terminal review](README.md#operator-authentication). Use a private socket or [direct connection](DIRECT.md), not an API gateway. Deliver only the authenticated public key to the requester. To switch versions, remove the old resource, explicitly bind the new version and restart the broker. Rotation, retirement or revocation blocks outstanding signatures, not verification of old ones.

### Restrict a disposable key to one TUF role

Suppose a bakery publishes a small inventory tool. A key that signs its update metadata must not also sign receipts. In a disposable vault, create `targets.json` outside the checkout. Replace `UNTIL` with a future UTC time within 90 days, in `YYYY-MM-DDTHH:MM:SSZ` format.

```json
{"repository":"bakery/store","role":"targets","prefix":"store_","until":"UNTIL"}
```

```sh
clavigo keys generate bakery/targets --type ed25519 --tuf targets.json
clavigo secrets inspect bakery/targets
clavigo resources add packages --key bakery/targets --version 1 --tuf
clavigo keys public bakery/targets 1 > targets.pem
```

The example above is local only. For a direct broker, pair the build machine first and use `clavigo resources add packages --key bakery/targets --version 1 --tuf --requester builds` **instead**. This pins the enrolled name and certificate. Only that machine’s parent connection can request review. Sessions, other machines and local clients cannot use the binding. Approval requires an operator on a different paired machine, not a local confirmation. Revocation blocks pending requests. Replacing the certificate requires a fresh binding. Existing TUF bindings without a requester no longer accept direct requests.

`--sign` cannot bind this key. Use separate policy files and keys for `snapshot` and `timestamp`, omitting `prefix`. There is no online `root` role. Rotation requires `keys rotate PATH --tuf POLICY` with the same repository, role and prefix, plus a new binding and independent authorization of the new public key. The deadline stops new signatures; it does not invalidate existing metadata or remove a key from the trusted root.

Use the same `keys sign` and `access review` workflow as for receipts, with the canonical TUF `signed` object as input. For remote approval, use a different paired machine. The broker checks the signed `repository` extension, role, spec version used by the bundled go-tuf, increasing metadata version, UTC expiration and SHA-256 file records. Targets must use flat names with the approved prefix and no delegations. Snapshot and timestamp each reference one child with a version, length and digest. Maximum lifetimes are 90 days for targets, 14 days for snapshot and 48 hours for timestamp.

Check the build, repository, commit and exact content independently. The signed repository field is not proof of who built an artifact. Signing consumes the version even if collection fails. Inspect the audit before proceeding. After recovery, reconcile versions with independent published records before authorizing replacement keys. See the [disposable three-role test](../integration/tuf_sign_test.go).

## Store and rotate

```sh
clavigo secrets set openai --description 'Development project'
clavigo secrets move openai providers/openai/dev
```

`secrets set` prompts without echo on a terminal. Piped input is exact, including trailing newlines; a newline makes a bearer token invalid. Input is limited to 64 KiB. For named fields, `put PATH --json` accepts a single object of nonempty strings, such as `{"username":"demo","password":"example"}`. Use letters, digits, `_` and `-` for field and resource names, starting with a letter or digit.

Each `secrets set` replaces **all fields** and appends a version. A write that breaks an existing binding fails. `clavigo secrets rollback providers/openai/dev 1` copies version 1 into a new version. Neither command changes the key at the provider. Rotate there first, update Clavigo, verify a fresh request and revoke the old key.

### What changes when you rotate?

`clavigo secrets inspect PATH` counts unexpired, unspent grants that pin a version or follow rotation. Counts describe stored permissions, not proof that a client can currently authenticate. The last project disclosure time is a recorded handoff, not proof that the application ran. Check local file references separately with `--within DIRECTORY`.

Suppose a fixed GET called `models` and a plaintext resource called `sdk` both use version 3 of the same secret. A client has approval for `models` and a second client already collected the key through `sdk`.

| Operator action | Unused approval for `models` | Copy already held by the SDK |
| --- | --- | --- |
| Move the secret to another path | Still valid: the secret ID is unchanged | Unchanged |
| Write version 4 | Invalidated, even if only another field changed | Still usable if the provider accepts it |
| Roll back to version 3 | Still invalid: rollback creates version 5 | Still subject to the provider’s rules |

A rollback cannot reactivate a provider key that has been revoked. Check the upstream account before restoring an older value.

## Bind one field

```sh
clavigo resources add models --secret providers/openai/dev --field value --get https://api.openai.com/v1/models
clavigo resources list
```

This creates a fixed GET, not a grant. Only if an application must receive the key itself, create a **separate** binding with `clavigo resources add sdk --secret providers/openai/dev --field value --borrow`. Serve it alone, never alongside `models`. The endpoint must be HTTPS without user info, query or fragment. Keep secrets out of paths, descriptions, field names and URLs: this metadata is readable in SQLite.

Use `clavigo unlock models` in standalone mode or `clavigo serve models` with [explicit settings](README.md#broker-settings). The server reads the current version for each new request. Rotation invalidates version-pinned grants and prevents approval of stale requests. For [scoped API resources](ACCESS.md), use `clavigo resources add NAME HTTPS_ORIGIN` to create a new same-named secret or `clavigo resources add NAME --secret PATH [--field FIELD] --https HTTPS_ORIGIN` to bind an existing one. The field defaults to `value`. A scoped binding serves both [`clavigo curl`](ACCESS.md#call-an-api-from-the-terminal) and ordinary HTTP clients. Scoped API and direct project grants can explicitly follow rotation. Fixed GET and one-shot workload disclosures cannot. Moving a path preserves bindings. To change a destination, unbind and recreate the resource, then restart its broker.

`clavigo resources remove sdk` removes that binding and its outstanding grants. Unbind all dependents before `clavigo secrets delete PATH`. Deletion is reversible with `clavigo secrets restore PATH`; it does not erase historical ciphertext or recreate bindings.

## Recover without reviving access

![A backup and its separate key restore versions and bindings to a new database. Grants are absent and serving stays disabled until review and activation.](figures/vault-recovery.svg)

Suppose you backed up on Monday and removed an `sdk` disclosure on Tuesday. Restoring Monday’s snapshot on Wednesday brings back the binding. No old grant works, but after activation a client could ask for a new disclosure. Remove `sdk` from the restored vault **before** activating it. `--reviewed` records your decision; Clavigo cannot infer Tuesday’s change from Monday’s backup.

1. Run `clavigo vault backup /private/backup.clavigo` to create a new authenticated, encrypted snapshot. The broker can stay online. This implementation holds the snapshot in memory and caps it at 128 MiB.
2. On the recovery host, point `CLAVIGO_KEY_FILE` at the separately recovered key file (the original master password is also required for a wrapped key) and `CLAVIGO_VAULT` at a **new** database path. Run `clavigo vault restore /private/backup.clavigo`.
3. Run `clavigo resources list`. Check every destination and disclosure against current policy. Remove stale bindings and replace credentials revoked since the snapshot. Review client, context and operator settings separately; the backup excludes them. Neither sessions nor standing grants are restored.
4. Run `clavigo vault activate --reviewed`. Reconfigure [client and operator identities](README.md#broker-settings) for this recovered database, **without running `init`**. Start `clavigo serve NAME [NAME ...]` with the recovered paths. Activation allows serving but supplies no permissions. Issue new grants only after review.

To rehearse this scenario on Linux, run `GOPROXY=off sh integration/recovery.sh` from the repository root with Go dependencies cached, OpenSSL, rootless Podman and `docker.io/nginxinc/nginx-unprivileged:stable-alpine` already available. The [drill](../integration/recovery.sh) destroys the source container before restoring in a fresh one. It uses a protected key, the separately preserved operator file and the same test client. The harness supplies a disposable password to administrative processes through a file descriptor; its test mounts are not a deployment recipe. The old session must fail authentication, and the original client must be denied until a fresh grant permits exactly one HTTPS read. Both containers share a host kernel; repeat on a separately provisioned host before relying on recovery.

Setting the two explicit recovery paths does not switch the default standalone vault. Keep them set for administration of the restored database. Never replace a live database with an old copy: that can replay consumed grants.

## Review access history

```bash
clavigo audit
clavigo audit --action deny
clavigo audit --action use --json
clavigo audit --secret shared/shipping --since 24h
clavigo audit --project bakery --action use --json
```

Filters combine. `--secret` takes an exact current vault path, not a prefix. It follows the stable ID across moves and versions, including disclosures that shared a launch. `--project` matches a recorded session project name, not a directory or a manifest path. It does not infer a project from a credential name. Neither filter guesses missing associations in older events. If investigating a possible incident, also check the unfiltered time window and correlate launches, request IDs and grants.

Events are ordered by local sequence number, with UTC timestamps. `--json` emits one object per line. `--action` matches one exact event type.

| Question | What to match |
| --- | --- |
| Which credentials went together? | Personal `disclose` rows with the same `detail.launch`. Match `object` (`SECRET_ID@VERSION`) to the ID from `secrets inspect PATH --json`. |
| Was an approved handoff consumed? | `authorize` and `spend` with the same `RESOURCE/REQUEST_ID`. |
| Did the broker sign a message? | Match `authorize` and `sign` by `RESOURCE/REQUEST_ID`, recipient, version and SHA-256. A `sign` event does not prove delivery. |
| What used a grant? | `grant`, `use` and `revoke` share `RESOURCE/GRANT_ID`. Each `use` records the method and actual credential version. `uses: -1` means unlimited. |
| Was access refused? | `deny` records explicit decisions. `expired` records a personal review that timed out. Cancellation, wrong passwords, automatic policy rejections and abandoned broker requests are not logged as operator decisions. |

For remote decisions, match the `review` event (`actor` is `owner`, `subject` is the reviewing machine) to the decision by its resource and request ID. The decision’s `actor` is the recipient, not the approver. A different machine does not prove a different human. `review_until` bounds a decision; `expires` bounds permission. Neither expires a copied credential. A committed event precedes dispatch or release: it does not prove a program started or a provider completed an operation.

Audit metadata is readable and mutable. Commands are encrypted separately and decrypted by `audit`. Treat terminal output and JSON exports as sensitive. Sequence numbers are local to one database history; restoring a backup also restores its history.

### Investigate a suspicious launch

Start with `clavigo audit --summary --since 1h`. It distinguishes plaintext handoffs from brokered operations and signatures without opening recorded commands. Narrow the [incident summary](SESSIONS.md) with `--secret shared/shipping` to see which versions were involved. A recorded handoff does not prove the application started or the upstream accepted a request.

Look at `clavigo audit --action disclose --json` for personal launches or `clavigo audit --action spend --json` for broker handoffs. Check the actor, time, `object`, `detail.version` and `detail.command`. For a personal launch, check **all** entries with the same `detail.launch`. These credentials were authorized together.

By default, `run` records the executable basename, including custom tools. To include arguments, put this in the operator’s private `audit.toml` beside the vault database (`~/.clavigo/audit.toml` for standalone use), with permissions `0600`:

```toml
commands = "redacted"
```

| Setting | `npm run dev` | `git push origin main` | `sh -c '…'` |
| --- | --- | --- | --- |
| `executable` (default) | `npm` | `git` | `sh` |
| `redacted` | `npm run dev` | `git push origin main` | `sh -c …` (script included) |
| `off` | No command context | No command context | No command context |

**Only known credentials in this launch are masked.** A supplied value in `--token=VALUE` becomes `--token=[redacted]`. An unrelated password, URL, script or personal data stays visible, regardless of the option name. Clavigo checks exact, URL-escaped and common Base64 representations, not arbitrary transformations. It does not decrypt the rest of the vault. Commands are display text, not shell instructions. Oversized display strings are replaced rather than truncated.

Personal launches read the policy each time. Restart a disclosure broker after changing it. The policy is not part of `clavigo.toml` or the database backup.

Both `run` paths warn locally on stderr about matching arguments, even with logging off. With logging enabled, `detail.credential_in_argv` flags the affected version. The broker can only check the command information it receives. Short values can match by coincidence.

For `borrow`, the client reports at most the executable basename unless you explicitly [allow reporting arguments](WORKLOADS.md#report-a-command). Reports are marked `detail.client_reported`. A requester can omit or misrepresent them. **Neither a report nor a handoff proves execution or theft.** Compare provider activity with the timeline. If exposure is plausible, revoke or rotate the affected credentials at the provider; locking Clavigo cannot recall a copy.
