# Managing the vault

[Documentation](README.md) · [API access](ACCESS.md) · [Security](SECURITY.md)

Run these commands on the broker host. Anyone who can unlock the database can manage all credentials without an operator review. Give workloads only their own client token and access to the broker socket. Keep the database, vault key and operator file outside client mounts and source repositories.

## Initialize once

For a single trusted account, [standalone setup](README.md#standalone-setup) creates `~/.clavigo/vault.db` and `~/.clavigo/vault.key`. The master password protects a randomly generated 256-bit vault key. The same password derives a separate terminal review key. Replacing the operator file cannot unlock the vault. Do not run `vault init` again.

Vault administration prompts on the controlling terminal, leaving stdin available for piped secret values. In standalone mode, `clavigo unlock` asks which resources to serve and starts a [time-limited broker](README.md#check-what-is-running). Administration still requires the master password. Client calls use their client or session token, never the master password.

For trusted automation, `CLAVIGO_PASSWORD_FD` can name an inherited descriptor numbered 3 or higher. Standalone initialization, vault administration and broker startup can read one password line from that descriptor instead of prompting. For unattended unlock, supply resource names explicitly; the picker needs a terminal. `review` always requires a trusted terminal. Pass the descriptor number, never a password, in the environment. Client commands reject this setting. Do not supply the descriptor to applications or requesting agents.

For explicit administration, set `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` to absolute file paths in separate, private directories. Run `clavigo vault init`. This unattended mode creates a SQLite database and an **unwrapped** random 32-byte key, both owner-only, without replacing existing files. Back up the key separately. The operator password cannot recover it.

## Organize secrets

A **secret** stores values. A **resource** selects one field and defines how it can be used. A **grant** authorizes an operation on that resource. Paths organize secrets; they never confer permissions.

```text
builds
bakery/shipping
bakery/shipping/test
inventory/database
providers/openai/dev
```

Paths are case-sensitive. Use `/` between segments. Leading or trailing slashes, empty segments, `.` and `..` are invalid. Folders are implied: `bakery/shipping` can hold its own secret and have descendants. No project or workspace is required. A move changes the path while preserving the stable ID, version history and bindings.

The [short API setup](ACCESS.md#register-the-origin-once) creates a secret and a binding with the same name. They remain distinct: `clavigo secrets put builds` rotates the value, while `clavigo resources unbind builds` removes the route without deleting the value. Do not repeat registration to rotate a key.

## Store and rotate

```sh
clavigo secrets put openai --description 'Development project'
clavigo secrets move openai providers/openai/dev
clavigo secrets list providers/openai
clavigo secrets inspect providers/openai/dev
clavigo secrets history providers/openai/dev
```

`put` prompts without echo on a terminal. Piped input is exact, including trailing newlines; a newline makes a bearer token invalid. Input is limited to 64 KiB. For named fields, `put PATH --json` accepts a single object of nonempty strings, such as `{"username":"demo","password":"example"}`. Use letters, digits, `_` and `-` for field and resource names, starting with a letter or digit.

Each `put` replaces **all fields** and appends a version. A write that breaks an existing binding fails. `clavigo secrets rollback providers/openai/dev 1` copies version 1 into a new version. Neither command changes the key at the provider. Rotate there first, update Clavigo, verify a fresh request and revoke the old key.

### What changes when you rotate?

Suppose a fixed GET called `models` and a plaintext resource called `sdk` both use version 3 of the same secret. A client has approval for `models` and a second client already collected the key through `sdk`.

| Operator action | Unused approval for `models` | Copy already held by the SDK |
| --- | --- | --- |
| Move the secret to another path | Still valid: the secret ID is unchanged | Unchanged |
| Write version 4 | Invalidated, even if only another field changed | Still usable if the provider accepts it |
| Roll back to version 3 | Still invalid: rollback creates version 5 | Still subject to the provider’s rules |

A rollback cannot reactivate a provider key that has been revoked. Check the upstream account before restoring an older value.

## Bind one field

```sh
clavigo resources bind models providers/openai/dev value https://api.openai.com/v1/models
clavigo resources list
```

This creates a fixed GET, not a grant. Only if an application must receive the key itself, create a **separate** binding with `clavigo resources bind sdk providers/openai/dev value --disclose`. Serve it alone, never alongside `models`. The endpoint must be HTTPS without user info, query or fragment. Keep secrets out of paths, descriptions, field names and URLs: this metadata is readable in SQLite.

Use `clavigo unlock models` in standalone mode or `clavigo server models` with [explicit settings](README.md#broker-settings). The server reads the current version for each new request. Rotation invalidates version-pinned grants and prevents approval of stale requests. For [scoped API resources](ACCESS.md), use `clavigo resources api NAME HTTPS_ORIGIN` to create a new same-named secret or `clavigo resources api NAME PATH [FIELD] HTTPS_ORIGIN` to bind an existing one. The field defaults to `value`. A scoped binding serves both [`clavigo curl`](ACCESS.md#call-an-api-from-the-terminal) and ordinary HTTP clients. Only scoped API grants can explicitly follow rotation. Moving a path preserves bindings. To change a destination, unbind and recreate the resource, then restart its broker.

`clavigo resources unbind sdk` removes that binding and its outstanding grants. Unbind all dependents before `clavigo secrets delete PATH`. Deletion is reversible with `clavigo secrets restore PATH`; it does not erase historical ciphertext or recreate bindings.

## Recover without reviving access

![A backup and its separate key restore versions and bindings to a new database. Grants are absent and serving stays disabled until review and activation.](figures/vault-recovery.svg)

Suppose you backed up on Monday and removed an `sdk` disclosure on Tuesday. Restoring Monday’s snapshot on Wednesday brings back the binding. No old grant works, but after activation a client could ask for a new disclosure. Remove `sdk` from the restored vault **before** activating it. `--reviewed` records your decision; Clavigo cannot infer Tuesday’s change from Monday’s backup.

1. Run `clavigo vault backup /private/backup.clavigo` to create a new authenticated, encrypted snapshot. The broker can stay online. This implementation holds the snapshot in memory and caps it at 128 MiB.
2. On the recovery host, point `CLAVIGO_KEY_FILE` at the separately recovered key file (the original master password is also required for a wrapped key) and `CLAVIGO_VAULT` at a **new** database path. Run `clavigo vault restore /private/backup.clavigo`.
3. Run `clavigo resources list`. Check every destination and disclosure against current policy. Remove stale bindings and replace credentials revoked since the snapshot. Review client, context and operator settings separately; the backup excludes them. Neither sessions nor standing grants are restored.
4. Run `clavigo vault activate --reviewed`. Reconfigure [client and operator identities](README.md#broker-settings) for this recovered database, **skipping `vault init`**. Start `clavigo server NAME [NAME ...]` with the recovered paths. Activation allows serving but supplies no permissions. Issue new grants only after review.

To rehearse this scenario on Linux, run `GOPROXY=off sh integration/recovery.sh` from the repository root with Go dependencies cached, OpenSSL, rootless Podman and `docker.io/nginxinc/nginx-unprivileged:stable-alpine` already available. The [drill](../integration/recovery.sh) destroys the source container before restoring in a fresh one. It uses an unattended key, a new operator and the same test client. The old session must fail authentication, and the original client must be denied until a fresh grant permits exactly one HTTPS read. Both containers share a host kernel; repeat on a separately provisioned host before relying on recovery.

Setting the two explicit recovery paths does not switch the default standalone vault. Keep them set for administration of the restored database. Never replace a live database with an old copy: that can replay consumed grants.

`clavigo vault audit` emits local management, approval and grant consumption events as JSON lines. A scoped grant has one budget across both interfaces. Match the `object` field (`RESOURCE/GRANT_ID`) to see uses of the same grant. A `spend` (plaintext handoff) or `use` (fixed or scoped HTTP) event records authorization before dispatch, not evidence that a provider completed the operation.
