# One vault, two machines

The store and inventory applications need the same shipping key. Give each machine its own token and certificate. Copy the reference file between projects, not the `.env`. Rotate the key once. Each approved launch gets the new value if its operator chose to follow rotation.

Use disposable credentials. This requires schema 4 on a fresh installation. It is **not** an upgrade procedure for an existing vault.

## Connect directly

```text
store ─────── TLS 1.3, store certificate + store token ──────┐
                                                           ├─ clavigo server start ─ vault
inventory ── TLS 1.3, inventory certificate + own token ────┘                    ↑
                                                                    host operator
```

Unlike the [API gateway](ARCHITECTURE.md#remote-api-clients), this listener terminates TLS inside Clavigo. Do not give the server key to a reverse proxy. Restrict connectivity to trusted clients on a private network. The server requires both a registered certificate and the corresponding bearer. A certificate proves key possession, not the identity of a process or physical computer.

1. On a fresh host, configure `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` as distinct absolute paths in private directories. Run `clavigo server init`. The host account can read the unattended key. Protect it separately from snapshots.
2. Provision a separate TLS leaf and key on each participant. Use a server DNS SAN matching the broker hostname and `serverAuth` on the host; use `clientAuth` on each workstation. Use non-CA leaves with explicit usages. Keep each certificate and its private key together in an owner-only PEM file. Exchange **only public leaf certificates**, verifying fingerprints independently. Protect the pinned files against replacement.
3. Provision `CLAVIGO_CLIENTS` on the host as a JSON object mapping `store` and `inventory` to distinct random bearer tokens using a service secret. Deliver each token separately to its machine in a private file. Never reuse gateway credentials. Configure the host as follows, without `CLAVIGO_SOCKET`, a proxy listener or operator listener:

```sh
clavigo server machines enroll store /keys/store.crt --manage shared/shipping
clavigo server machines enroll inventory /keys/inventory.crt
export CLAVIGO_TLS_LISTEN=10.10.0.5:8443
export CLAVIGO_TLS_FILE=/keys/server.pem
clavigo server start
```

With no resource names the broker serves projects only. To serve registered APIs too, supply their names and configure [operator review](ARCHITECTURE.md#server). Machine enrollment alone gives no management or project borrowing rights. Check existing API policies before enrollment: matching global and contextual API grants still apply.

On each fresh workstation, use its own files:

```sh
clavigo connect https://vault.example.com:8443 "$HOME/.keys/client" \
  "$HOME/.keys/machine.pem" "$HOME/.keys/server.crt"
clavigo status --json
```

Verify the expected identity and `enrolled: true`. The fourth argument pins the exact server leaf **and** requires hostname verification. Explicit environments use `CLAVIGO_BROKER`, `CLAVIGO_CLIENT_TOKEN_FILE`, `CLAVIGO_MACHINE_FILE` and `CLAVIGO_SERVER_CERT` together. No automatic fallback or offline credential cache.

## Import and authorize

On the store machine, from `/work/store`, import a file containing just `SHIPPING_KEY`. Share only `clavigo.toml` with `/work/inventory`.

```sh
clavigo secrets import shared/shipping .env
clavigo secrets list
clavigo secrets inspect shared/shipping/SHIPPING_KEY
```

`--manage` permits metadata, import, put, rollback, move, delete and restore at the prefix and its descendants. Both ends of a move must be in scope. A manager can change what applications receive; do not grant this to an ordinary borrower. The remote transaction commits before local manifest publication. After interruption inspect the vault before retrying. Import leaves the original file alone.

On the host, use a trusted terminal to review each exact mapping. Enter `disclose` only after verifying the recipient, variables, versions and limits. The default is **one launch within five minutes**, pinned to the reviewed versions. Here both machines receive ten launches within an hour:

```sh
clavigo access grant --borrow store /work/store --duration 1h --uses 10 --follow-rotation \
  SHIPPING_KEY=shared/shipping/SHIPPING_KEY
clavigo access grant --borrow inventory /work/inventory --duration 1h --uses 10 --follow-rotation \
  SHIPPING_KEY=shared/shipping/SHIPPING_KEY
```

On each workstation run `clavigo access list` then `clavigo run -- npm start`. Rotate on the store machine with `clavigo secrets put shared/shipping/SHIPPING_KEY`. Check `clavigo secrets history shared/shipping/SHIPPING_KEY`. Restart both applications. Running processes retain previous values.

- Use `--profile NAME` on the grant and launch for a named profile. Specify every `VARIABLE=PATH` in one grant. Changes require a new approval. Moving or deleting a referenced secret removes the grant. Only the `value` field is delivered, up to 256 variables and 64 KiB of values combined.
- `--duration permanent --uses unlimited` permits repeated handoffs until revocation. Without `--follow-rotation`, changing any version invalidates the grant. With it, replacements **and rollbacks** are eligible.
- For a working session, start `clavigo shell`, check `clavigo status --json` inside it and have the operator specify `--session ID` on the grant. The deadline cannot exceed session expiry. Sessions never inherit machine borrowing, management or audit access.
- The client **reports** the canonical directory, profile and executable. They are not verified workload identities. An enrolled client can claim the approved mapping and retain plaintext. Do not share the parent account, key or token with untrusted workloads. Expiry stops future handoffs, not use of previously copied credentials.

## Investigate and revoke

Use `clavigo access list --all` and `clavigo access revoke ID` on the host. `clavigo server machines revoke inventory` blocks subsequent authentication and removes its sessions and project grants. A retired name and certificate cannot be enrolled again in that vault. Provision a new identity before certificate expiry. Rotate provider credentials if a recipient may have retained them.

```sh
clavigo vault audit --identity inventory --action disclose --since 24h --json
clavigo vault audit --exposures
```

Remote audit requires separate `--audit` at enrollment. It allows **vault-wide decrypted history**, not just the management prefix. Identity is the exact recorded actor; query a session as `session:ID`. Exposure filtering finds recorded argument matches only. Remote project launches report at most the executable basename, not arguments. A disclosure records a committed handoff, not proof the child ran. Remote reports are buffered up to 8 MiB; narrow large queries or inspect locally.

Backups exclude machine registrations, sessions and grants. Review recovery settings and issue fresh identities before reopening access. Keep recovery keys and host access independent of this service.
