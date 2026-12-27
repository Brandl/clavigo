# One vault, two machines

The store and inventory applications need the same shipping key. Pair each machine with the vault, then approve what it can use. Copy the reference file between projects, not the `.env`. Rotate the key once. Each approved launch gets the new value if its operator chose to follow rotation.

Use disposable credentials. Use a fresh vault with the current schema. It is **not** an upgrade procedure for an existing vault.

## Connect directly

```text
store ─────── TLS 1.3, store certificate + store token ──────┐
                                                           ├─ clavigo server start ─ vault
inventory ── TLS 1.3, inventory certificate + own token ────┘                    ↑
                                                                    host operator
```

Unlike the [API gateway](ARCHITECTURE.md#remote-api-clients), this listener terminates TLS inside Clavigo. Do not give the server key to a reverse proxy. Restrict connectivity to trusted clients on a private network. The server requires both a registered certificate and the corresponding bearer. A certificate proves key possession, not the identity of a process or physical computer.

**Broker terminal.** Configure `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` as distinct absolute paths in separate private directories. Run `clavigo server init` **only to create a fresh vault**. For a reviewed, activated restore, keep its existing paths and skip initialization. Protect the unattended key separately from snapshots. Provide a trusted server certificate chain and its private key in one owner-only PEM. The non-CA leaf needs `serverAuth` and a DNS SAN matching the broker hostname.

For this project-only service, leave `CLAVIGO_CLIENTS`, `CLAVIGO_CONTEXTS`, `CLAVIGO_SOCKET`, `CLAVIGO_PROXY_LISTEN`, `CLAVIGO_OPERATOR_FILE` and `CLAVIGO_OIDC_ISSUER` unset. Substitute the host’s private address and PEM path:

```sh
export CLAVIGO_TLS_LISTEN=10.10.0.5:8443
export CLAVIGO_TLS_FILE=/keys/server.pem
clavigo server start
```

With no resource names, the vault administrator grants project access on the host. There is no operator listener. To serve APIs or accept signature requests as well, use the [named-resource setup](#serve-named-resources) instead.

**Workstation terminal.** Use a fresh account without `~/.clavigo` or explicit Clavigo settings. Confirm the origin with the administrator. The workstation must already trust the server through its system trust store or an independently provisioned CA bundle (absolute path in `SSL_CERT_FILE`). An explicit bundle replaces system roots during pairing. Never disable verification.

```sh
clavigo connect https://vault.example.com:8443
```

Check the displayed short hostname and leave the command running. If the name is unusable or taken, choose a fresh label with `--name NAME`. Give the administrator the code over a trusted channel. To decline, interrupt the request or let it expire after five minutes.

**Administrator terminal on the vault host.** Set the same `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` paths here; a new shell does not inherit the broker terminal's exports. Verify who requested pairing. Use the actual code once, not this example:

```sh
clavigo server machines approve 482-719
```

Compare the displayed machine name and full certificate fingerprint with the workstation over a trusted channel **before typing `pair`**. Anything else cancels this review without approving the request. Only the original connection can finish. If interrupted after approval, check `clavigo server machines list` and revoke any unexpected or incomplete enrollment before starting again.

**Workstation terminal.** After `Connected`, verify the identity, `enrolled: true` and an empty grant list. Repeat pairing independently for the second workstation. The examples below use `store` and `inventory`.

```sh
clavigo status --json
clavigo access list --json
```

The client generated a one-year Ed25519 machine certificate, its private key and a random bearer locally. Under `~/.clavigo`, protect `machine.pem`, `client`, `server.crt` and `connection.toml` together. Future shells use the pinned server leaf and still verify the hostname. A changed leaf stops the connection. Coordinate renewal with the administrator; never remove a pin to get past a failure.

Pairing grants no secret, management, audit or signing access. It does not authenticate a human operator or use an offline root. Global and contextual API grants do not apply to paired clients or their sessions. For an API operation, [request a separate grant](ARCHITECTURE.md#verify-access).

## Import and authorize

The store machine needs to import and rotate the shipping credential. In the administrator terminal, grant only that prefix:

```sh
clavigo server machines permissions store --manage shared/shipping
```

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

Move the original `.env` outside the checkout and unset exported copies so the application cannot silently use an old value. On each workstation run `clavigo access list` then `clavigo run -- npm start` from the approved directory. Each matching launch spends a use without a new prompt. Rotate on the store machine with `clavigo secrets put shared/shipping/SHIPPING_KEY`. Check `clavigo secrets history shared/shipping/SHIPPING_KEY`. Relaunch both applications through Clavigo. Running processes retain previous values.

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

`server machines permissions NAME` replaces both permissions. Omit both flags to clear them. The optional `--audit` allows **vault-wide decrypted history**, not just the management prefix. Identity is the exact recorded actor; query a session as `session:ID`. Exposure filtering finds recorded argument matches only. Remote project launches report at most the executable basename, not arguments. A disclosure records a committed handoff, not proof the child ran. Remote reports are buffered up to 8 MiB; narrow large queries or inspect locally.

Backups exclude pairing requests, machine registrations, sessions and grants. [Review the restored vault](VAULT.md#review-the-restored-vault) before reopening access. Keep recovery keys and host access independent of this service.

## Serve named resources

To let paired clients request an API grant or a [detached test signature](VAULT.md#sign-a-test-receipt-without-sharing-the-key), register the resources on the vault host first. This example assumes a disposable signing resource named `receipts`. The workstation needs its trusted public key, not the operator file.

**Broker terminal.** Stop the project-only broker if running. Keep the same vault, key and TLS settings. Leave the client socket, proxy, `CLAVIGO_CLIENTS` and `CLAVIGO_CONTEXTS` unset. For terminal review, leave OIDC unset. If there is no review identity yet, create one once in a private directory:

```sh
mkdir -m 700 "$HOME/bakery-review" &&
  clavigo server init --operator "$HOME/bakery-review/operator.json"
```

This creates only the review identity. To use an existing identity, skip creation and substitute its absolute path in **both** terminals. Start the direct broker with only the registered names to serve:

```sh
export CLAVIGO_OPERATOR_FILE="$HOME/bakery-review/operator.json"
clavigo server start receipts
```

**Operator terminal on the vault host.** This shell does not inherit the broker’s exports. For each pending request, use the same operator file, not the vault key:

```sh
CLAVIGO_OPERATOR_FILE="$HOME/bakery-review/operator.json" clavigo access review
```

Check the recipient and [review the exact operation](README.md#operator-authentication). Signing requires terminal review and an independently prepared comparison file. For API-only service, [OIDC](README.md#operator-authentication) is an alternative to the operator file. Neither listener approves project borrowing or machine pairing.
