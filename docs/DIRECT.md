# One vault, two machines

The store and inventory applications need the same shipping key. Pair each machine with the vault, then approve what it can use. Copy the reference file between projects, not the `.env`. Rotate the key once. Each approved launch gets the new value if its operator chose to follow rotation.

Use disposable credentials. Use a fresh vault with the current schema. It is **not** an upgrade procedure for an existing vault.

## Connect directly

```text
store ─────── TLS 1.3, store certificate + store token ──────┐
                                                           ├─ clavigo serve ─ vault
inventory ── TLS 1.3, inventory certificate + own token ────┘                    ↑
                                                                    host operator
```

Unlike the [API gateway](ARCHITECTURE.md#remote-api-clients), this listener terminates TLS inside Clavigo. Do not give the server key to a reverse proxy. Restrict connectivity to trusted clients on a private network. The server requires both a registered certificate and the corresponding bearer. A certificate proves key possession, not the identity of a process or physical computer.

**Broker terminal.** On a fresh host, set `CLAVIGO_VAULT`, `CLAVIGO_KEY_FILE` and `CLAVIGO_OPERATOR_FILE` to distinct absolute paths in private directories. Run `clavigo init` once. Keep the protected key and enter the password on the host when starting the broker. Pairing authenticates a machine; it does not split decryption authority. For the project-only example below, `unset CLAVIGO_OPERATOR_FILE` in the serving shell. This does not remove the identity. Provide a trusted server certificate chain and its private key in one owner-only PEM. The non-CA leaf needs `serverAuth` and a DNS SAN matching the broker hostname.

```sh
export CLAVIGO_TLS_LISTEN=10.10.0.5:8443
export CLAVIGO_TLS_FILE=/keys/server.pem
clavigo serve
```

Leave `CLAVIGO_CLIENTS`, `CLAVIGO_CONTEXTS`, the client socket and application proxy unset. With no resource names this serves projects only. To serve registered APIs or [detached signing resources](VAULT.md#sign-a-test-receipt-without-sharing-the-key) too, supply their names and configure [operator review](ARCHITECTURE.md#server). Signing requires terminal review, either on the host or on a paired operator machine.

**Workstation terminal.** Use a fresh account without `~/.clavigo` or explicit Clavigo settings. Confirm the origin with the administrator. The workstation must already trust the server through its system trust store or an independently provisioned CA bundle (absolute path in `SSL_CERT_FILE`). An explicit bundle replaces system roots during pairing. Never disable verification.

```sh
clavigo connect https://vault.example.com:8443
```

Check the displayed short hostname and leave the command running. If the name is unusable or taken, choose a fresh label with `--name NAME`. Give the administrator the code over a trusted channel. To decline, interrupt the request or let it expire after five minutes.

**Administrator terminal on the vault host.** Set the same `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` paths here; a new shell does not inherit the broker terminal's exports. Verify who requested pairing. Use the actual code once, not this example:

```sh
clavigo machines approve 482-719
```

Compare the displayed machine name and full certificate fingerprint with the workstation over a trusted channel **before typing `pair`**. Anything else cancels this review without approving the request. Only the original connection can finish. If interrupted after approval, check `clavigo machines list` and revoke any unexpected or incomplete enrollment before starting again.

**Workstation terminal.** After `Connected`, verify the identity, `enrolled: true` and an empty grant list. Repeat pairing independently for the second workstation. The examples below use `store` and `inventory`.

```sh
clavigo status --json
clavigo access list --json
```

The client generated a one-year Ed25519 machine certificate, its signing key, an independent X25519 recipient key and a random bearer locally. Under `~/.clavigo`, protect `machine.pem`, `recipient.key`, `client`, `server.crt` and `connection.toml` together. The fingerprint you checked covers both public keys. New pairings require protocol v2 on both ends. Existing certificates without a recipient key do not acquire one on upgrade; never invent a replacement or delete an enrollment to force migration. Future shells use the pinned server leaf and still verify the hostname. A changed leaf stops the connection. Coordinate renewal with the administrator; never remove a pin to get past a failure.

Pairing grants no secret, management, audit or signing access. It does not authenticate a human operator or use an offline root. Global and contextual API grants do not apply to paired clients or their sessions. For an API operation, [request a separate grant](ARCHITECTURE.md#verify-access).

## Import and authorize

The store machine needs to import and rotate the shipping credential. In the administrator terminal, grant only that prefix:

```sh
clavigo machines permissions store --manage shared/shipping
```

On the store machine, from `/work/store`, import a file containing just `SHIPPING_KEY`. Share only `clavigo.toml` with `/work/inventory`.

```sh
clavigo import shared/shipping .env
clavigo secrets list
clavigo secrets inspect shared/shipping/SHIPPING_KEY
```

`--manage` permits metadata, import, set, rollback, move, delete and restore at the prefix and its descendants. Both ends of a move must be in scope. A manager can change what applications receive; do not grant this to an ordinary borrower. The remote transaction commits before local manifest publication. After interruption inspect the vault before retrying. Import leaves the original file alone.

On the host, use a trusted terminal to review each exact mapping. Enter `disclose` only after verifying the recipient, variables, versions and limits. The default is **one launch within five minutes**, pinned to the reviewed versions. Here both machines receive ten launches within an hour:

```sh
clavigo access grant --borrow store /work/store --duration 1h --uses 10 --follow-rotation \
  SHIPPING_KEY=shared/shipping/SHIPPING_KEY
clavigo access grant --borrow inventory /work/inventory --duration 1h --uses 10 --follow-rotation \
  SHIPPING_KEY=shared/shipping/SHIPPING_KEY
```

On each workstation run `clavigo access list` then `clavigo run -- npm start`. Rotate on the store machine with `clavigo secrets set shared/shipping/SHIPPING_KEY`. Check `clavigo secrets history shared/shipping/SHIPPING_KEY`. Restart both applications. Running processes retain previous values.

- Use `--profile NAME` on the grant and launch for a named profile. Specify every `VARIABLE=PATH` in one grant. Changes require a new approval. Moving or deleting a referenced secret removes the grant. Only the `value` field is delivered, up to 256 variables and 64 KiB of values combined.
- `--duration permanent --uses unlimited` permits repeated handoffs until revocation. Without `--follow-rotation`, changing any version invalidates the grant. With it, replacements **and rollbacks** are eligible.
- For a working session, start `clavigo shell`, check `clavigo status --json` inside it and have the operator specify `--session ID` on the grant. The deadline cannot exceed session expiry. Sessions never inherit machine borrowing, management or audit access.
- The client **reports** the canonical directory, profile and executable. They are not verified workload identities. An enrolled client can claim the approved mapping and retain plaintext. Do not share the parent account, key or token with untrusted workloads. Expiry stops future handoffs, not use of previously copied credentials.

## Investigate and revoke

Use `clavigo access list --all` and `clavigo access revoke ID` on the host. `clavigo machines revoke inventory` blocks subsequent authentication and removes its sessions and project grants. A retired name and certificate cannot be enrolled again in that vault. Provision a new identity before certificate expiry. Rotate provider credentials if a recipient may have retained them.

```sh
clavigo audit --identity inventory --action disclose --since 24h --json
clavigo audit --exposures
```

`machines permissions NAME` replaces the complete set. Include every permission you intend to retain. Omit all flags to clear them.

On the vault host, `clavigo machines permissions store --operator` allows operator authentication from that machine. It does not authenticate the operator, grant management, audit or disclosure rights, or authorize a session. `machines list` shows `operator`. Clearing the flag or revoking the machine removes this permission. Include any `--manage` and `--audit` permissions you want to keep; the command replaces the whole set.

### Review from a paired terminal

Start the direct broker with named resources and `CLAVIGO_OPERATOR_FILE` configured on the host. On the trusted paired machine, outside any session, run:

```sh
clavigo access review
```

Check the broker address before entering the operator password. Select the request, compare its recipient and scope with what you intended, then approve or deny. For a signature, compare an independently obtained file and key. The terminal identifies requests from the same machine as self-confirmation. Use a separate trusted machine for independent review.

The password and derived key stay on the terminal for this invocation. Do not copy the host operator file. Removing `--operator` stops even an open review at submission; it does not revoke already issued permissions. Project borrowing grants and machine permissions still require host administration.

The optional `--audit` allows **vault-wide decrypted history**, not just the management prefix. Identity is the exact recorded actor; query a session as `session:ID`. Exposure filtering finds recorded argument matches only. Remote project launches report at most the executable basename, not arguments. A disclosure records a committed handoff, not proof the child ran. Remote reports are buffered up to 8 MiB; narrow large queries or inspect locally.

## Testing machine grants

Use a disposable vault, not an existing installation. This example serves an HTTPS resource named `shipping` and a borrow-only resource named `database`, both already registered. Unlike the project example above, the serving process needs the operator file but **must not** have `CLAVIGO_KEY_FILE` or `CLAVIGO_PASSWORD_FD`. Keep the protected key inaccessible to its account. With the direct TLS and vault settings above, start `clavigo serve shipping database` and pair `store` with that broker.

In a separate trusted host terminal, set the vault, protected key and operator file paths. Grant access to the current versions:

```bash
clavigo access grant shipping --machine store --allow 'POST /labels' --duration 15m --uses 3
clavigo access grant database --machine store --borrow --duration 5m --uses 1
```

On the paired machine:

```bash
clavigo access list
clavigo curl https://shipping/labels --json '{"order":42}'
clavigo borrow database --env DB_PASSWORD -- npm run migrate
```

The HTTP grant covers the exact method and path, not the JSON body. The requester contributes to decryption without receiving the provider token. The borrow grant instead lets the paired client decrypt locally. Both need an online broker, not a new operator login per use. An expired permission cannot recall a disclosed password. Rotation, moving a secret, removing a binding and revoking a machine invalidate the grant. Use `access revoke ID` to end it earlier.

These grants cover a machine, not a specific process or project directory. Anyone able to use that machine’s private files can exercise them. This listener does not provide project launches, sessions, remote imports or interactive HTTP approvals. The host still needs full administrative access at issuance; see [the remaining trust assumptions](ARCHITECTURE.md#experimental-envelopes).

Backups exclude pairing requests, machine registrations, sessions and grants. Review recovery settings and issue fresh identities before reopening access. Keep recovery keys and host access independent of this service.
