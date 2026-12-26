# Changelog

[Downloads and verification](RELEASES.md) · [Roadmap](PLAN.md)

## Unreleased

### Use a private API broker from another machine

- [Connect once](ARCHITECTURE.md#remote-api-clients) with `clavigo connect HTTPS_ORIGIN TOKEN_FILE`. New shells use the saved broker and token file path. Clavigo verifies the connection before saving it and never replaces an existing standalone setup.
- Check identity, request and list permissions, start sessions and make scoped API calls over HTTPS. The broker still checks each operation and charges the same grant budget as a local call. A connection failure never switches to a local vault.
- [Enroll a client certificate at the gateway](ARCHITECTURE.md#enroll-a-client-at-the-gateway) and pass its PEM file as the third argument to `connect`. When configured, the CLI requires TLS 1.3 and refuses to send the bearer if the gateway does not request the certificate.

**Boundary:** The gateway sees client tokens, requests and responses. It verifies the client certificate; the broker authenticates the bearer. Keep plaintext borrowing and vault operations off this gateway.

### Share one vault across machines

- [Connect directly](DIRECT.md) with a pinned broker certificate, enrolled machine certificate and matching bearer. Operators can revoke a machine without restarting the broker.
- Delegate import, metadata and rotation under a vault prefix. Run an unchanged application on another machine using only the reference file and a separately approved borrowing grant.
- Limit launches by time, count, profile or session. Choose whether a grant follows rotation. Inspect and revoke permissions with the existing access and grant commands.
- Filter audit history by actor, elapsed time or recorded argument exposure. Remote audit requires separate vault-wide permission.

**Breaking change:** Requires schema 4. Older vaults and snapshots are rejected, not migrated. Backups exclude machine enrollments and borrowing grants. Use disposable credentials.

## v0.1.0-alpha.1 — tagged 2026-12-26

[Source tag](https://github.com/Brandl/clavigo/tree/v0.1.0-alpha.1) · No published binaries for this tag.

### Manage credentials locally

- Import literal `.env` assignments under a chosen vault path. Launch existing applications from reference-only `clavigo.toml` mappings, with separate named profiles.
- Share credentials across projects, inspect version history, rotate or roll back values, and restore encrypted snapshots without reviving grants or sessions.

### Control access

- Approve, narrow or deny HTTP operations. Limit grants by method, path, duration and use count. Revoke access without handing the caller the upstream credential.
- Approve a single plaintext handoff to a process or Linux tmpfs file. Review credential versions and decisions in the audit history, with optional encrypted command details.

**Compatibility:** Requires vault schema 3. Older vaults and snapshots are rejected, not migrated. Use disposable credentials only.
