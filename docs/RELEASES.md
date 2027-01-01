# Alpha builds

[Documentation](README.md) · [Changelog](CHANGELOG.md) · [Security review](CONFIDENTIALITY.md)

**Distribution is on hold.** v0.3 remains source-only. Build from reviewed source and use disposable credentials. Never use official signing keys for a rehearsal. This build uses schema 9.

## Protect an existing service

**Development build:** the operator file format has changed. Do not install over an existing deployment. The paired upgrade below stages identities only; there is no complete schema 9 cutover yet. In particular, keep the previous binary and operator file for older standalone installations. For a service created with an unwrapped key, stop every broker and [update the schema](#upgrade-a-vault) first. Take and verify an encrypted backup. Keep the existing service key and any operator file. Use the actual paths, not copies from another installation.

On the trusted vault host, with no client settings:

```sh
export CLAVIGO_VAULT=/private/data/vault.db
export CLAVIGO_KEY_FILE=/private/service/vault.key
export CLAVIGO_OPERATOR_FILE=/private/review/operator.json
clavigo update --database --protect /private/owner/vault.key
```

Choose a new protected key path in a private directory. If the deployment already has a current-format operator, use its existing file and password. Never use this procedure to replace a legacy operator file. **Only for a service that never had an operator**, choose a new operator file and confirm a password. Do not select an empty path to bypass an existing operator. The host administrator is trusted. This procedure does not enroll an owner from a remote machine.

Use the new protected file as `CLAVIGO_KEY_FILE` for administration and run `clavigo vault check`. The original service key still works. No key, machine, permission or database row is replaced by this conversion. To retire the service key, follow [unattended unlocking](VAULT.md#unattended-unlocking).

### First operator from a paired machine

The following first-registration procedure is only for a legacy direct service with an unwrapped key that **never had an operator**. It registers a reviewer, not a password wrapper for the vault key. The host still needs the service key and an independent recovery copy. Do not use this for password recovery. Older installations may lack a record of prior ownership, so the administrator must check the actual deployment and its history first.

1. Verify the backup, update the schema and confirm the paired machine’s full certificate fingerprint independently. Check `clavigo machines list`. The chosen machine needs `--operator`. For a device with no other permissions, use `clavigo machines permissions desk --operator`. This replaces the entire permission set. Include any management and audit permissions you intend to retain.
2. Stop the broker. Keep its original direct TLS settings, vault and service key. Set `CLAVIGO_OPERATOR_FILE` to a new file in a private directory. On the host terminal, run `clavigo update --database --owner desk` **instead of** the `--protect` command above. The five-minute listener accepts only an enrollment proposal, not normal vault requests or new pairings.
3. On the named paired machine, with a matching client, run `clavigo passwd`. Confirm the broker address and choose the password locally. Send the displayed **operator SHA-256** to the administrator over a separate authenticated channel. Never send the password. A submitted proposal is not an activated identity.
4. On the host, verify the displayed machine certificate again and enter the independently received operator fingerprint. A mismatch, expiry or withdrawn permission blocks enrollment. If interrupted, inspect the operator file and audit before retrying. Never delete an identity to repeat registration.
5. Restart with the enrolled operator file and the intended resources. Verify `clavigo access review` from the paired terminal on a broker configured for terminal review. Registration does not grant management, activate resources or authorize signing.

### Stage grant identities for an existing paired operator

The updater verifies the schema 9 layout, database integrity, activation and service key before accepting connections. The temporary registration listener keeps the verified database connection but not its vault cipher. This does not erase the old service key from disk or change what the normal broker can decrypt.

For an isolated upgrade rehearsal, keep `CLAVIGO_OPERATOR_FILE` pointed at the **original** four-field operator file. Stop the service and use `clavigo update --database --owner desk` with the original enrolled operator machine name. Both the temporary listener and the paired client must use the new build. The host checks the original registration digest and device against the vault. On that machine `clavigo passwd` must request the **existing** password once. If asked to create a password, stop. Compare the migration fingerprint independently as above.

The host creates `CLAVIGO_OPERATOR_FILE`’s sibling with suffix `.scoped` exclusively, preserving the original operator and review TLS identities. The one-time audit marker prevents reissuing authority by renaming the file. On interruption preserve both files and inspect the audit before proceeding. This step does not migrate secrets, replace signing keys, enable scoped execution or remove the old service key. Never delete or overwrite the original installation to retry.

## Update policy

`clavigo update --check [--json]` refreshes signed TUF metadata on demand. It saves verified metadata, not an executable, and does not change the vault. Stable builds select stable releases. Alpha builds also consider newer alphas. Use `--channel stable`, `--channel alpha` or `--version TAG` to select explicitly. Downgrades are refused. Self-update requires a tagged binary. No signed release is available yet.

The updater embeds [TUF root v1](../internal/release/root.json), expiring 2029-12-27 23:02:48 UTC. Its full-file SHA-256 is `2be703b73b7d03760b37ed642de0675d8b17684dcc543bfb116aa5850eb421df`. Compare it with an independently trusted record. The single offline root key authorizes three distinct online keys. Losing that root key before authorizing a successor would require users to establish new trust independently.

**Local vault backups are on by default** (`--backup-vault=true`). A signed install without a schema change creates an encrypted `DATABASE.update-ID.backup` beside the local vault. If migration is required, the migration snapshot below serves as the backup instead. A protected vault requires its password. Backup failure stops the update. Keep the matching key separately; recovery snapshots exclude managed signing seeds and live access rights.

Use `--backup-vault=false` only if you already have verified recovery material. This also applies to `clavigo update --database --backup-vault=false`. It does not disable validation, locking or transactional migration. Checks, no-op updates, remote clients and legacy owner/key setup do not create snapshots.

`clavigo update` asks before installation. `--yes` skips confirmation only. The updater verifies sequential root changes, timestamp, snapshot and targets with go-tuf. It selects a signed archive for the installed platform, checks schema compatibility, downloads from GitHub Releases, verifies length and hashes, then checks Go build information. Only a user-owned `~/.local/bin/clavigo` is replaced. Other installations must use their original installation method. The old executable is retained alongside the new one. Brokers never restart automatically. A connected client never updates the server database.

Protect `~/.local/state/clavigo/updates/` separately from the vault. Its public metadata records previously accepted versions. Each refresh takes an exclusive lock and rechecks the cached root chain from the embedded root. Do not delete this directory or restore an older copy to resolve errors: that can discard rollback protection. The updater relies on a trustworthy local account and clock. If verification fails, check the clock and report the error rather than installing an unsigned archive.

### Upgrade a vault

For an older binary without self-update, install the new binary separately. Stop **all** processes using the vault, including any independently managed server.

Schema 9 adds [purpose-restricted signing keys](VAULT.md#restrict-a-disposable-key-to-one-tuf-role) and per-repository metadata versions. Existing keys retain their original purpose. Schema 8 preserves paired machines and permissions. No machine automatically receives the `--operator` permission.

Schema 7 keeps existing paired machines. When sharing a vault, start all configured gateway and Unix brokers before enabling pairing after upgrade. Their client names are permanently reserved on startup; the vault cannot discover offline configurations.

Schema 6 replaces manual direct enrollment. If `clavigo machines list` on schema 4 or 5 shows active machines, plan their replacement before upgrading. The update refuses to import them. With the original executable, review existing access and explicitly revoke each with `clavigo machines revoke NAME`. This removes its sessions and personal grants. Retired names remain reserved. After upgrading, remove `CLAVIGO_CLIENTS` and `CLAVIGO_CONTEXTS` from the direct service, [pair fresh names](DIRECT.md) and review permissions anew. Do not remove these settings from unrelated gateway deployments.

Use the new binary on the vault host:

```sh
clavigo update --database --check --json
clavigo update --database
```

This path works offline without release credentials. The local broker directory lock and SQLite exclusive lock protect the migration, but cannot detect an idle older service. The updater validates the old database and key, by default writes and verifies an encrypted `.schema3.backup`, `.schema4.backup`, `.schema5.backup`, `.schema6.backup`, `.schema7.backup` or `.schema8.backup` beside the database, then applies the schema change and integrity checks in one transaction. Normal opens never migrate. The live vault retains permissions; the recovery snapshot excludes grants and sessions.

If interrupted, keep both binaries and all recovery material. Check the schema before starting any service. Database commit and binary replacement are separate operations. If schema 9 committed, use the new binary. If still at 3 through 8, preserve any existing snapshot elsewhere before retrying. To recover an older snapshot, restore with the matching old binary and key into a fresh location, then upgrade and review before activation. Never reactivate an old live database to recover access.

## Choose an archive

Choose a published prerelease from [GitHub Releases](https://github.com/Brandl/clavigo/releases). A Git tag alone does not mean binaries are available. If there is no published build, [build from source](../README.md#try-it-locally). Run `uname -sm` to choose an archive:

| System | Archive suffix |
| --- | --- |
| Linux, x86_64 | `linux_amd64.tar.gz` |
| Linux, aarch64 | `linux_arm64.tar.gz` |
| macOS, Intel | `darwin_amd64.tar.gz` |
| macOS, Apple silicon | `darwin_arm64.tar.gz` |

Windows is not supported. `clavigo borrow NAME --file PATH` requires Linux tmpfs. The macOS builds are not signed with an Apple Developer ID or notarized. If Gatekeeper blocks a build, build from reviewed source rather than disabling platform protections.

## Verify before running

Download the archive and `checksums.txt` from the same release into an empty directory. For example, on x86-64 Linux:

```bash
read -r -p 'Release tag (including v): ' tag
archive="clavigo_${tag#v}_linux_amd64.tar.gz"
awk -v file="$archive" '$2 == file' checksums.txt | shasum -a 256 -c - &&
  tar -xzf "$archive" &&
  ./clavigo --version
```

Expect `OK` and `clavigo` followed by the exact release tag. Stop on any mismatch. The checksum detects damaged downloads, not a compromised publisher. The archive contains the binary, guides, license and third-party notices; no Go installation is needed. Put `clavigo` on your `PATH` and follow the [disposable example](../README.md#try-it-locally).

## Release footprint

Every successful alpha package build runs [the benchmark](../.github/footprint.py) on the extracted Linux AMD64 binary. It puts a one-line digest and all four executable and download sizes in the Actions summary. The separate `footprint-TAG` artifact contains `footprint.md` and the measurements in `footprint.json`. Copy the first line into the version’s [changelog](CHANGELOG.md) and release notes after checking the native smoke tests. CI never rewrites a tag or pushes to `main`.

To measure a local build on Linux with Python 3.11+, run from the repository root:

```sh
work=$(mktemp -d)
CGO_ENABLED=0 go build -trimpath -buildvcs=true -ldflags='-s -w' -o "$work/clavigo" .
script=$PWD/.github/footprint.py
(cd "$work" && python3 "$script" ./clavigo > footprint.md)
printf 'Reports: %s\n' "$work"
```

Method 1 uses a disposable home and no upstream. Startup is the median of 51 warm `--version` processes. Authenticated listing is the median of 15 `secrets list --json` processes over one secret, including password derivation. CLI peak is the highest process RSS through initialization, registration and listing, not steady memory use. Broker RSS is sampled after one warm request and three seconds after 1,000 authenticated empty `GET /access` calls over one Unix connection. CPU is the broker’s user and system time during those calls, not elapsed time. This does not measure upstream latency, signing, or sustained load. Compare timings on the same host and toolchain; rerun apparent regressions before attributing them to code.

## Check a public TUF fixture

The [offline interoperability test](../integration/tuf/interop_test.go) uses a separate Go module to check independently produced repositories against the upstream library. It accepts a disposable repository produced independently, not a private key. Keep fixtures outside the checkout. Supply:

- `trusted-root.json`: the independently selected starting root, not a file discovered by the client. Include each subsequent numbered root in `metadata/` when testing rotation.
- `metadata/`: standard TUF `timestamp.json`, snapshot and targets metadata, using versioned filenames for consistent snapshots. Use unexpired metadata and a flat target namespace.
- `targets/probe.txt`: the original nonempty public target bytes under the logical filename.

```sh
cd integration/tuf
go mod download
CGO_ENABLED=0 GOPROXY=off go test -count=1 -v -fixture /absolute/path/to/fixture
```

The local-only fetcher tests target integrity, each online role’s signature and, when supplied, a successor root and replay. The main module’s `go test ./...` separately exercises the production verifier with disposable metadata, restart, timestamp rollback, expiry and a real tagged test executable. Neither test establishes hardware custody.

## Cut an alpha (maintainers)

The [release workflow](../.github/workflows/release.yml) has draft creation disabled. Packaging requires a nonexpired, self-signed root in `internal/release/root.json`. Verify its provenance independently before committing it; a self-signature alone does not establish trust. The separate [`updates` branch](https://github.com/Brandl/clavigo/tree/updates/metadata) hosts TUF metadata, starting with `metadata/1.root.json`. Keep its history separate from `main`. Preserve numbered roots, targets and snapshots; publish `timestamp.json` last, after verifying the referenced files and release assets are available. The branch is a distribution channel, not a trust anchor. Root metadata alone does not make an update available. Do not tag, sign or distribute a build until the [v0.4 release gates](PLAN.md#v04--machine-pairing-managed-keys-and-signing) are met.

This repository builds packages and verifies updates. The publisher’s signing tools and approval procedures live outside the checkout. They must use the same key operations and authorization checks available to other projects, with no privileged path for Clavigo itself.

Keep the root offline and operational private keys out of GitHub Actions. The planned independently administered broker must authorize exact release manifests, and clients must verify delegated authority offline. Bootstrap the signing service from reviewed source, not its own update channel.

`clavigo --version` reads Go’s embedded module version. An untagged commit normally gets a pseudo-version, local changes add `+dirty`, and builds without version information report `(devel)`. For a local rehearsal, use a fresh checkout of the exact tag with full history, the Go version from `go.mod`, GoReleaser 2.20.7 and a fresh Go module cache. For end-to-end signing tests, use a disposable root and its matching test digest only in an isolated rehearsal checkout. Run `go mod download` then `goreleaser release -f .github/goreleaser.yml --skip=publish`. Inspect `dist/` and verify the packaged version matches the tag.
