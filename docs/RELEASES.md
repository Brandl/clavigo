# Alpha builds

[Documentation](README.md) · [Changelog](CHANGELOG.md) · [Security review](CONFIDENTIALITY.md)

**Distribution is on hold.** v0.3 remains source-only. Build from reviewed source and use disposable credentials. Never use official signing keys for a rehearsal. This build uses schema 12. It adds a machine grant ledger, not automatic custody conversion.

## Existing services

**Do not install this development build over an existing service.** It rejects unwrapped vault keys and old operator files. Schema 9 signing custody conversion is for disposable rehearsals only. Keep the working binary, database and original keys intact. Do not initialize a replacement vault. Ordinary snapshots omit managed signing seeds and cannot preserve signing authority.

The cutover requires fresh machine enrollment and explicit authorization. A certificate-pinned signing resource must not silently transfer to a machine with the same name.

### Signing custody rehearsal

Run `go test -count=1 -run '^TestConvertedTUF$' ./integration` with disposable fixtures. This is separate from the ordinary schema upgrade. The broker never offers migration. Both databases must be stopped and the original installation retained intact. The four `update --database` operations are:

1. `--plan-signing` reads public inventory and proposes three new role bindings. The plan expires after ten minutes. Treat the proposal as confidential: it contains the password-wrapped owner keys, but neither broker private key. The requester receives only the plan and approval proofs.
2. `--approve-signing` checks the owner’s local copy of the exact paired destination against the protected key and independently trusted root. Compare both machine fingerprints, role keys, policies and database digests before confirming on the terminal. The approval requires both the owner password and the named reviewer’s paired machine key. It authorizes custody transfer, not metadata signing. Never supply the broker operator file to the reviewer.
3. `--convert-signing` waits on the explicitly configured private TLS address for one authenticated participant. Only the converter reads the original raw key. It refuses a destination key or password descriptor.
4. `--join-signing` checks the server pin from the pairing directory, the local trust root and the signed plan before contributing. Successful participation does not prove commit. Check the converter outcome and destination history; never automatically retry an interrupted run.

The fixture prepares both sides locally. It does not establish a secure cross-host provisioning procedure, off-host recovery or retirement of old authority. Do not copy the operator file, protected key or database into a chat, repository or shared exchange directory.

## Update policy

`clavigo update --check [--json]` refreshes signed TUF metadata on demand. It saves verified metadata, not an executable, and does not change the vault. Stable builds select stable releases. Alpha builds also consider newer alphas. Use `--channel stable`, `--channel alpha` or `--version TAG` to select explicitly. Downgrades are refused. Self-update requires a tagged binary. No signed release is available yet.

The updater embeds [TUF root v1](../internal/release/root.json), expiring 2029-12-27 23:02:48 UTC. Its full-file SHA-256 is `2be703b73b7d03760b37ed642de0675d8b17684dcc543bfb116aa5850eb421df`. Compare it with an independently trusted record. The single offline root key authorizes three distinct online keys. Losing that root key before authorizing a successor would require users to establish new trust independently.

**Local vault backups are on by default** (`--backup-vault=true`). A signed install without a schema change creates an encrypted `DATABASE.update-ID.backup` beside the local vault. If migration is required, the migration snapshot below serves as the backup instead. A protected vault requires its password. Backup failure stops the update. Keep the matching key separately; recovery snapshots exclude managed signing seeds and live access rights.

Use `--backup-vault=false` only if you already have verified recovery material. This also applies to `clavigo update --database --backup-vault=false`. It does not disable validation, locking or transactional migration. Checks, no-op updates and remote clients do not create snapshots.

`clavigo update` asks before installation. `--yes` skips confirmation only. The updater verifies sequential root changes, timestamp, snapshot and targets with go-tuf. It selects a signed archive for the installed platform, checks schema compatibility, downloads from GitHub Releases, verifies length and hashes, then checks Go build information. Only a user-owned `~/.local/bin/clavigo` is replaced. Other installations must use their original installation method. The old executable is retained alongside the new one. Brokers never restart automatically. A connected client never updates the server database.

Protect `~/.local/state/clavigo/updates/` separately from the vault. Its public metadata records previously accepted versions. Each refresh takes an exclusive lock and rechecks the cached root chain from the embedded root. Do not delete this directory or restore an older copy to resolve errors: that can discard rollback protection. The updater relies on a trustworthy local account and clock. If verification fails, check the clock and report the error rather than installing an unsigned archive.

### Upgrade a vault

For an older binary without self-update, install the new binary separately. Stop **all** processes using the vault, including any independently managed server.

**Schema 10 resets access.** Upgrades from schemas 3–9 retire every machine name, remove machine permissions and tokens, and clear all pending pairings, sessions and grants. The JSON plan reports `reset_authority`. A previously issued token cannot be used to reclaim an identity. [Pair fresh names](DIRECT.md) and authorize them explicitly. Start configured gateway and Unix brokers before pairing to reserve their names.

This migration preserves secrets, signing ciphertext, purpose restrictions, certificate pins, counters and audit history. A binding pinned to a retired requester stays unusable. It does not convert the vault to cooperative custody. Test only with disposable password-protected vaults.

Use the new binary on the vault host:

```sh
clavigo update --database --check --json
clavigo update --database
```

This path works offline without release credentials. The local broker directory lock and SQLite exclusive lock protect the migration, but cannot detect an idle older service. The updater validates the old database and key, by default writes and verifies an encrypted `.schemaN.backup` (where N is the original schema) beside the database, then applies the schema change and integrity checks in one transaction. Normal opens never migrate. The recovery snapshot excludes signing seeds, grants and sessions.

If interrupted, keep both binaries and all recovery material. Check the schema before starting any service. Database commit and binary replacement are separate operations. If schema 12 committed, use the new binary. If still at 3 through 11, preserve any existing snapshot elsewhere before retrying. To recover an older snapshot, restore with the matching old binary and key into a fresh location, then upgrade and review before activation. Never reactivate an old live database to recover access.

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
