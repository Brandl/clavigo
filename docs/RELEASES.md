# Alpha builds

[Documentation](README.md) · [Changelog](CHANGELOG.md) · [Security review](CONFIDENTIALITY.md)

Use a disposable vault and test credentials. This build uses schema 4. Keep the previous binary and key until you have tested recovery.

## Update policy

`clavigo update --check [--json]` checks GitHub Releases on demand. Stable builds select stable releases. Alpha builds also consider newer alphas. Use `--channel stable`, `--channel alpha` or `--version TAG` to select explicitly. Downgrades are refused. No signed release is available yet; a tagged binary with the publisher key embedded is required for self-update.

`clavigo update` asks before installation. `--yes` skips confirmation only. The updater verifies an Ed25519 signature over the version, supported schemas and archive hashes, then checks the target archive and Go build information. Only a user-owned `~/.local/bin/clavigo` is replaced. Other installations must use their original installation method. The old executable is retained alongside the new one. Brokers never restart automatically. A connected client never updates the server database.

### Upgrade a schema 3 vault

For an older binary without self-update, install the new binary separately. Stop **all** processes using the vault, including any independently managed server. Use the new binary on the vault host:

```sh
clavigo update --database --check --json
clavigo update --database
```

This path works offline without release credentials. The local broker directory lock and SQLite exclusive lock protect the migration, but cannot detect an idle older service. The updater validates the old database and key, writes and verifies an encrypted `.schema3.backup` beside the database, then applies the schema change and integrity checks in one transaction. Normal opens never migrate. The live vault retains permissions; the recovery snapshot excludes grants and sessions.

If interrupted, keep both binaries and all recovery material. Check the schema before starting any service. Database commit and binary replacement are separate operations. If schema 4 committed, use the new binary. If still at 3, preserve any existing snapshot elsewhere before retrying. To recover a schema 3 snapshot, restore with the matching old binary and key into a fresh location, then upgrade and review before activation. Never reactivate an old live database to recover access.

## Choose an archive

Choose a published prerelease from [GitHub Releases](https://github.com/Brandl/clavigo/releases). A Git tag alone does not mean binaries are available. If there is no published build, [build from source](../README.md#try-it-locally). Run `uname -sm` to choose an archive:

| System | Archive suffix |
| --- | --- |
| Linux, x86_64 | `linux_amd64.tar.gz` |
| Linux, aarch64 | `linux_arm64.tar.gz` |
| macOS, Intel | `darwin_amd64.tar.gz` |
| macOS, Apple silicon | `darwin_arm64.tar.gz` |

Windows is not supported. `clavigo secrets materialize` requires Linux tmpfs. The macOS builds are not signed with an Apple Developer ID or notarized. If Gatekeeper blocks a build, build from reviewed source rather than disabling platform protections.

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

## Cut an alpha (maintainers)

The [release workflow](../.github/workflows/release.yml) runs on an explicit `v0.MINOR.PATCH-alpha.N` tag pointing into `main` history. It never tags commits or publishes a release itself. Before tagging, move completed changes from **Unreleased** in the [changelog](CHANGELOG.md) to a section for the new version. Include compatibility and trust boundary changes. Push the reviewed commit to `main` and wait for CI. Verify the commit locally, then, only when ready to create a new tag:

```bash
git fetch origin main --tags
git log -1 --oneline origin/main
read -r -p 'New alpha tag (including v): ' tag
git tag -a "$tag" origin/main -m "Clavigo $tag" &&
  git push origin "refs/tags/$tag"
```

Tests run before [GoReleaser](../.github/goreleaser.yml) cross-compiles all four binaries. Each native runner verifies the checksums, runs the packaged CLI, checks its embedded guide and initializes a disposable vault. Only the draft job can write releases. It rechecks the tag before attaching the archives and checksums.

Before building, set the repository variable `CLAVIGO_RELEASE_PUBLIC_KEY` to the 64 lowercase hex characters of the publisher’s raw Ed25519 public key. Keep the private key offline, not in Actions. Check the embedded key and independently verify the draft `update.json` version, schema bounds and all four hashes against the reviewed archives. Sign the exact downloaded bytes with OpenSSL 3 and attach `update.sig` to the draft:

```sh
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in update.json -out update.sig
openssl pkeyutl -verify -rawin -pubin -inkey "$PUBLIC_KEY" -in update.json -sigfile update.sig
```

Review all four assets and their checksum file, test the downloads and use the version’s changelog entry for the release notes before manually publishing **as a prerelease**. If the code needs a fix, use a new tag. Never move a published tag.

`clavigo --version` reads Go’s embedded module version. An untagged commit normally gets a pseudo-version, local changes add `+dirty`, and builds without version information report `(devel)`. For a local rehearsal, use a fresh checkout of the exact tag with full history, the Go version from `go.mod`, GoReleaser 2.20.7 and a fresh Go module cache. Export `CLAVIGO_RELEASE_PUBLIC_KEY` for the rehearsal. Run `go mod download` then `goreleaser release -f .github/goreleaser.yml --skip=publish`. Inspect `dist/` and verify the packaged version matches the tag.
