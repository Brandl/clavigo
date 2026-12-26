# Alpha builds

[Documentation](README.md) · [Changelog](CHANGELOG.md) · [Security review](CONFIDENTIALITY.md)

Use a disposable vault and test credentials. This build requires vault schema 4. Older vaults and snapshots are rejected, not upgraded. Keep the matching binary and key for any old data.

## Update policy

`clavigo update` is planned, not available in this build. Releases that change the database schema must include tested migrations in the signed update. The first required path is schema 3 to 4. Routine commands must never migrate a vault on open.

The updater must report the migration before making changes, obtain exclusive access, verify a recovery copy and validate the upgraded database before switching versions. If a step fails, keep the matching old binary and database recoverable together. An unknown schema or missing migration blocks installation, even with `--yes`. Updating a connected workstation must never modify the broker’s database.

## Choose an archive

Choose a published prerelease from [GitHub Releases](https://github.com/Brandl/clavigo/releases). A Git tag alone does not mean binaries are available. If there is no published build, [build from source](../README.md#try-it-locally). Run `uname -sm` to choose an archive:

| System | Archive suffix |
| --- | --- |
| Linux, x86_64 | `linux_amd64.tar.gz` |
| Linux, aarch64 | `linux_arm64.tar.gz` |
| macOS, Intel | `darwin_amd64.tar.gz` |
| macOS, Apple silicon | `darwin_arm64.tar.gz` |

Windows is not supported. `clavigo materialize` requires Linux tmpfs. The macOS builds are not signed with an Apple Developer ID or notarized. If Gatekeeper blocks a build, build from reviewed source rather than disabling platform protections.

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

Review all four assets and their checksum file, test the downloads and use the version’s changelog entry for the release notes before manually publishing **as a prerelease**. If the code needs a fix, use a new tag. Never move a published tag.

`clavigo --version` reads Go’s embedded module version. An untagged commit normally gets a pseudo-version, local changes add `+dirty`, and builds without version information report `(devel)`. For a local rehearsal, use a fresh checkout of the exact tag with full history, the Go version from `go.mod`, GoReleaser 2.20.7 and a fresh Go module cache. Run `go mod download` then `goreleaser release -f .github/goreleaser.yml --skip=publish`. Inspect `dist/` and verify the packaged version matches the tag.
