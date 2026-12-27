# Releases and vault upgrades

[Documentation](README.md) · [Changelog](CHANGELOG.md) · [Security review](CONFIDENTIALITY.md)

**Distribution is on hold.** [Build from reviewed source](../README.md#try-it-locally) on Linux or macOS and use disposable credentials. v0.3 remains source-only. Do not provision release keys, establish official trust, tag, sign or distribute a release during v0.4 development. A tag or a checksum downloaded alongside an archive does not authenticate a binary.

## Upgrade a vault

This build uses schema 7. Upgrade a live vault only on its host. For a backup, follow [Recover an older snapshot](#recover-an-older-snapshot) instead. A connected client cannot migrate the server.

**Vault host, before the upgrade.** Keep the original executable and matching key file. Install the new binary separately. Stop all vault users, including independently managed brokers. The directory and SQLite locks cannot detect an idle older service. For an explicit vault, confirm `CLAVIGO_VAULT` and `CLAVIGO_KEY_FILE` still name the intended database and key. For standalone use the original account without explicit settings.

- **Schema 3:** There are no enrolled machines to replace.
- **Schemas 4 and 5:** Active manual enrollments block migration. With the **original binary**, check its help, list the machines and review their access before explicitly revoking each active enrollment. Most builds use `clavigo server machines list` and `clavigo server machines revoke NAME`. Early schema 4 builds with a top-level `machines` command used `clavigo machines list` and `clavigo machines revoke NAME` instead. Revocation removes sessions and personal grants. Retired names stay reserved.
- **Schema 6:** Keep paired machines and their credentials. Do not revoke them for this upgrade.

**Vault host, new binary.** Check the source and required schema, then run the update separately:

```sh
clavigo update --database --check --json
clavigo update --database
```

The check reads the schema number, not the key or enrollment state. The update works offline. It verifies the old database and key, writes and verifies an encrypted `.schemaN.backup` beside the database (`N` is the old schema), then migrates and checks the database in one transaction. Normal opens never migrate. An active vault retains its managed keys and remaining permissions. The recovery snapshot excludes signing seeds, machine enrollments, sessions and grants.

**Before restarting**, remove `CLAVIGO_CLIENTS` and `CLAVIGO_CONTEXTS` only from former manual direct services. Start configured gateway and Unix brokers before enabling direct pairing on the same vault. Schema 7 reserves their client names on startup; it cannot discover offline configurations. [Pair replacements under fresh names](DIRECT.md) for revoked manual enrollments and grant permissions anew.

If interrupted, keep both binaries and all recovery material. Check the schema before restarting. Database commit and binary replacement are separate operations. If schema 7 committed, use the new binary. Otherwise preserve any existing upgrade snapshot elsewhere before retrying. Never roll back by replacing a live database with an old copy.

## Recover an older snapshot

For schema 7 use the [current recovery procedure](VAULT.md#recover-without-reviving-access). For schemas 3–6:

1. On an isolated recovery host, use the matching old binary and key to restore the encrypted snapshot to a **new** database. Leave it awaiting review. **Do not activate it or start a broker with the old binary.** Some schema 5 and 6 builds retained managed signing seeds.
2. With the restored paths still selected, run the two database update commands above using the current binary. Migration of a restore awaiting review removes managed signing seeds and revokes those versions. It does not activate the vault.
3. Follow the [review and activation steps](VAULT.md#review-the-restored-vault). Compare the public key history, revocations and bindings against independent records. A backup cannot tell you what changed after it was taken.

If an earlier upgrade left signing authority in a pending schema 7 restore, activation now refuses it. Leave that database offline and repeat recovery from the original backup into a fresh location. If someone already activated the old restore, stop serving it and investigate separately. An active database is not distinguishable from a normal live vault by its schema number.

## Update policy

`clavigo update --check [--json]` requires a tagged build with an embedded publisher key. No signed release is available. This is separate from the offline `--database` commands above.

The current updater discovers releases on GitHub. Stable builds select stable releases; alpha builds also consider newer alphas. `--channel stable`, `--channel alpha` or `--version TAG` selects explicitly. Downgrades are refused. The updater verifies an Ed25519 signature over the version, supported schemas and archive hashes, then checks the target archive and Go build information. It asks before installing unless given `--yes`, replaces only a user-owned `~/.local/bin/clavigo`, retains the previous binary and never restarts brokers.

The [current packaging workflow](../.github/workflows/release.yml) has draft creation and publication disabled. The single-key updater is not the planned TUF trust chain. See the [v0.4 release gates](PLAN.md#v04--machine-pairing-managed-keys-and-signing). Publisher signing tools and operator procedures stay outside this checkout. They must use the same authorization checks as other projects. Keep the root offline, private keys out of CI and the signing service independent of its own update channel.

## Check a public TUF fixture

The [offline interoperability test](../integration/tuf/interop_test.go) uses an isolated Go module. It tests a disposable repository, not the production updater or an official trust root. Keep fixtures outside the checkout. Supply:

- `trusted-root.json`: select the starting root independently and check its digest against a separately trusted value. Include each subsequent numbered root in `metadata/` when testing rotation.
- `metadata/`: standard TUF `timestamp.json`, snapshot and targets metadata, using versioned filenames for consistent snapshots. Use unexpired metadata and a flat target namespace.
- `targets/probe.txt`: the original nonempty public target bytes under the logical filename.

```sh
cd integration/tuf
go mod download
CGO_ENABLED=0 GOPROXY=off go test -count=1 -v -fixture /absolute/path/to/fixture
```

The test uses the standard Go updater with a local-only fetcher. It checks the target, rejects changed target bytes and corrupts each online role’s signatures in separate fresh runs. It does not establish hardware custody, threshold enforcement under missing signatures, or persistent rollback protection. The main module’s `go test ./...` does not run this separate test.
