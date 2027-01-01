# Clavigo

**How many places would you have to update if you rotated an API key today?**

The bakery’s store calls it `SHIPPING_API_KEY`. Inventory calls it `SHIPPING_TOKEN`. A third copy lives in CI. You replace the store’s key, run the tests and revoke the old one. Orders keep coming in. The warehouse can’t print labels.

![The developer, agent and build job start with scattered credentials. Clavigo centralizes the values and lets each consumer receive a credential or request an operation.](docs/figures/overview.svg)

**Clavigo is an open-source secrets manager and access broker.** Keep one versioned shipping key and let each application keep its own variable name. When a developer or agent only needs a build result, let Clavigo make the request without handing over the CI token.

One Go binary for Linux and macOS. Run locally without a background service, or share a vault across [enrolled machines](docs/DIRECT.md).

[Try it locally](#try-it-locally) · [Consolidate projects](#one-key-two-applications) · [Control access](#brokering-and-borrowing) · [Cryptographic guarantees](#cryptographic-guarantees) · [Documentation](docs/README.md)

> **v0.5 development branch · source only.** Use disposable credentials. Clavigo has not had an independent security review. The experimental two-party design below is **not** active in the running vault. [Upgrade guidance](docs/RELEASES.md#upgrade-a-vault) · [Changelog](docs/CHANGELOG.md)

## Try it locally

From the repository root with Go 1.27.5 or later:

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
clavigo --version
```

### Find copies before moving anything

Point the scanner at a directory you’re authorized to inspect. No vault, account or network connection is needed.

```bash
clavigo scan ~/projects
clavigo scan ~/projects --field shipping.token
```

The first scan groups identical dotenv values even when their names differ. The second also checks one nested string in JSON, TOML and YAML. Both report locations, not values. A match is a reason to investigate, not permission to merge accounts.

### Run an unchanged application

Suppose you normally start your store with `npm run dev`. It reads `SHIPPING_API_KEY` from `.env`. Here’s how to supply that same variable from Clavigo without changing the app.

**Once on your machine**, run `clavigo init` and choose a master password. Skip this if you already have a vault.

**In the store’s directory**, use a test `.env` containing only disposable values:

```bash
clavigo import store .env
```

Clavigo saves each value in the vault and creates `clavigo.toml`. For the shipping key, the mapping looks like this:

```toml
[env]
SHIPPING_API_KEY = "store/SHIPPING_API_KEY"
```

Import leaves `.env` untouched. Move it somewhere safe outside the project and open a fresh terminal so the app can’t pick up an old copy.

**Start the store** with `clavigo run --` in front of your usual command:

```bash
clavigo run -- npm run dev
```

Review the program and variables, then type `disclose`. The store receives `SHIPPING_API_KEY` in its environment. Place a test order to verify it works.

## One key, two applications

**You choose the path.** `clavigo import PREFIX FILE` stores each assignment under `PREFIX/VARIABLE_NAME`. The prefix need not match a project or directory. No parent folders need to exist first.

| Choose one import | Where `POSTGRES_Password` goes |
| --- | --- |
| `clavigo import store .env` | `store/POSTGRES_Password` |
| `clavigo import machineA/backup .env` | `machineA/backup/POSTGRES_Password` |
| `clavigo import bakery/ci/nightly .env` | `bakery/ci/nightly/POSTGRES_Password` |

Already imported the store? [Point inventory at the store’s existing key](docs/VAULT.md#share-a-credential-already-in-the-vault).

If you’re starting with two dotenv files instead, preview a shared shipping key from their parent directory **before importing either project**:

```bash
clavigo secrets consolidate shared/shipping --within .
```

Select matching assignments and give the other variables separate prefixes, `store` and `inventory`. Review **every** mapping. Repeat with `--apply` to select and confirm. The resulting `clavigo.toml` files contain references, not credentials:

```toml
# store/clavigo.toml
[env]
SHIPPING_API_KEY = "shared/shipping"
DATABASE_URL = "store/DATABASE_URL"
```

```toml
# inventory/clavigo.toml
[env]
SHIPPING_TOKEN = "shared/shipping"
DATABASE_URL = "inventory/DATABASE_URL"
```

Move the original files outside the checkouts, unset any exported copies and test each application with `clavigo run --`.

### Rotate without missing the label printer

1. Find local references with `clavigo secrets inspect shared/shipping --within .`. This cannot see other checkouts or machines.
2. Obtain a replacement from the provider. Run `clavigo secrets set shared/shipping` and enter it at the prompt.
3. Restart both applications. Place a test order **and print a label**. Only then revoke the old key at the provider.

Running processes keep their old copy. [Vault history and rollback](docs/VAULT.md#what-changes-when-you-rotate) cannot revive a key revoked by the provider.

## Brokering and borrowing

The label printer needs to authenticate directly. An agent investigating a failed build may only need the job results. **Who should hold the credential?**

![Borrowing gives the application the key for direct calls. Brokering lets Clavigo authenticate an approved request and return the response.](docs/figures/credential-paths.svg)

| | Borrow | Broker |
| --- | --- | --- |
| What the caller gets | The actual value | The provider’s response |
| What a use counts | A plaintext handoff | An authorized operation |
| What revocation stops | Future handoffs, not saved copies | Future calls through Clavigo |

Borrowing works with existing programs. A program and its children can retain the value. Brokering keeps the key out of the caller’s environment, but you must trust the upstream not to echo it back.

### Give an agent ten reads in fifteen minutes

Suppose `builds` is [registered](docs/ACCESS.md) for `ci.example.com`. A helper requests three operations. In a separate trusted terminal the operator runs `clavigo access review`, removes the rerun permission and sets one budget for the two reads.

![Two read operations share ten calls over fifteen minutes. The requested rerun operation is denied.](docs/figures/scoped-access.svg)

The helper can check permission before making the request:

```bash
clavigo access check builds GET /runs/42/jobs --json
clavigo curl https://ci.example.com/runs/42/jobs
```

The check neither contacts CI nor reserves a use. Clavigo checks again on dispatch. A denied operation costs nothing; a dispatched request costs a use even if CI returns an error. The grant ends after ten calls or fifteen minutes, whichever comes first. **The CI token itself does not expire with the grant.**

[Rehearse a review offline](docs/README.md#review-a-scope-without-calling-an-upstream) · [Use an ordinary HTTP client](docs/ACCESS.md#connect-an-ordinary-http-client) · [Agent guide](docs/AGENT-GUIDE.md)

## Cryptographic guarantees

**What could someone read if they copied the vault?** It depends on which keys they also obtained.

![Current vault: a password unlocks a random vault key; a legacy service key also unlocks all values. Experimental borrowing: the server opens one layer and the recipient opens the other. The order reverses for brokering.](docs/figures/cryptographic-guarantees.svg)

### What the running vault protects

- **Database alone.** AES-256-GCM encrypts credential values and authenticates their secret identity and version. Substituting ciphertext from a different version fails authentication. Recorded command details are encrypted too. Paths, field names, destinations and audit metadata remain readable.
- **Database and password-protected key file.** Argon2id derives a wrapping key from your password. An attacker can try guesses offline. Use a strong, unique passphrase. Operator authentication uses a separate derivation.
- **Database and unwrapped service key.** Anyone holding both can decrypt the entire vault. Grant limits are enforced by the running service, not by the database encryption. Avoid creating this legacy key. [Check recovery before retiring an existing copy](docs/VAULT.md#unattended-unlocking).

### What the two-party experiment changes

The [experimental design](docs/ARCHITECTURE.md) encrypts each field version separately. The owner can recover ordinary credentials and sign a grant for selected versions. After issuance the owner need not be online. For a new **borrow**, the server opens the outer layer and the recipient decrypts locally. For a **brokered operation**, the requester opens the outer layer and the broker decrypts to perform the operation.

The goal is that copying an idle server’s persistent state alone won’t reveal an unused delegated value. **This is not a deployed guarantee.** The final recipient can retain plaintext or reusable decryption material. Signatures alone cannot enforce time, count uses or detect a restored older ledger.

[Security boundaries](docs/SECURITY.md) · [What each file reveals](docs/CONFIDENTIALITY.md) · [Backup and recovery](docs/VAULT.md#recover-without-reviving-access)

## Investigate a suspected exposure

A helper ran the wrong command. Before rotating every credential, distinguish what it could have copied from what it could only use through the broker:

```bash
clavigo audit --summary --since 1h
clavigo audit --secret shared/shipping --since 1h
```

The summary groups plaintext handoffs, brokered operations and signatures without opening recorded commands. Check every credential delivered in the same launch. A committed handoff is evidence of potential exposure, not proof the program started or a provider completed a request. [Investigate a suspicious launch](docs/VAULT.md#investigate-a-suspicious-launch).

## Where to run Clavigo

**On your workstation**, import and launch trusted apps without a daemon. For brokered calls, `clavigo unlock` starts a local broker for up to 30 minutes. `clavigo lock` stops it sooner. Your OS account is trusted: a session is not a sandbox for an untrusted agent.

**On a server**, run `clavigo serve` under a service manager and [enroll machines](docs/DIRECT.md). Direct connections require mutual TLS and a matching client token. Pairing alone grants no credential access. Start the broker with password entry. It still holds full vault authority while running. [Scoped unattended operations are not yet available](docs/ARCHITECTURE.md#delegation-cutover-audit).

[All guides](docs/README.md) · [Roadmap](docs/PLAN.md) · [Contributing](.github/CONTRIBUTING.md) · [Apache 2.0](LICENSE)
