# Clavigo

**How many places would you have to update if you rotated an API key today?**

The original is in your password manager. There’s a copy in the store’s `.env`, another in `inventory/.env.local` and one in CI under a different name. You update the store and run the tests. Orders go through. The next morning the warehouse can’t print shipping labels.

Now a coding agent needs to investigate. Giving it your shell could also give it the production database password, your SSH keys and access to a cluster it has no reason to touch.

![A developer, coding agent and build job depend on credentials scattered across files and services. A vault can supply selected values to an application or broker a request for an agent.](docs/figures/overview.svg)

**Clavigo is a secrets manager and access broker.** Store the shipping key once in an encrypted vault. Each application keeps its existing environment variable name. If an agent only needs to check a build, you can grant it [limited API access](#brokering-and-borrowing) without sharing the key.

**v0.4 development build, source only.** Use disposable credentials. Clavigo hasn’t had an independent security review. [Check compatibility before upgrading](docs/RELEASES.md#upgrade-a-vault).

[Try it locally](#try-it-locally) · [Documentation](docs/README.md) · [Agent guide](docs/AGENT-GUIDE.md) · [Security](docs/SECURITY.md) · [Changelog](docs/CHANGELOG.md) · [Roadmap](docs/PLAN.md)

## Replace a `.env` file

[Build Clavigo](#try-it-locally). Run `clavigo init` once to create a password-protected vault and its operator. Already using a shared vault? [Connect instead](docs/DIRECT.md). In a trusted project with disposable credentials:

```bash
clavigo import store .env
clavigo run -- npm run dev
```

Have several projects? [Scan for duplicates](docs/VAULT.md#consolidate-existing-projects) with `clavigo scan ~/projects`. It works offline, before setup.

**You choose the vault path.** `clavigo import PREFIX FILE` stores each assignment as `PREFIX/VARIABLE_NAME`. The prefix is independent of the checkout directory. No folders or projects need to exist first.

| Choose one import | Result for `POSTGRES_Password` |
| --- | --- |
| `clavigo import machineA/backup .env` | `machineA/backup/POSTGRES_Password` |
| `clavigo import store .env` | `store/POSTGRES_Password` |
| `clavigo import bakery/ci/nightly .env` | `bakery/ci/nightly/POSTGRES_Password` |

For the store, importing a database URL and shipping key creates `clavigo.toml` with paths, not values:

```toml
[env]
DATABASE_URL = "store/DATABASE_URL"
SHIPPING_API_KEY = "store/SHIPPING_API_KEY"
```

At launch, enter your master password, check the program and mappings, then type `disclose`. The program and its children get the actual values. No broker is required.

Import leaves `.env` untouched and refuses to overwrite existing mappings or secrets. Move the file out of the checkout and unset exported copies before testing. [Supported syntax, profiles and cleanup](docs/VAULT.md#replace-a-dotenv-file).

## Share a key between projects

If the label printer uses the same shipping account, point `inventory/clavigo.toml` at the existing key. The printer can call it `SHIPPING_TOKEN`:

```toml
[env]
SHIPPING_TOKEN = "store/SHIPPING_API_KEY"
```

When the provider issues a replacement, run `clavigo secrets set store/SHIPPING_API_KEY` once. Restart both applications, verify that each works, then revoke the old key at the provider. Running processes keep their old copy.

[Consolidate projects](docs/VAULT.md#consolidate-existing-projects) · [Inspect versions](docs/VAULT.md#check-what-is-in-the-vault) · [Review access history](docs/VAULT.md#review-access-history) · [Back up the vault](docs/VAULT.md#recover-without-reviving-access)

## Brokering and borrowing

The label printer needs to authenticate directly. An agent investigating a failed build may only need the job results. Who should send the key to the provider?

- **Borrowing:** the application receives the key. You have one minute to approve a handoff. The application can keep a copy. One handoff does not mean one use.
- **Brokering:** Clavigo checks each operation, sends the key to the registered service and returns the result. You can limit the operations, duration and number of calls.

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

## Give an agent ten reads in fifteen minutes

A build helper asks to read job results and rerun failed builds. The operator runs `clavigo access review` in a trusted terminal, removes the rerun permission and sets a shared budget for both reads.

![The agent asks for three operations. The operator grants two reads for fifteen minutes and ten calls. A rerun is denied.](docs/figures/scoped-access.svg)

The agent can now read the jobs for run 42:

```bash
clavigo curl https://ci.example.com/runs/42/jobs
```

The grant ends after ten calls or fifteen minutes, whichever comes first. The provider key stays valid. A denied operation costs no uses; a dispatched request still costs one if the provider returns an error.

[Try a request and review offline](docs/README.md#review-a-scope-without-calling-an-upstream) · [Connect an HTTP client](docs/ACCESS.md#connect-an-ordinary-http-client) · [Isolate session permissions](docs/SESSIONS.md)

## Standalone or server?

- **Standalone** is for your own workstation. Import secrets and run trusted apps without a background process. For brokered calls, `clavigo unlock` starts a local broker for up to 30 minutes. `clavigo lock` stops it sooner.
- **Server** runs the same vault with `clavigo serve` under a service manager. [Connect directly](docs/DIRECT.md) to share credentials between enrolled machines. [Unattended unlocking](docs/VAULT.md#unattended-unlocking) is optional. It creates a separate key that can unlock the vault without your password.

[Set up either mode and verify access](docs/ARCHITECTURE.md#standalone-or-server)

## Try it locally

On a trusted Linux or macOS account, build from the repository root with Go 1.27.5 or later:

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
clavigo --version
```

Run `clavigo init` if you haven’t already. This example needs no provider account:

```bash
(
  set -e
  demo=$(mktemp -d)
  cd "$demo"
  printf '%s\n' 'SHIPPING_API_KEY=disposable-example' > .env
  clavigo import demo .env
  mv .env .env.saved
  unset SHIPPING_API_KEY
  clavigo run -- sh -c 'test -n "$SHIPPING_API_KEY" && echo "Shipping key received"'
)
```

Check the mapping and type `disclose`. Expect `Shipping key received`. The saved file still contains the disposable value.

**Standalone mode trusts your OS account.** Keep untrusted agents away from the vault, broker files and approval terminal. A session is not a sandbox. Only register services you trust: an upstream can echo a credential in its response.

[Security boundaries](docs/SECURITY.md) · [What the vault protects](docs/CONFIDENTIALITY.md) · [How a request works](docs/ARCHITECTURE.md) · [Contributing](.github/CONTRIBUTING.md) · [Apache 2.0](LICENSE)
