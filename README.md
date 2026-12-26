# Clavigo

**How many places would you have to update if you rotated an API key today?**

The original is in your password manager. There’s a copy in the store’s `.env`, another in `inventory/.env.local` and one in CI under a different name. You update the store and run the tests. Orders go through. The next morning the warehouse can’t print shipping labels.

Now a coding agent needs to investigate. Giving it your shell could also give it the production database password, your SSH keys and access to a cluster it has no reason to touch.

![A developer, coding agent and build job depend on credentials scattered across files and services. A vault can supply selected values to an application or broker a request for an agent.](docs/figures/overview.svg)

**Clavigo is a local secrets manager.** Store the shipping key once in an encrypted vault and point both applications at it. Each keeps its existing environment variable name. For an agent that only needs to check a build, [allow specific API calls for a limited time](#when-one-request-isnt-enough) without sharing the key.

[Try it locally](#try-it-locally) · [Documentation](docs/README.md) · [Agent guide](docs/AGENT-GUIDE.md) · [Security](docs/SECURITY.md) · [Roadmap](docs/PLAN.md)

## Replace a `.env` file

[Build Clavigo](#try-it-locally), then try it in a trusted project with disposable credentials. Run `init` once per account.

```bash
clavigo init
clavigo import store .env
clavigo run -- npm run dev
```

**You choose the vault path.** `clavigo import PREFIX FILE` stores each assignment as `PREFIX/VARIABLE_NAME`. The prefix can describe a machine, a service, a project or whatever helps you find the secret later. It has no connection to the name of your checkout.

For example, here’s where the same variable would go with three different prefixes:

| Import command | Vault path |
| --- | --- |
| `clavigo import machineA/backup .env` | `machineA/backup/POSTGRES_Password` |
| `clavigo import store .env` | `store/POSTGRES_Password` |
| `clavigo import bakery/ci/nightly .env` | `bakery/ci/nightly/POSTGRES_Password` |

Spelling and case are preserved. `clavigo secrets list machineA` lists the secrets under `machineA/`, including `machineA/backup`. You don’t have to create folders first.

For the store, importing a database URL and shipping key creates this `clavigo.toml` in the current directory:

```toml
[env]
DATABASE_URL = "store/DATABASE_URL"
SHIPPING_API_KEY = "store/SHIPPING_API_KEY"
```

Only the paths go in the file. At launch, enter your master password, check the program and mappings, then type `disclose`. The program and its children get the actual values. No broker is required.

Import leaves `.env` untouched and refuses to overwrite a manifest or secret. Move `.env` out of the project and unset any exported copies before testing. If you later move a secret, update its path in `clavigo.toml`. [Supported syntax, profiles and cleanup](docs/VAULT.md#replace-a-dotenv-file).

## Share a key between projects

Check that the label printer should use the same shipping account as the store. If it should, add this mapping to `inventory/clavigo.toml` instead of importing a second copy:

```toml
[env]
SHIPPING_API_KEY = "store/SHIPPING_API_KEY"
```

From `inventory`, run `clavigo run -- python print_labels.py`. When the provider issues a replacement, update the shared value once:

```bash
clavigo secrets put store/SHIPPING_API_KEY
```

Restart both applications, verify that each works, then revoke the old key at the provider. Running processes keep their old copy.

[Organize existing projects](docs/VAULT.md#consolidate-existing-projects) · [Check version history](docs/VAULT.md#check-what-is-in-the-vault) · [Back up the vault](docs/VAULT.md#recover-without-reviving-access)

## Brokering and borrowing

The label printer needs the shipping key because its SDK signs in directly. A coding agent investigating a failed build may only need the list of available models. The difference is who sends the key to the provider.

- **Borrowing:** Clavigo gives the program the credential, as in `clavigo run -- python print_labels.py` above. The program and its children can keep a copy. To invalidate it, revoke or rotate the key at the provider.
- **Brokering:** Clavigo checks the requested operation, sends the credential to the registered service and returns the result. You can limit which calls the agent makes, how many and for how long.

![Clavigo sends the key on a brokered GET. After disclosure, the application holds the key and can call the provider directly.](docs/figures/credential-paths.svg)

A [separate workload](docs/WORKLOADS.md) can also request a credential without knowing your master password. The operator must explicitly approve disclosure. **One approval means one handoff, not one use of the key.**

## Let an agent use an API without handing it the key

Suppose the build failed with `model_not_found`. The agent needs to check which models your project can use. Your project key also permits paid inference. Rather than export it into the agent’s shell, you register `openai-models` as a single GET to the model list endpoint.

```console
$ clavigo access request openai-models --allow 'GET /v1/models' \
    --reason 'Check which models the project can use'
Waiting for approval: clavigo review
Request ID: …
```

In a trusted terminal on the broker host, run `clavigo review` and enter your operator password. If several requests are waiting, choose the expected client and operation. **The agent supplies the reason. Clavigo supplies the destination and credential version.** Check both before deciding.

```text
Allow one GET "https://api.openai.com/v1/models" for this recipient only.
Type approve or deny:
```

With OpenID Connect, the operator reviews the same request in a browser:

![The review screen shows client build-helper, resource openai-models, the selected credential version, the exact GET destination, separate decision and request deadlines, and the unverified reason.](docs/figures/approval.png)

Denying gives the agent no grant. Approving permits one exact GET. Approval itself makes no provider call. The agent uses the grant with:

```bash
clavigo curl https://api.openai.com/v1/models
```

Clavigo supplies the bearer token and returns the model list. The agent cannot change the path, follow a redirect through the broker or reuse this approval.

[Walk through the model listing](docs/README.md#approve-a-model-listing)

## When one request isn’t enough

A build investigation may take dozens of calls. Register the CI service’s HTTPS origin and let the agent propose its own scope. You don’t have to predict every endpoint or approve each call.

```bash
clavigo access request builds --duration 30m --uses 50 \
  --reason 'Investigate the failed website build' \
  --allow 'GET /runs' --allow 'GET /runs/*/jobs' --allow 'POST /runs/*/rerun'
```

![The operator removes the rerun permission and reduces the duration and call count. Clavigo checks each call against the approved scope.](docs/figures/scoped-access.svg)

The operator keeps the two reads and allows ten calls in fifteen minutes. The agent can inspect jobs but cannot rerun a build. The grant ends after the tenth call or fifteen minutes, whichever comes first.

**The permission expires. The provider key stays valid.** Clavigo checks each call and sends the key to the CI service. If you had passed the key into the agent’s environment instead, the agent could keep using a copy after those fifteen minutes.

[Set up scoped API access](docs/ACCESS.md) · [Understand what a rule permits](docs/ACCESS.md#know-what-a-rule-permits)

## Call the API without the key

Once the read is approved, a developer or coding agent can inspect the job directly:

```bash
clavigo curl https://ci.example.com/runs/42/jobs
```

[Clavigo’s curl command](docs/ACCESS.md#call-an-api-from-the-terminal) uses the private broker socket. No API key, authorization header or local HTTP listener is needed in the terminal. The broker still authenticates the caller and checks every operation.

![The terminal and a script each read the same job list. The broker spends two of ten shared uses and sends the CI key only to the registered service.](docs/figures/shared-http.svg)

A denied rerun costs no uses. A permitted request that fails upstream still costs one. **A request limit is not a spending limit** for a paid API.

## Use your existing HTTP client

Suppose a reporting script reads build results from one API and posts a summary to another. It can use the same local proxy for both. The script presents its Clavigo token; the broker sends a different provider key to each service.

[Configure the reporting script](docs/ACCESS.md#connect-an-ordinary-http-client) once to use the broker’s endpoints and read its token from the environment. With access in place, run the report:

```bash
clavigo session run -- python report.py
```

The script receives a temporary token. Clavigo does not yet configure endpoints or translate token variables for you.

## Same machine, different projects

A bakery uses the same workstation for its online store and inventory system. Both projects need to check whether the build service is up. Only the store project needs its deployment history. A vault administrator can grant the first permission to the machine and the second to the project.

```bash
clavigo shell --project bakery
```

![The bakery and stock projects inherit machine access, but not each other’s project permissions. An isolated session can ask for its own temporary access.](docs/figures/session-contexts.svg)

The broker must already allow the client to enter `bakery`. Inside the shell, `clavigo status` shows your identity, project and session expiry. Check `clavigo access list` for the current scope and remaining calls, or use `clavigo access list --json` from an agent. Type `exit` to leave the session.

**Clavigo finds the grant for each operation.** A session can select a project from a local directory map or start with no inherited permissions. The broker decides which projects a client may enter. Machine labels are operator assignments to tokens, not proof of physical location.

[Set up sessions, project membership and directory discovery](docs/SESSIONS.md)

## Try it locally

Use disposable credentials while Clavigo is a prototype. The examples below need no provider account.

Clavigo builds as one Go binary with an embedded approval page and a SQLite vault. No external database or identity provider is required. From the repository root on Linux with Go 1.26:

```bash
go mod download
CGO_ENABLED=0 GOPROXY=off go build -o clavigo .
export PATH="$PWD:$PATH"
```

In the same shell, run `clavigo init` unless you already have a standalone vault. Try a throwaway project:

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

To try the broker separately, register a fictional service and attempt a read before asking for access:

```bash
printf %s 'disposable-example' | clavigo resources api builds https://ci.example.com --unlock
clavigo status
clavigo curl https://ci.example.com/runs
```

**Expect `403 Forbidden`.** Registration creates a secret and an API named `builds`. `--unlock` starts a local broker for up to 30 minutes. Neither step grants access. Continue at [the access request](docs/README.md#request-and-narrow-access) to approve two reads and reject a rerun. Don’t repeat registration.

Run `clavigo lock` when finished. Closing the terminal does not stop the broker. Next time, `clavigo unlock` lets you pick resources. Unexpired grants survive a lock. [Recovery](docs/VAULT.md#recover-without-reviving-access) requires your master password and `~/.clavigo/vault.key`.

Today clients connect locally over a Unix socket or opt-in loopback HTTP. Remote agents, automatic broker endpoint configuration, SSH and Kubernetes brokering are [planned](docs/PLAN.md).

## What you still have to trust

Read the [confidentiality and cryptography review](docs/CONFIDENTIALITY.md) for what is encrypted, what remains visible and the open release gates.

- **Your OS account.** In standalone mode, an agent running as you can modify the broker’s files. Run untrusted agents under a separate account with no access to the vault or your approval terminal.
- **The registered destination.** An upstream can echo a credential in a successful response. Only bind credentials to services you trust.
- **The client identity.** A token identifies its holder, not the program described in the reason.
- **The recipient of a disclosure.** Expiry stops a late handoff, not later use of a copy.

[Manage and recover the vault](docs/VAULT.md) · [Review trust boundaries](docs/SECURITY.md) · [Trace a request through the code](docs/ARCHITECTURE.md)
