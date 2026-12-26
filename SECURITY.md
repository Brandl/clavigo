# Trust boundaries

Treat the client as compromised. It can exercise every grant it holds and copy every response it receives. A machine identity identifies the machine, not a particular agent or human on it.

![A client holding a project key can list models and run paid inference if the key permits both. A client with a grant for the model list can only run the registered GET.](docs/figures/scope-of-access.svg)

| Trusted party | What it can do |
| --- | --- |
| Broker administrator | Read process memory, replace the binary or alter local audit records. Run the broker outside the requesting agent’s administrative control. |
| Identity provider (OIDC only) | Assert who signed in. Clavigo decides who can approve each resource. |
| Resource administrator | Choose where credentials go. Binding a credential to a new destination requires authority over that credential, not just permission to use it. |
| Upstream service | Receive the credential and potentially echo it. Never register request inspectors or arbitrary relay endpoints. |

In single-user mode, create or reset the operator password from the broker host with an interactive prompt. Store a salted Argon2id hash, rate-limit sign-in attempts and invalidate operator sessions on reset. Never offer browser-based first-user registration or fall back to local sign-in when OIDC fails.

An approval link may appear in shell history or a notification preview. Opening it must have no side effects. Approval requires an authenticated, authorized action protected against cross-site requests.

A disclosure approval gives the client the credential’s full authority, including use outside Clavigo. Revoking the grant cannot recall it. Rotate the upstream credential if the recipient loses trust. Never approve disclosure based on an executable name or a container label.

The [vault](VAULT.md) encrypts each version’s values with AES-256-GCM using Go’s random-nonce API. Authenticated data binds the ciphertext to the secret ID and version. Paths, descriptions, field names, resource bindings and audit metadata remain readable. Protect database integrity: encryption does not defend against an administrator who can rewrite bindings or roll back the database.

Keep the key separate from the database and its encrypted backups. Before storing a real credential, demonstrate recovery on a clean host and verify that logs, errors and audit exports contain no secret values.
