# Trust boundaries

[Documentation](README.md) · [Architecture](ARCHITECTURE.md) · [Vault recovery](VAULT.md#recover-without-reviving-access)

Treat the client as compromised. It can exercise every grant it holds and copy every response it receives. A machine identity identifies the machine, not a particular agent or human on it.

![A client holding a project key can list models and run paid inference if the key permits both. A client with a grant for the model list can only run the registered GET.](figures/scope-of-access.svg)

| Trusted party | What it can do |
| --- | --- |
| Broker administrator | Read process memory, replace the binary or alter local audit records. Run the broker outside the requesting agent’s administrative control. |
| Identity provider (OIDC only) | Assert who signed in. Clavigo decides who can approve each resource. |
| Resource administrator | Choose where credentials go. Binding a credential to a new destination requires authority over that credential, not just permission to use it. |
| Upstream service | Receive the credential and potentially echo it. Never register request inspectors or arbitrary relay endpoints. |

In single-user mode, create or reset the operator password from the broker host with an interactive prompt. Store a salted Argon2id hash, rate-limit sign-in attempts and invalidate operator sessions on reset. Never offer browser-based first-user registration or fall back to local sign-in when OIDC fails.

An approval link may appear in shell history or a notification preview. Opening it must have no side effects. Approval requires an authenticated, authorized action protected against cross-site requests.

The [application proxy](ACCESS.md#connect-an-ordinary-http-client) uses a private Unix socket or opt-in loopback **HTTP**. Loopback does not authenticate the server. Another local process could bind the port while the broker is stopped and collect tokens. Prefer a socket in an owner-only directory on shared hosts. Bypass system HTTP proxies for local requests. Do not expose this listener through a port forward or public reverse proxy. The application token authorizes all matching grants, not just the service in its configured base URL.

A machine or workload assignment is an operator assertion about a bearer token. A copied token carries the same assignments elsewhere. A directory can suggest a project but cannot authorize it. Anyone with the parent token can enter any assigned project. Isolate the parent account and its token files from untrusted children; [session restrictions](SESSIONS.md) are not an OS sandbox. Revoke name-based grants before reassigning identities, machines or projects.

Review [API scopes](ACCESS.md) as capabilities, not explanations of intent. A GET can expose secrets. A POST may mint new credentials or execute arbitrary operations through a single endpoint. Wildcards may cover future routes. Use a least-privileged provider token and deny any scope whose effects you cannot bound. A grant that follows rotation trusts every future replacement, including rollbacks. Revoke standing grants when retiring a client; removing its token from configuration alone does not delete them.

A disclosure approval gives the client the credential’s full authority, including use outside Clavigo. Revoking the grant cannot recall it. Rotate the upstream credential if the recipient loses trust. Never approve disclosure based on an executable name or a container label.

The [vault](VAULT.md) encrypts each version’s values with AES-256-GCM using Go’s random-nonce API. Authenticated data binds the ciphertext to the secret ID and version. Paths, descriptions, field names, resource bindings and audit metadata remain readable. Protect database integrity: encryption does not defend against an administrator who can rewrite bindings or roll back the database.

Keep the key separate from the database and its encrypted backups. Before storing a real credential, demonstrate recovery on a clean host and verify that logs, errors and audit exports contain no secret values.
