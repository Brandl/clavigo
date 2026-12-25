# Trust boundaries

Treat the client as compromised. It can exercise every grant it holds and copy every response it receives. A machine identity identifies the machine, not a particular agent or human on it.

| Trusted party | What it can do |
| --- | --- |
| Broker administrator | Read process memory, replace the binary or alter local audit records. Run the broker outside the requesting agent’s administrative control. |
| Identity provider | Assert who signed in. Clavigo must separately decide who can approve each resource. |
| Resource administrator | Choose where credentials go. Binding a credential to a new destination requires authority over that credential, not just permission to use it. |
| Upstream service | Receive the credential and potentially echo it. Never register request inspectors or arbitrary relay endpoints. |

An approval link may appear in shell history or a notification preview. Opening it must have no side effects. Approval requires an authenticated, authorized action protected against cross-site requests.

Keep the vault key separate from the database and its backups. Before storing a real credential, demonstrate recovery on a clean host and verify that logs, errors and audit exports contain no secret values.
