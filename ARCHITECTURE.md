# What an approval means

One broker process owns one fixed destination and credential. The current revision lasts only for that process. A restart discards pending and approved requests. SQLite persistence is planned for milestone 3.

Machine tokens authenticate clients over a Unix socket. Local password and OIDC sign-in both produce a one-request review form on a separate loopback listener. Only the authenticated form can record a decision; only the requesting machine can collect the result.

## Shared decisions

A resource names a destination, an upstream identity and the operations a connector can enforce. The operator configures it. The client asks for access by name.

1. Resolve the name to an immutable revision. Show the operator the authenticated client, effective operation, destination, account and limits. Label the client’s reason as unverified.
2. Policy sets the ceiling. The operator can narrow the request or deny it. A grant belongs to the requesting identity and the reviewed revision. Changing the destination, credential binding or policy invalidates pending requests and grants.
3. Before opening a session, check the identity, revision, expiry and remaining uses in one transaction. Reserve the use before contacting the upstream. A lost response costs a use: Clavigo cannot know whether the upstream acted.
4. Record the outcome without payloads or credentials. Revocation blocks new sessions and cancels active ones. It cannot undo work already accepted upstream.

A grant answers “may I start?” A session is the work that can still be stopped. A standing approval can outlive a session without becoming a permanent client token.

Restoring an old backup can resurrect revoked access. Restore credentials into a sealed broker, invalidate all requests and grants, and require policy review before reopening access.

## What the client receives

A resource fixes the result of redemption. A relay returns the upstream response; disclosure returns the credential itself. Both spend a grant before sending anything. The client cannot switch modes. Environment variables and files are [client delivery choices](WORKLOADS.md), not enforceable restrictions on a disclosed value.

## Protocol boundaries

**HTTP:** Start with one fixed HTTPS GET per session. Build a fresh request from the registered URL and inject one configured header. Accept no caller URL, headers or body. Do not follow redirects. Return the status, content type and body, not upstream cookies. No provider SDK is needed.

**SSH:** One session connects to one pinned host key and account. The broker owns the upstream connection so it can close it on expiry. An interactive shell grants the account’s effective powers. Disabling forwarding does not make that shell read-only.

Both connectors must reject limits they cannot enforce. Define their common Go interface after both paths exist.
