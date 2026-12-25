# Clavigo roadmap

Review one milestone at a time. After a change lands, check and strike the completed item in the next commit. Put the short commit hash in parentheses after the item.

## 0. Define what the operator approves

- [x] ~~Separate a grant from the session it authorizes.~~ (b92678f)
- [x] ~~Document who can read credentials and what revocation cannot undo.~~ (b92678f)

## 1. List OpenAI models without giving the CLI an API key

- [ ] Build `clavigo server` and `clavigo request` from one Go module with `CGO_ENABLED=0`.
- [ ] Register `openai-models` as a fixed `GET https://api.openai.com/v1/models` with a broker-held bearer token.
  - [ ] Authenticate the client separately. Construct a fresh upstream request. Reject redirects.
  - [ ] Send the response body to stdout and diagnostics to stderr. Return a failing exit status on upstream errors.
- [ ] Run both binaries against a local TLS server using a disposable token. Verify the header at the server, its absence from client output and logs, and zero calls to a redirect target.
- [ ] Offer an opt-in live test with a restricted project key. Check the returned model list without running inference. Keep CI offline and keyless.

## 2. Approve one request from a browser

- [ ] Initialize one local operator from the terminal. Complete the [walkthrough](README.md) with no identity provider.
  - [ ] Show the verified requester, destination, operation and expiry separately from the supplied reason.
  - [ ] Opening the link does nothing. Denial or expiry ends the CLI wait without contacting the upstream.
- [ ] Bind approval to the client and reviewed resource revision. Reject a second client and invalidate approval after a destination change.
- [ ] Race two redemptions of one grant. Count exactly one upstream request, even if the response is lost.
- [ ] Repeat the walkthrough with OIDC. Confirm that an unavailable provider never enables local login.

## 3. Recover the vault without restoring access

- [ ] Store encrypted credential versions and authorization state in SQLite. Keep unlock material outside the database.
  - [ ] Rotate a credential and verify the next approved request uses the new value.
  - [ ] Restart between approval and redemption. Confirm single-use accounting survives a second restart.
- [ ] Restore an older backup on a clean host. Require policy review and fresh grants before serving requests.
- [ ] Check database files, backups, logs and audit exports for a known disposable secret before using production credentials.

## 4. Stream an approved OpenAI response

- [ ] Allow a bounded JSON `POST` to a fixed URL. Bind approval to the exact body and content type. Reject changed bytes before dispatch.
  - [ ] Let the operator inspect the submitted body without writing prompts to the audit log.
  - [ ] Stream server-sent events without buffering the full response or retrying a billable request.
- [ ] Point an unmodified OpenAI SDK at the relay using its base URL setting and a Clavigo token. Exercise `/v1/responses` against a local streaming fixture.
- [ ] Revoke mid-stream. Observe cancellation upstream and a closed client stream. Do not promise that billing stops.
- [ ] Run one explicitly approved, opt-in live inference. Keep OpenAI-specific code in examples and tests.

## 5. Manage access across machines

- [ ] Enroll a headless client by device code. Deliver approval links through an optional notification webhook.
- [ ] Support always-ask, single-use, session, time-limited and standing approvals without issuing permanent access tokens.
  - [ ] Enforce use counts and concurrency limits across clients. Show remaining access on the dashboard.
  - [ ] Disable a machine and verify its active sessions close and outstanding grants fail.
- [ ] Trace a request from decision to termination by audit ID without recording credentials or traffic contents.

## 6. Open and terminate an SSH shell

- [ ] Connect to a local OpenSSH server with a pinned host key and fixed target account. Keep the upstream private key on the broker.
  - [ ] Reject a changed host key before authenticating. Disable agent forwarding, port forwarding and unrequested subsystems.
  - [ ] Show the account’s effective privileges in the approval prompt. Never describe an unrestricted shell as read-only.
- [ ] Expire a live shell and revoke a simultaneous HTTP stream. Verify both connections close and neither client can reconnect with its old grant.
- [ ] Extract the session lifecycle shared by both connectors. Reject unsupported restrictions at configuration time.
