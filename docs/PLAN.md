# Clavigo roadmap

[Documentation](README.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

Review one milestone at a time. Checked entries describe work at the referenced commit, not necessarily today’s interface. Use the [current walkthrough](README.md#try-it-locally) for commands. Record each completed item in the next commit with the resolving short hash.

## Personal use first, organizations later

A developer should be able to run one vault, pair devices and review a request from a trusted device without SSH, an identity provider or a second service. Keep the same commands and authorization checks as the vault grows into a team service.

- [ ] Start with one owner. Model the owner as an operator with explicit authority, not a password bypass or a property of the first paired device.
  - [x] ~~Pair machines as clients and record explicit, revocable permission to authenticate an operator without granting administrative access.~~ (955627a)
  - [x] ~~Enforce eligibility on every remote review, including the final decision. Reject sessions and revoked devices. Never infer owner authority from a management prefix or account name.~~ (c5ab9fa)
  - [x] ~~Use `clavigo access review` locally and remotely. Authenticate each review with the owner password on the trusted terminal. Never send the password, copy the broker private key or cache administrative access.~~ (c5ab9fa)
  - [ ] Bring machine enrollment, access decisions, key management and backup to the same owner workflow. Keep vault unlocking, machine authentication, operator authentication and permission checks separate.
  - [ ] Record the requester, operator, device and outcome separately. Distinguish self-confirmation from independent approval. Keep the offline release root outside ordinary administration.
- [ ] Extend the same identities and checks when teams need them. Add named operators, scoped delegation, SSO or passkeys, and multiple approvals without changing how applications consume credentials. Do not require tenants, roles or approval hierarchies for personal use.

## Release footprint

- [x] ~~Measure executable and archive sizes for every target, and Linux AMD64 CLI and broker usage on every package build. Generate a short changelog digest and retain raw samples.~~ (05537dd)
  - [ ] Verify the first hosted report and include its digest in the matching release notes. Compare regressions on equivalent hardware before setting budgets.

## First alpha release

- [x] ~~Require a patched Go toolchain and include the Apache 2.0 license and third-party notices in the release configuration.~~ (96181cc)
- [x] ~~Document alpha limitations, private reporting and contributor checks.~~ (5178bfe)
- [ ] Review public GitHub logs, artifacts and branch protections. Enable and verify private vulnerability reporting.
- [x] ~~Report the Go module version offline and prepare a tag-triggered GitHub Actions workflow for Linux and macOS on AMD64 and ARM64.~~ (a1fa70d)
- [ ] Run the [release workflow](RELEASES.md#cut-an-alpha-maintainers) for `v0.1.0-alpha.1` and confirm all four native smoke tests pass.
  - [ ] Review the release notes, checksums and downloaded binaries before publishing the draft as a prerelease.

## v0.3 — Signed update verification and database migrations

v0.3 remains source-only. Do not sign or distribute binaries until the v0.4 signing service, independent approval and updater trust chain have been reviewed.

- [x] ~~Implement `clavigo update` with signed release verification and a read-only `--check` that reports required migrations.~~ (d21e835)
  - [x] ~~Upgrade the first tagged schema (3) to 4, including verification against a vault initialized by the original binary.~~ (d21e835)
  - [x] ~~Obtain SQLite exclusive access, verify an encrypted recovery snapshot and check the new schema before commit.~~ (d21e835)
  - [ ] Test interrupted updates, recovery of the matching binary and database, and refusal of unknown schemas. Verify credential versions, audit history and access limits without resurrecting revoked authority.
  - [x] ~~Keep remote client updates independent of server upgrades. Verify a schema 3 recovery snapshot using the matching binary and upgrade the restored database.~~ (d21e835)

## v0.4 — Machine pairing, managed keys and signing

- [x] ~~Flatten the CLI, put managed key operations together and use one explicit borrowing workflow. Test help for every public group.~~ (f26d53a)
- [x] ~~Pin direct TUF signing requests to one paired certificate. Refuse sessions, local approval and self-approval.~~ (12f8b63)
- [x] ~~Establish ownership during initialization and provide explicit password changes, unattended unlocking and an upgrade for existing services.~~ (f095279)
  - [x] ~~Register an owner from a trusted paired terminal on a legacy host without sending the password or silently replacing an identity.~~ (e806444)
- [x] ~~Filter audit history by stable secret identity across moves and by named project.~~ (1044cc4)

- [x] ~~Pair a direct client with a one-time code and explicit vault-host approval. Keep the private key local and grant no permissions at enrollment.~~ (62e3705)
  - [x] ~~Review the certificate before committing approval and count closed codes separately from active requests.~~ (7f87656)
  - [x] ~~Strip managed seeds from recovery snapshots during migration to the pairing schema.~~ (7922c0b)
  - [ ] Rehearse on separate disposable hosts before onboarding a workstation. Check certificate renewal, denial, revocation and interrupted pairing.
  - [ ] Review hardware-backed operator authentication separately from machine identity and offline root authority.

- [x] ~~Generate typed Ed25519 keys inside the vault and migrate schemas 3 and 4 through `clavigo update`.~~ (1a77f4b)
  - [x] ~~Exclude managed keys from ordinary disclosure and mutation, and document software custody limits.~~ (1a77f4b)
  - [x] ~~Support versioned `keys public` export, rotation, retirement and revocation.~~ (1a77f4b)
  - [ ] Prevent stale recovery snapshots from restoring signing authority. Test reconciliation against independent revocation records.
- [x] ~~Add `keys sign` and `keys verify`. Keep permissions and operator review under `access`.~~ (522faca)
  - [x] ~~Bind each approval to one detached signature, exact payload, key version and recipient. Reject substitutions, expired decisions and replay.~~ (522faca)
  - [x] ~~Compare an independently supplied file during terminal review. Verify offline and record the decision and use without storing the payload in audit metadata.~~ (522faca)
- [x] ~~Keep restricted keys out of generic detached signing. Check repository, TUF role, increasing version, deadline and allowed target names before signing canonical metadata. Verify all three roles with a stock updater.~~ (aec9bfc)
  - [ ] Authenticate the build source and exact four archives against an independently approved revision. Rehearse renewal without authorizing changed targets.
- [ ] Use Clavigo to sign its own releases only after independent review and recovery testing.
  - [x] ~~Check independent TUF metadata and root rotation with Go 1.27.5 and go-tuf v2.6.0.~~ (6d729c9)
  - [x] ~~Select platform archives from verified TUF targets and persist authenticated root rotations and timestamp versions across restarts.~~ (2cf7878)
  - [x] ~~Independently verify and embed the initial TUF root signed by the offline key.~~ (b9b12f2)
  - [ ] Rehearse revocation, compromise recovery and offline verification.
  - [ ] Authenticate GitHub Actions through OIDC bound to the repository, workflow and release tag. Keep private keys out of CI.
  - [ ] Bootstrap the signer independently from reviewed source. Support one vault for application secrets and managed keys with distinct permissions. Do not update the signer through the channel it signs.
  - [ ] Rehearse a signed draft with a separate operator before granting production signing authority.

## v0.5 — Scoped delegation and credential exposure

- [ ] Replace unrestricted unattended decryption with operator-authorized grants.
  - [x] ~~Rehearse field-specific borrowing and brokering against an independently pinned test catalog, including ordinary schema 9 values.~~ (167cafe)
  - [x] ~~Bind a new machine’s recipient key to the reviewed certificate and verify possession over the pairing connection.~~ (c1c8f4f)
  - [x] ~~Require issuer signatures over paired terminal decisions and selected limits.~~ (7ecefd5)
  - [x] ~~Remove raw key creation and normal raw-key opens, old operator registration and old machine certificate support.~~ (8a4bffb)
  - [x] ~~Retire legacy enrollments and grants transactionally without changing signing identities or history.~~ (e385c05)
  - [x] ~~Keep historical upgrades out of vault initialization, recovery and serving.~~ (7a04ae6)
  - [x] ~~Generate new joint signers directly without converting an existing key during registration.~~ (04e1cd6)
  - [x] ~~Borrow a pinned field and broker an exact HTTPS operation after restart without the vault key.~~ (19599ac)
  - [ ] Provision and update trusted catalog pins, enrolled keys and issuing operator independently of mutable server records.
  - [ ] Bind each grant to exact versions, a machine and workload, operation, limits and execution endpoint. Keep subtree selection separate from key custody.
  - [ ] Support unattended restart, revocation and expiry without operator participation on each use. Never persist both contributions at the broker.
  - [x] ~~Rehearse three disposable signing identities across nine process exits during test-only conversion.~~ (23c389a)
  - [x] ~~Check staged identities, rollback on final refusal and verify post-conversion signatures in the disposable fixture.~~ (3c4af95)
  - [x] ~~Restart a disposable broker without a vault key and sign all three TUF roles with a paired requester and separate reviewer.~~ (b988b7b)
  - [x] ~~Convert three disposable identities against an independent root, interrupt staging and verify the restarted broker with the original keys.~~ (1b54bbe)
  - [x] ~~Authenticate the migration requester over a separate TLS channel and check the owner-signed bindings at both endpoints.~~ (b37761e)
  - [x] ~~Rehearse planning, terminal approval, conversion and requester participation through the offline update CLI.~~ (fa79d7c)
  - [ ] Prove both endpoints can use each staged signing key under its original policy before cutover. Verify all public keys against independent trust metadata. Never substitute a replacement on failure.
  - [ ] Rehearse explicit migration, interrupted conversion, rotation and recovery without restoring authority. Review the protocol before deploying.
- [ ] After migration passes end to end, complete an internal security and maintainability review before production cutover.
  - [ ] Pin the candidate revision and threat model. Trace each authority check, key exposure, durable write and failure path from CLI to execution and recovery.
  - [ ] Consolidate duplicate policy, validation and accounting logic. Keep migration out of ordinary opens, preserve operation-specific safeguards and remove superseded paths.
  - [ ] Reproduce failures with disposable fixtures. Record severity, evidence, impact, fix and regression test for each finding. Retest the final revision and document remaining risks and untested assumptions.
- [ ] Simplify migration across five existing applications without source changes.
  - [x] ~~Compare explicitly selected JSON, YAML and TOML settings with dotenv values.~~ (de61284)
  - [x] ~~Preview duplicate consolidation interactively and verify shared rotation across five applications.~~ (c1f7610)
  - [ ] Revert generated mappings without overwriting subsequent edits.
  - [ ] Report plaintext remnants, broken references and replacement impact.
- [ ] Explain effective permissions and changed project mappings.
  - [x] ~~Check a named HTTP operation without spending access or dispatching a request.~~ (7038d72)
  - [ ] Preview scope changes and flag broad or unused permissions.
- [x] ~~Summarize credential disclosures separately from brokered operations and provide an incident rotation checklist.~~ (fb581a2)
- [ ] Complete paired operator administration and certificate renewal. Verify release delegation and metadata renewal without authorizing changed binaries.

## 0. Define what the operator approves

- [x] ~~Distinguish permission to perform an operation from the session in which it runs.~~ (b92678f)
- [x] ~~Document who can read credentials and what revocation cannot undo.~~ (b92678f)

## 1. List OpenAI models without giving the CLI an API key

- [x] ~~Build the initial broker and request client from one Go module with `CGO_ENABLED=0`.~~ (a25f1ee)
- [x] ~~Register `openai-models` as a fixed `GET https://api.openai.com/v1/models` with a broker-held bearer token.~~ (a25f1ee)
  - [x] ~~Authenticate the client separately. Construct a fresh upstream request. Reject redirects.~~ (a25f1ee)
  - [x] ~~Send the response body to stdout and diagnostics to stderr. Return a failing exit status on upstream errors.~~ (a25f1ee)
- [x] ~~Run the CLI and broker against a local TLS server. Verify credential isolation and zero calls to a redirect target.~~ (a25f1ee)
- [x] ~~Offer an opt-in live model-list test without inference. Keep CI tests offline and keyless.~~ (a25f1ee)

## 2. Approve one request from a browser

- [x] ~~Initialize one local operator and complete the browser walkthrough without an identity provider.~~ (d5a4c87)
  - [x] ~~Show the verified requester, destination, operation and expiry separately from the supplied reason.~~ (d5a4c87)
  - [x] ~~Verify that opening the link, denying a request or letting it expire never contacts the upstream.~~ (d5a4c87)
- [x] ~~Bind approval to the client and resource revision. Reject a second client and discard approvals on reconfiguration.~~ (d5a4c87)
- [x] ~~Race two redemptions and count one upstream request even when the response is lost.~~ (d5a4c87)
- [x] ~~Repeat with OIDC. Reject the wrong subject and fail closed when discovery fails.~~ (d5a4c87)

## 2a. Hand a disposable credential to a workload

- [x] ~~Keep relay and disclosure mutually exclusive. Require explicit approval to release plaintext to a named client.~~ (572ed35)
- [x] ~~Start an unmodified process with one injected variable. Preserve its exit status and omit broker settings.~~ (572ed35)
- [x] ~~Publish a complete file on Linux tmpfs without replacing an existing target. Fail closed on disk.~~ (572ed35)
- [x] ~~Exercise the handoff in a rootless container with a mounted client identity and no network.~~ (572ed35)

## 3. Recover the vault without restoring access

- [x] ~~Store encrypted credential versions and authorization state in SQLite. Keep unlock material outside the database.~~ (9f89415)
  - [x] ~~Rotate a credential and verify the next approved request uses the new value.~~ (9f89415)
  - [x] ~~Restart between approval and redemption. Confirm single-use accounting survives a second restart.~~ (9f89415)
- [ ] Restore an older encrypted backup on a separately provisioned clean host. Verify the review gate, remove a stale binding and demonstrate that no old session or grant works after activation.
  - [x] ~~Rehearse recovery in fresh offline containers on one host. Verify that only a new grant permits a returning client to reach the HTTPS service.~~ (01f17fc)
- [x] ~~Check database files, backups, logs and audit exports for a known disposable secret before using production credentials.~~ (9f89415)
- [x] ~~Protect standalone vault keys with Argon2id and authenticated encryption. Check incorrect passwords, tampering and restoration without changing the unattended key mode.~~ (1f3734c)

## 3a. Resolve access from the caller’s context

- [x] ~~Review requester-defined HTTP scopes and enforce time and use limits across restarts.~~ (4bdeb22)
- [x] ~~Resolve grants by resource name for machine, project and isolated sessions. Verify revocation in a running process.~~ (4bdeb22)

## 3b. Proxy multiple registered APIs from one broker

- [x] ~~Serve multiple API resources in one process. Route `/broker/{alias}/...` only to registered HTTPS origins.~~ (b7764e5)
  - [x] ~~Resolve the binding using verified context. Reject ambiguous matches before dispatch.~~ (b7764e5)
  - [x] ~~Authenticate the client, strip caller credentials and inject the selected upstream credential. Keep administration off the proxy listener.~~ (b7764e5)
  - [x] ~~Exercise GET and JSON POST with an ordinary HTTP client and two local TLS services. Verify isolation, denial, rotation and redirect handling.~~ (b7764e5)

### Simplify the public interface

- [x] ~~Route `clavigo curl` and ordinary HTTP clients through `/broker/`. Verify identical permissions, shared budgets and audit records.~~ (1f3734c)
- [x] ~~Serve only registered vault resources with `clavigo server NAME [NAME ...]`. Create the entire schema at initialization and reject incompatible databases without upgrading them.~~ (1f3734c)

### Make local use straightforward for developers and agents

- [x] ~~Point every Clavigo CLI error to an embedded agent guide. Keep diagnostics off stdout and preserve child exit status.~~ (1f3734c)
- [ ] Observe a first-time developer reach an approved local HTTPS response in under two minutes from a fresh install. Include password entry, operator review and the actual call. Automated terminal input is not a human timing result.
- [x] ~~Explain missing permissions and suggest a minimal access request when safe. Let clients resolve permitted resource names without vault access. Never prompt automatically on application retries.~~ (1f3734c)
- [x] ~~Show the scope actually granted, including removed rules, shared uses and expiry. Offer readable terminal output and stable JSON for automation.~~ (1f3734c)
- [x] ~~Distinguish broker rejection from upstream failure. Report consumption when known and warn against unsafe retries when dispatch is uncertain.~~ (1f3734c)
- [x] ~~Use `clavigo shell` for interactive work and `session run` for a single command. Show the selected project, identity and expiry. Keep discovery separate from authorization.~~ (1f3734c)
- [x] ~~Use one HTTP approval, grant and dispatch path for fixed GETs and scoped APIs. Enforce the fixed rule, single use, recipient, expiry and credential version independently of the client.~~ (1f3734c)
- [x] ~~Document the confidentiality and cryptography review, regression checks and outstanding release gates.~~ (1f3734c)
  - [ ] Obtain independent security review and assess dependencies before trusting production secrets.
- [ ] Exercise the whole flow with a human operator and an unattended requester in separate fresh containers. Include narrowing, denial, budget exhaustion and recovery after a lock. Never give the requester the operator file or vault directory.

### Separate execution from transport

- [x] ~~Separate authenticated review and decision handling from HTTP parsing and rendering.~~ (cd5ac9e)
- [x] ~~Extract operation authorization and dispatch without duplicating grant selection, spending or audit.~~ (1cc4f6f)
- [x] ~~Support local on-demand startup with explicit unlock and lock. Never persist an unlocked key for convenience.~~ (cb30471)
- [x] ~~Show broker, identity, session and isolation boundaries in `clavigo status` and `--json`. Test unavailable brokers, expired sessions and conflicting configuration.~~ (cb30471)
- [x] ~~Reduce repeated master password entry during initial setup without turning an unlocked broker into an administrator session.~~ (7be9594)
  - [x] ~~Create a new secret and API atomically, refuse collisions and optionally unlock just that API.~~ (7be9594)
  - [x] ~~Let the operator select resources at unlock without a default selection.~~ (7be9594)
- [x] ~~Make reviewing a single pending request easier without requiring the operator to copy a long ID. Always show the recipient, destination, operation and limits before a decision.~~ (7be9594)
  - [x] ~~Distinguish concurrent requests by operation and shorten the decision for one exact, short-lived, version-pinned GET.~~ (7be9594)
- [x] ~~Connect CLI API requests and sessions through one verified HTTPS gateway with bearer authentication. Reject endpoint conflicts and never fall back to a local broker.~~ (b18ec32)
  - [x] ~~Save a verified HTTPS origin and private token file reference on a fresh workstation. Never copy the token or replace a local vault.~~ (c0ad4a3)
- [x] ~~Deliver an independently approved credential over direct mutual TLS without exposing it to the API gateway.~~ (dd27dad)
  - [x] ~~Bind each client bearer identity to an enrolled certificate and revoke machines on the host.~~ (dd27dad)
  - [x] ~~Delegate prefix-scoped import, metadata, rotation and rollback independently of borrowing and audit.~~ (dd27dad)
  - [x] ~~Approve exact project mappings with session, duration, launch and rotation limits. Verify two clients, revocation and authority-free recovery.~~ (dd27dad)
  - [x] ~~Query central audit by actor, elapsed time and recorded argument exposure.~~ (dd27dad)
  - [ ] Review incremental requests for changed project mappings without granting more than the operator selected.
  - [ ] Exercise two independent hosts with separate key custody, certificate renewal and off-host recovery before migrating application credentials.
- [ ] Consolidate listeners only after proving equivalent caller isolation and authenticated review.

## 3c. Replace `.env` files for trusted local applications

- [x] ~~Import literal assignments into separate encrypted secrets. Generate a reference-only manifest without replacing an existing file or secret.~~ (02c1463)
- [x] ~~Discover the nearest manifest and select the default environment or an explicit profile. Share paths between projects and pick up rotations on the next launch.~~ (02c1463)
- [x] ~~Require master authentication and a terminal disclosure decision for each launch. Reject connected requesters, inactive vaults and changes during review.~~ (02c1463)
  - [x] ~~Exercise an unchanged curl client against local HTTPS in a fresh container after removing the project’s `.env` file.~~ (02c1463)
- [x] ~~Start the README with the existing application, then show when a broker can replace plaintext delivery.~~ (02c1463)
- [ ] Observe a developer replace a disposable project’s `.env` without assistance. Check how they verify the app no longer reads the file and what they expect a profile to inherit.

### Improve everyday project use

- [x] ~~Require an explicit import prefix, preserve variable case, accept whitespace-separated inline comments and report the failing line without its value.~~ (0483f67)
  - [x] ~~Document `clavigo import PREFIX FILE` with nested paths and verify that listing a prefix respects case and whole path segments.~~ (a3a085e)
- [x] ~~Make `secrets list`, `inspect` and `history` readable by default, with explicit JSON output for automation.~~ (7f2b24f)
- [x] ~~Distinguish vault access from broker availability in status, provide offline command help and reject unknown commands before suggesting an unlock.~~ (7f2b24f)
- [x] ~~Preview and append a second file’s mappings for a new named profile without replacing existing assignments or comments.~~ (d61c1aa)
- [x] ~~Keep production shell variables out of named profiles and prevent other manifest mappings from leaking into default launches.~~ (8644357)
- [ ] Assess repeated password prompts for metadata inspection without caching unrestricted authority or skipping disclosure review.

### Review borrowing and brokering consistently

- [x] ~~Use one explicit terminal disclosure prompt and a one-minute decision window for personal launches and independently approved handoffs.~~ (a916928)
- [x] ~~Group personal disclosures by launch, connect broker approvals to consumption and record explicit denials. Support human and filtered JSON Lines audit views.~~ (a916928)
- [x] ~~Record restricted command labels for `run`, distinguish client reports from local observations and warn about supplied credentials in arguments.~~ (23bc1ec)
- [x] ~~Replace command classification with contextual credential masking, encrypt command history and require explicit consent to report arguments to a disclosure broker.~~ (9506d8f)
- [ ] Allow explicitly scoped reuse within a bounded development session without caching administrative authentication.
  - [ ] Bind borrowing to the reviewed recipient, mappings and versions. Recheck expiry, remaining launches and revocation before every handoff.
  - [ ] Show the active permissions and remaining budgets together. Never imply that ending a session recalls released credentials.
- [ ] Distinguish the approver from the recipient in the audit trail and verify independently retained records. Keep policy rejections separate from human denials.

## 3d. Find and consolidate credentials across existing projects

- [x] ~~Group credential, access, recovery and broker commands under `secrets`, `access`, `vault` and `server`. Share HTTP request and grant options.~~ (f685eab)
- [x] ~~Inventory explicitly selected directories offline. Report skipped files and unsupported assignments without following symlinks or displaying values.~~ (d61c1aa)
  - [x] ~~Distinguish repeated values from conflicting names without persisting fingerprints. Compare with current standalone values only on explicit request.~~ (d61c1aa)
- [x] ~~Preview consolidation with explicit shared paths, preserving each application’s variable names and independent credentials. Never overwrite secrets or remove source files.~~ (d61c1aa)
  - [x] ~~Recheck inputs and document recovery when the database and manifests cannot commit together.~~ (d61c1aa)
- [x] ~~Find manifest and profile references in a selected tree. Report skipped files and check missing local paths.~~ (d61c1aa)
  - [x] ~~Distinguish file references, broker bindings, stored permissions affected by rotation and recorded project disclosures.~~ (f685eab)
- [x] ~~Verify two applications sharing a shipping key with distinct databases. Rotate once and restart both without the dotenv files.~~ (d61c1aa)
- [x] ~~Report paths without references in the selected tree, expiring certificates, global API permissions and permanent unlimited grants without changing authority.~~ (8f42543)
- [ ] Extend inventory to other explicitly supported configuration formats and evaluate cross-machine dependency reports without assuming directory claims are verified identities.

## 3e. Run a local agent

- [ ] Extend the existing session launcher with a local agent that configures applications without exposing parent tokens. Keep resource decisions in the broker.
  - [ ] Run agent and broker together for standalone use without duplicating authorization logic.
  - [ ] Supply endpoint and session settings through application profiles. Verify a client can run without grant IDs or upstream keys.

## 3f. Extend scoped API access

- [ ] Generalize the existing fixed GET restriction to administrator-defined method and path ceilings for scoped APIs. Apply them to administrator grants and operator approvals.
  - [ ] Automatically approve proposals within explicit policy and require review for exceptions within the ceiling.
- [ ] Add rate limits and constrained query parameters without weakening path matching.
- [ ] Review related requests together while recording independent grants for each resource.

## 4. Stream an approved OpenAI response

- [ ] Allow a bounded JSON `POST` to a fixed URL. Bind approval to the exact body and content type. Reject changed bytes before dispatch.
  - [ ] Let the operator inspect the submitted body without writing prompts to the audit log.
  - [ ] Stream server-sent events without buffering the full response or retrying a billable request.
- [ ] Point an unmodified OpenAI SDK at the relay using its base URL setting and a Clavigo token. Exercise `/v1/responses` against a local streaming fixture.
- [ ] Revoke mid-stream. Observe cancellation upstream and a closed client stream. Do not promise that billing stops.
- [ ] Run one explicitly approved, opt-in live inference. Keep OpenAI-specific code in examples and tests.

## 5. Manage access across machines

- [ ] Enroll a headless client by device code. Deliver approval links through an optional notification webhook.
- [x] ~~Support manually enrolled TLS client certificates at a private gateway. Require the configured certificate during session calls and refuse to send a bearer when the gateway does not request it.~~ (35f27da)
- [ ] Replace bootstrap bearer tokens with cryptographic machine enrollment and verified workload identities.
  - [ ] Disable a machine and verify its active sessions close and outstanding grants fail.
- [x] ~~Authenticate local terminal reviews over a separate mTLS socket. Keep the master password off the wire and reserve browser review for OIDC.~~ (1f3734c)
  - [ ] Plan operator certificate renewal, revocation and expiry diagnostics.
- [ ] Require evidence of fresh human authentication for elevated profiles, independently of the current review proof deadline. Evaluate WebAuthn and local PAM without silently downgrading stronger policies.
- [ ] Enforce concurrency limits across clients. Show remaining access on the dashboard.
- [ ] Trace a request from decision to termination by audit ID without recording credentials or traffic contents.

## 5a. Route local and remote resources through one agent

- [ ] Authenticate the agent to a remote broker with mutual TLS. Verify the broker independently enforces identity, scope, limits and revocation without releasing the provider key.
- [ ] Route resources across independent brokers. Require explicit resolution of name collisions and fail closed on outages; never substitute a local credential.
  - [ ] Verify `clavigo curl` and the application proxy still share the same authorization and accounting across deployments.
  - [ ] Run the same application unchanged against standalone and remote deployments. Check which process receives the upstream credential in each case.

## 5b. Run unattended workloads

- [ ] Authenticate remote agents over TLS. Bind a workload profile to permitted resources and delivery modes.
- [ ] Renew scoped grants in a sidecar. Report readiness without triggering approval loops on restart.
- [ ] Validate an audience-bound Kubernetes ServiceAccount token. Demonstrate an init container handing off a file without sharing its identity with the app.

## 5c. Detect misuse with canary credentials

- [ ] Issue a distinct decoy per placement. Give it no upstream privileges and document where its use can be observed.
  - [ ] Distinguish listing a path, requesting disclosure and presenting the token to a monitored endpoint. Start in alert-only mode.
- [ ] On confirmed use, record the placement and any verified identity. Alert the operator without logging the token.
  - [ ] Allow opt-in lockdown of the affected scope. Block new access, invalidate grants and close active sessions until operator review.
  - [ ] Revoke or rotate potentially exposed credentials at the provider where supported. Otherwise notify the operator which credentials need manual rotation.
- [ ] Test with a local endpoint. Verify routine discovery does not trigger lockdown, repeated events do not repeat rotation and unrelated workloads keep running.

## 6. Open and terminate an SSH shell

- [ ] Connect to a local OpenSSH server with a pinned host key and fixed target account. Keep the upstream private key on the broker.
  - [ ] Reject a changed host key before authenticating. Disable agent forwarding, port forwarding and unrequested subsystems.
  - [ ] Show the account’s effective privileges in the approval prompt. Never describe an unrestricted shell as read-only.
- [ ] Expire a live shell and revoke a simultaneous HTTP stream. Verify both connections close and neither client can reconnect with its old grant.
- [ ] Extract the session lifecycle shared by both connectors. Reject unsupported restrictions at configuration time.
