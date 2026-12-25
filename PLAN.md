# Review plan

Each milestone ends with a demonstration. Use disposable credentials until the recovery and disclosure checks in [SECURITY.md](SECURITY.md) pass.

## 1. Fetch one report

Run a CLI against a local broker with one preconfigured resource and a test credential. Start a TLS server that requires the expected header. Show that the CLI receives the report, a redirect target receives no request, and the credential appears in neither client output nor broker logs. This proves the relay only; no approval UI yet.

## 2. Require a decision

Reproduce the [README walkthrough](README.md) with two client identities and a local OIDC provider. Opening the link must not dispatch the request. Approve once, race two redemptions and count upstream calls. Repeat after changing the destination: the old approval must authorize neither host.

## 3. Survive a restart

Persist encrypted credentials, grants and audit events. Restore a backup on a clean host with separate recovery material. Fetch the report again with a fresh grant. A consumed grant must stay unusable even when restoring an older backup.

## 4. Revoke a live connection

Start a slow HTTP download and an SSH shell against a local OpenSSH server. Revoke each grant from the dashboard. Show that traffic stops and reconnecting fails. Use both implementations to decide what the session manager should own.

Defer provider-specific rules until a real task cannot be expressed safely with the generic connectors.
