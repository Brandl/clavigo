# Credentials for workloads

[Documentation](README.md) · [Vault](VAULT.md) · [Security](SECURITY.md)

For your own trusted development process, use [project mappings](VAULT.md#replace-a-dotenv-file). This guide covers a separate requester that must not have the master password.

If the workload needs an API response, use [`clavigo curl` or a configured HTTP client](ACCESS.md). Neither hands the provider key to the workload. Choose **disclosure** only when the application must authenticate for itself. A deadline limits when Clavigo will hand over a value. It cannot expire a copy the application kept.

Suppose a bakery’s shipping SDK needs a key to print labels and cannot use a custom API endpoint. With a key stored at `bakery/shipping`, run `clavigo resources add shipping --secret bakery/shipping --field value --borrow`, then `clavigo serve shipping` with the [broker settings](README.md#broker-settings). Only the broker needs the vault files. Use explicitly provisioned client credentials for workloads; a process with access to the standalone owner’s home directory could open the vault itself.

## Report a command

`borrow` reports at most the executable basename by default. To allow arguments when the broker has [redacted command auditing](VAULT.md#investigate-a-suspicious-launch) enabled:

```bash
clavigo borrow shipping --env SHIPPING_API_KEY --report-command -- python print_labels.py
```

This sends the original arguments to the broker over its Unix socket when requesting collection, **before the operator may have decided**. Only use it with a trusted broker. Reports are limited to 64 KiB. On a successful handoff the broker masks the supplied credential and client bearer before encrypting the command. Other private information may appear in audit exports. The report never grants access and is not proof of what ran.

## Try a disposable disclosure

Build `clavigo` as in the [quickstart](README.md#try-it-locally). In a fresh shell, set up a disposable vault on Linux tmpfs with a password-protected key. The wrapper needs only the `client` directory, never the vault or key. Use Bash, OpenSSL and a private test account. The demo keeps the disposable key and database together on tmpfs; protect them separately in a managed installation.

```bash
umask 077
work=$(mktemp -d /dev/shm/clavigo.XXXXXXXX)
mkdir -m 700 "$work/client"
export CLAVIGO_VAULT="$work/vault.db" CLAVIGO_KEY_FILE="$work/vault.key"
export CLAVIGO_OPERATOR_FILE="$work/operator.json"
./clavigo init
unset CLAVIGO_OPERATOR_FILE
export CLAVIGO_SOCKET="$work/client/broker.sock"
export CLAVIGO_CLIENT_TOKEN_FILE="$work/client/identity"
unset CLAVIGO_CLIENT_TOKEN
openssl rand -hex 32 > "$CLAVIGO_CLIENT_TOKEN_FILE"
printf %s 'disposable example' | ./clavigo secrets set bakery/demo
./clavigo resources add example --secret bakery/demo --field value --borrow
printf 'Client terminal: work=%q\n' "$work"
printf 'Operator terminal: CLAVIGO_OPERATOR_FILE=%q ./clavigo access review\n' "$work/operator.json"
CLAVIGO_OPERATOR_FILE="$work/operator.json" \
CLAVIGO_CLIENTS="{\"demo\":\"$(<"$CLAVIGO_CLIENT_TOKEN_FILE")\"}" \
./clavigo serve example
```

Enter the password and leave the broker running. After `Listening`, open a fresh client terminal in the repository root, paste the printed `work=...` assignment and set only the client connection:

```bash
export CLAVIGO_SOCKET="$work/client/broker.sock"
export CLAVIGO_CLIENT_TOKEN_FILE="$work/client/identity"
```

Run the commands below one at a time. Each delivery waits for a new decision. In a separate trusted terminal at the repository root, run the printed operator command **for each request**. It selects this demo’s operator file rather than the standalone one. Verify client `demo`, resource `example` and field `value` before typing `disclose`. The checks below do not print the credential.

```bash
./clavigo borrow example --env APP_KEY -- sh -c 'test -n "$APP_KEY"'
./clavigo borrow example --file "$work/value"
printf %s 'disposable example' | cmp - "$work/value"
```

## Start a process

![A wrapper leaves the socket and identity mounted. A separate helper can share just the credential file with the application.](figures/workload-mounts.svg)

Decide whether the application should be able to **request another credential**. In the wrapper example below, a compromised application could read the mounted token and submit a new request as `demo`. It would still need approval. If the application should never be able to ask, use a separate helper and [hand off a file](#hand-off-a-file) instead.

`clavigo borrow shipping --env SHIPPING_API_KEY -- python print_labels.py` waits for approval, then replaces itself with Python. The application gets the value in its environment, not its arguments. It receives signals directly and owns the exit status. Its children can inherit the value.

Use this as a Docker or Podman entrypoint. Mount the broker socket directory and a separate client token file read-only. Point `CLAVIGO_SOCKET` and `CLAVIGO_CLIENT_TOKEN_FILE` at the mounted paths. The wrapper drops `CLAVIGO_*` variables, but the application can still read anything left mounted. Use a separate init container if the application must not inherit that access.

For rootless Podman, keep the example broker running and repeat the operator review when the container waits. Explicitly map the workload to the socket owner. The image's default user may be different. Only mount the `client` subdirectory, never its parent.

```bash
podman run --rm --network=none --read-only --cap-drop=ALL \
  --userns=keep-id --user "$(id -u):$(id -g)" \
  -v "$PWD/clavigo:/clavigo:ro" -v "$work/client:/broker:ro" \
  -e CLAVIGO_SOCKET=/broker/broker.sock -e CLAVIGO_CLIENT_TOKEN_FILE=/broker/identity \
  --entrypoint /clavigo alpine:3.22 borrow example --env APP_KEY -- sh -c 'test -n "$APP_KEY"'
```

Stop the example with Ctrl-C in the broker terminal and remove the temporary directory created above. To test against an existing local image with `sh` and `sha256sum`, run `go test -count=1 -run '^TestWorkload$' ./integration -podman-image=IMAGE`.

## Hand off a file

`clavigo borrow shipping --file /run/app-secrets/shipping` publishes one complete, owner-only file on Linux tmpfs. Use a private directory on a kernel supporting `O_TMPFILE` and `linkat(AT_EMPTY_PATH)` for the caller. The target must not exist. The consumer owns cleanup. Tmpfs can swap; it is not a guarantee against disk writes.

**Planned Kubernetes pattern, not a supported deployment today.** An init container could share a memory-backed `emptyDir` with the application, mount it read-only in the application and use the same non-root UID in both containers. Give only the init container the workload identity. A container restart can reuse the volume; a new Pod needs a new handoff. This pattern needs a reachable broker. Do not mount a host socket into arbitrary Pods.

## Deployment boundary

Disclosure uses a local Unix socket, one client token per workload and manual approval. Neither `clavigo curl` nor the application listener can collect disclosures. `borrow` and `borrow --file` each deliver one credential per invocation. Keep the vault, unlock key and operator login outside the workload. A client can lie about its executable or output path, so approve disclosure to the **identity**, not the claimed process.

Unattended disclosure is not implemented. The design for unattended jobs is to authorize a workload identity and issue short-lived grants at startup. Add a sidecar only for renewal or relay. Kubernetes should supply an audience-bound ServiceAccount token, not another stored API key. Remote transport, standing policies and Kubernetes authentication are separate milestones.
