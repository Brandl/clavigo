# Credentials for workloads

Choose **relay** when the application can call a named endpoint. Choose **disclosure** only when the application must authenticate for itself. A deadline limits when Clavigo will hand over a value. It cannot expire a copy the application kept.

## Start a process

`clavigo run --secret newsdata:NEWSDATA_API_KEY -- python report.py` waits for approval, then replaces itself with Python. The application gets the value in its environment, not its arguments. It receives signals directly and owns the exit status. Its children can inherit the value.

Use this as a Docker or Podman entrypoint. Mount the broker socket directory and a separate client token file read-only. Point `CLAVIGO_SOCKET` and `CLAVIGO_CLIENT_TOKEN_FILE` at the mounted paths. The wrapper drops `CLAVIGO_*` variables, but the application can still read anything left mounted. Use a separate init container if the application must not inherit that access.

## Hand off a file

`clavigo materialize newsdata /run/app-secrets/newsdata` publishes one complete, owner-only file on Linux tmpfs. The target must not exist. The consumer owns cleanup. Tmpfs can swap; it is not a guarantee against disk writes.

For a Kubernetes init container, share a memory-backed `emptyDir` with the application, mount it read-only in the application and use the same non-root UID in both containers. Give only the init container the workload identity. A container restart can reuse the volume; a new Pod needs a new handoff. This pattern needs a reachable broker. Do not mount a host socket into arbitrary Pods.

## Deployment boundary

The first implementation uses a local Unix socket, one client token per workload and manual approval. It supports a single credential per invocation. Keep the broker's input file and operator login outside the workload. A client can lie about its executable or output path, so approve disclosure to the **identity**, not the claimed process.

For unattended jobs, authorize a workload identity once and issue short-lived grants at startup. Add a sidecar only for renewal or relay. Kubernetes should supply an audience-bound ServiceAccount token, not another stored API key. Remote transport, standing policies and Kubernetes authentication are separate milestones.
