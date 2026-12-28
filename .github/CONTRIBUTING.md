# Contributing to Clavigo

For suspected vulnerabilities, [report privately](../docs/SECURITY.md#report-a-vulnerability). For other bugs, include the version or commit, operating system, minimal steps and expected result. Use fictional paths and disposable credentials. Don’t upload your `.env`, vault, keys or raw logs.

## Run the checks

Use Linux or macOS with Git, curl and the Go version in [go.mod](../go.mod). Start in a clean shell without Clavigo credentials or configuration. From the repository root:

```bash
go mod download && go mod verify
export CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local
go vet ./...
go test -count=1 -timeout 120s ./...
```

The default suite uses local upstreams and needs no provider account. Don’t supply a live API key. On macOS, tests with local HTTPS servers use a [test-only build overlay](../integration/testdata/fixture_roots_darwin.go) to verify their certificates without installing them. Ordinary builds and the optional live test exclude it.

To exercise the built Linux CLI without a checkout, host credentials or external network in the test container, use rootless Podman with `docker.io/nginxinc/nginx-unprivileged:stable-alpine` already local:

```sh
sh integration/container.sh -test.shuffle=on -test.count=3 -test.timeout=390s
sh integration/recovery.sh
go test -count=1 -run '^TestWorkload$' ./integration -podman-image=docker.io/nginxinc/nginx-unprivileged:stable-alpine
```

The first command runs local clients, brokers and loopback upstreams as an unprivileged user. The second destroys the source container before restoring. The last checks actual workload delivery across a container boundary. Do not mount the Podman socket into the test container.

To check a dependency change, also run `bash .github/notices.sh` and review `.github/THIRD-PARTY-NOTICES.txt` against the upstream license terms.

## Send a change

Keep each pull request focused on one user-visible problem. Describe the behavior before and after, what you tested and any change in who can access a credential. For authorization changes, test denial as well as success and verify what reached the upstream. Format Go files with `gofmt` and update the affected guides and CLI help.

See the [roadmap](../docs/PLAN.md) and [working agreements](../AGENTS.md). Contributions are licensed under [Apache 2.0](../LICENSE).
