#!/bin/sh
# Run from the repository root. No source tree, host home, container socket,
# compiler, credential files or external network inside the test container.
set -eu
umask 077
image=docker.io/nginxinc/nginx-unprivileged:stable-alpine
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CGO_ENABLED=0 GOPROXY=off
go build -trimpath -mod=readonly -ldflags='-s -w' -o "$work/clavigo" .
go test -c -trimpath -o "$work/suite" ./integration
mkdir "$work/docs" "$work/integration"
cp docs/AGENT-GUIDE.md "$work/docs/"
chmod 755 "$work" "$work/docs" "$work/integration" "$work/suite" "$work/clavigo"
chmod 644 "$work/docs/AGENT-GUIDE.md"
podman run --rm --pull=never --network none --read-only --user 101:101 \
    --security-opt no-new-privileges --cap-drop all --pids-limit 256 \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m,mode=1777 \
    -v "$work:/trial:ro" --workdir /trial/integration --entrypoint /trial/suite \
    "$image" -candidate=/trial/clavigo -test.timeout=240s -test.v "$@"
