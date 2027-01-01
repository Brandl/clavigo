#!/bin/sh
# From the repository root, with rootless Podman and the nginx image already local.
set -eu
umask 077
work=$(mktemp -d /dev/shm/clavigo-recovery.XXXXXXXX)
bin=$(mktemp -d)
trap 'rm -rf "$work" "$bin"' EXIT
CGO_ENABLED=0 go build -o "$bin/clavigo" .
mkdir "$work/fixture" "$work/archive" "$work/keys" "$work/client"
openssl rand -hex 32 > "$work/password"
openssl rand -hex 32 > "$work/client/identity"
openssl rand -hex 32 > "$work/fixture/bearer"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -keyout "$work/fixture/key" \
    -out "$work/fixture/cert" 2>"$work/openssl.log"
cat > "$work/fixture/nginx.conf" <<EOF
events {}
http {
    access_log /tmp/calls;
    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate /fixture/cert;
        ssl_certificate_key /fixture/key;
        location = /runs {
            if (\$http_authorization != "Bearer $(cat "$work/fixture/bearer")") { return 401; }
            return 200 'builds-ok';
        }
    }
}
EOF
# Destroy the source before restore. Preserve the operator file separately
# from the archive and explicitly reattach it after reviewing the restore.
for phase in backup restore; do
    mode=rw
    if [ "$phase" = restore ]; then mode=ro; fi
    podman run --rm -i --pull=never --network none --user 0 --entrypoint /bin/sh \
        -v "$bin/clavigo:/usr/local/bin/clavigo:ro" -v "$work/fixture:/fixture:ro" \
        -v "$work/archive:/archive:$mode" -v "$work/keys:/keys:$mode" \
        -v "$work/password:/password:ro" -v "$work/client:/client:$mode" docker.io/nginxinc/nginx-unprivileged:stable-alpine \
        -eu -s "$phase" <<'CONTAINER'
umask 077
cd /tmp
export CLAVIGO_VAULT=/tmp/vault.db CLAVIGO_KEY_FILE=/keys/vault.key
export CLAVIGO_OPERATOR_FILE=/tmp/operator.json
# Disposable test input, not a deployment mechanism. Never export to clients.
admin() { CLAVIGO_PASSWORD_FD=3 clavigo "$@" 3</password; }
if [ "$1" = backup ]; then
    chmod 700 /keys
    admin init
    cp /tmp/operator.json /keys/operator.json
fi
export CLAVIGO_SOCKET=/tmp/broker.sock
export CLAVIGO_CLIENT_TOKEN_FILE=/client/identity SSL_CERT_FILE=/fixture/cert
export CLAVIGO_CLIENTS="{\"bakery\":\"$(cat /client/identity)\"}"
nginx -c /fixture/nginx.conf
start() {
    CLAVIGO_PASSWORD_FD=3 clavigo serve builds 3</password &
    broker=$!
    for i in $(seq 1 100); do
        if clavigo status >/dev/null 2>&1; then return; fi
        kill -0 "$broker"
        sleep 0.05
    done
    exit 1
}
reject() {
    expected=$1; shift
    if timeout 5 "$@" >result 2>&1; then exit 1; fi
    grep -Fq "$expected" result || { cat result >&2; exit 1; }
}
if [ "$1" = backup ]; then
    tr -d '\n' </fixture/bearer | admin resources add builds https://127.0.0.1:8443
    admin resources add sdk --secret builds --field value --borrow
    admin access grant builds identity:bakery --duration permanent --uses unlimited --allow 'GET /runs'
    start
    # Keep the session live across the snapshot, not merely in the audit history.
    clavigo run --session -- sh -eu -c '
        printf %s "$CLAVIGO_CLIENT_TOKEN" >/client/session
        test "$(clavigo curl https://builds/runs)" = builds-ok
        touch /tmp/ready
        while [ ! -f /tmp/done ]; do sleep 0.1; done
    ' &
    launcher=$!
    for i in $(seq 1 100); do
        if test -f ready; then break; fi
        kill -0 "$launcher"
        sleep 0.05
    done
    test -f ready
    admin sessions list >sessions
    admin access list --all >grants
    test -s sessions && test -s grants || exit 1
    admin vault backup /archive/monday
    CLAVIGO_CLIENT_TOKEN_FILE=/client/session clavigo status >/dev/null
    admin resources remove sdk
    touch done
    wait "$launcher"
    echo 'Snapshot taken with a live session and standing grant; disclosure removed later.'
else
    test ! -e "$CLAVIGO_VAULT"
    admin vault restore /archive/monday
    reject 'restore review' env CLAVIGO_PASSWORD_FD=3 clavigo serve builds 3</password
    admin resources list >bindings
    grep -q '"name":"sdk"' bindings
    admin resources remove sdk
    admin vault activate --reviewed
    cp /keys/operator.json /tmp/operator.json
    admin resources list >bindings
    if grep -q '"name":"sdk"' bindings; then exit 1; fi
    admin sessions list >sessions
    admin access list --all >grants
    test ! -s sessions
    test ! -s grants
    start
    reject '401 Unauthorized' env CLAVIGO_CLIENT_TOKEN_FILE=/client/session clavigo status
    reject '403 Forbidden' clavigo curl https://builds/runs
    test ! -s calls
    admin access grant builds identity:bakery --allow 'GET /runs'
    test "$(clavigo curl https://builds/runs)" = builds-ok
    reject '403 Forbidden' clavigo curl https://builds/runs
    echo 'Review enforced; stale binding removed, old session and grant rejected, fresh read succeeded.'
fi
test "$(wc -l <calls)" -eq 1
kill "$broker"
wait "$broker"
CONTAINER
done
