# Clavigo

An agent asks for a named HTTPS request. You review the client, destination and expiry in a browser. If you approve, Clavigo sends one GET with its own bearer token and returns the result to that client. The agent never needs the provider key.

For applications that must authenticate directly, [workload delivery](WORKLOADS.md) requires a separate disclosure-only resource and explicit approval to hand over plaintext. Relay keys cannot be borrowed.

This prototype serves one resource per process. Clients use a Unix socket; the operator opens a loopback URL on the broker host. Use a disposable key. Anyone who can inspect the broker process can read its credentials. A successful upstream response can also echo a secret.

## Try it without an account

With Go 1.26 on Linux, run `go mod download`, then `CGO_ENABLED=0 GOPROXY=off go test -v ./...`. The tests run the CLI, broker, HTTPS upstream and OIDC provider locally.

## Approve a model listing

In Bash, create a private directory and choose a local operator password. Use a temporary OpenAI project key restricted to reading models. The only upstream call is `GET /v1/models`.

```bash
CGO_ENABLED=0 go build -o clavigo .
work=$(mktemp -d)
export CLAVIGO_SOCKET="$work/broker.sock"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
./clavigo init "$work/operator.json"
read -rsp 'OpenAI project key: ' key; echo
CLAVIGO_OPERATOR_FILE="$work/operator.json" \
CLAVIGO_CLIENTS="{\"agentic\":\"$CLAVIGO_CLIENT_TOKEN\"}" \
CLAVIGO_UPSTREAM_TOKEN="$key" \
./clavigo server openai-models https://api.openai.com/v1/models &
broker=$!
unset key
```

Once the broker reports `Listening`, run:

```bash
./clavigo request openai-models --reason 'Check which models the project can use'
```

Open the printed link, sign in and choose **Approve once** or **Deny**. The link alone authorizes nothing. The CLI writes the model list to stdout and prompts or errors to stderr. A failed upstream call still spends the approval.

Run `kill "$broker"` to stop. Restarting invalidates all requests and approvals. To reset the local password, stop the broker, initialize a new file and restart with that file.

## Use OpenID Connect instead

Omit `CLAVIGO_OPERATOR_FILE`. Set `CLAVIGO_OIDC_ISSUER`, `CLAVIGO_OIDC_CLIENT_ID` and `CLAVIGO_OIDC_SUBJECT` to the issuer URL, client ID and operator’s exact `sub` claim. Supply `CLAVIGO_OIDC_CLIENT_SECRET` for a confidential client. Register `http://127.0.0.1:8787/callback` for authorization code flow with PKCE. Failed discovery stops startup; it never enables password login.

The default review address is `127.0.0.1:8787` (`CLAVIGO_LISTEN`). Requests expire after five minutes (`CLAVIGO_APPROVAL_TTL`, maximum `15m`). Give each entry in `CLAVIGO_CLIENTS` a different random token. Only the server needs the full map.

For an opt-in live test, set `CLAVIGO_TEST_OPENAI_KEY` and run `go test -count=1 -run '^TestOpenAI$' -live-openai`. The test approves its own model listing. It does not run inference.

[Design](ARCHITECTURE.md) · [Trust boundaries](SECURITY.md) · [Roadmap](PLAN.md)
