# Clavigo

Clavigo lets a client call a named HTTPS endpoint without receiving the provider’s API key. The broker owns the URL and sends a fresh GET with its own bearer token. The client cannot change the path, add query parameters or follow a redirect through the broker.

**Current scope:** one local client, one resource, no approval step. Anyone with the client token and socket access can repeat the request. Use a disposable key. A process that can inspect the broker’s environment can read its credentials.

## Try it without an account

```sh
CGO_ENABLED=0 go test -v -run '^TestRelay$'
```

This builds the binary, starts a broker and a local HTTPS server, and runs the CLI against them. No external API calls are made.

## List OpenAI models

Build with Go 1.25 or newer on a Unix host. Run this Bash example with a temporary project key restricted to reading models. The prompt passes the key only to the server.

```bash
CGO_ENABLED=0 go build -o clavigo .
export CLAVIGO_SOCKET="$(mktemp -d)/broker.sock"
export CLAVIGO_CLIENT_TOKEN="$(openssl rand -hex 32)"
read -rsp 'OpenAI project key: ' key; echo
CLAVIGO_UPSTREAM_TOKEN="$key" ./clavigo server openai-models https://api.openai.com/v1/models &
broker=$!
unset key
```

After the broker reports `Listening`, run:

```bash
./clavigo request openai-models
kill "$broker"
```

The CLI writes the successful response body to stdout and errors to stderr. Only register endpoints whose responses you trust: a successful response can echo a credential.

For an opt-in live check, set `CLAVIGO_TEST_OPENAI_KEY` and run `go test -count=1 -run '^TestOpenAI$' -live-openai`. It checks the model list without starting inference.

## Next: operator approval

An agent requests `latest-report` to diagnose a failed build. The operator signs in locally or through OIDC and approves one attempt. A second client cannot redeem that approval, even with a copy of the link.

[Design](ARCHITECTURE.md) · [Trust boundaries](SECURITY.md) · [Roadmap](PLAN.md)
