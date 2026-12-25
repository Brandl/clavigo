# Clavigo

Clavigo lets an operator approve an agent’s access to a service without handing the agent the service credential. It’s a self-hosted project in design. There is no runnable release yet.

Run it with one local operator account or connect an OpenID Connect provider. Either way, each machine has its own identity.

Suppose a build failed. An agent needs the latest report, but your API key also lets it delete builds. You register `GET https://builds.example.org/reports/latest` as `latest-report` and keep the key on the broker.

```console
$ clavigo request latest-report --reason 'Diagnose the failed build'
Waiting for approval: https://clavigo.example.org/approve/7K4M-P9Q2
```

You sign in, check the requesting identity and destination, and approve one attempt. Clavigo sends the request. The CLI writes the report to stdout and the approval prompt to stderr, so a script can consume the report unchanged.

The report itself is now in the agent’s hands. Only register endpoints whose responses you’re prepared to share.

[Design](ARCHITECTURE.md) · [Trust boundaries](SECURITY.md) · [First milestones](PLAN.md)
