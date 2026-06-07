# CornHub

CornHub is a Go provider aggregation gateway for OpenAI-, Gemini-, Claude-, Codex-, and generic OpenAI-compatible clients. It exposes compatible API routes, balances traffic across provider credentials, and adds management-safe security controls for prompt-injection detection, response provenance, egress policy, alerting, review, and usage analytics.

## What it does

- Aggregates multiple AI providers behind one gateway endpoint.
- Supports provider routing, round-robin/fill-first selection, model aliases, prefixes, and proxy pools.
- Provides a bundled Management Console at `/management.html` when remote management is enabled and a management key is configured.
- Captures digest-only traffic evidence by default and detects prompt/context injection on request and response paths.
- Verifies upstream response provenance with relay signatures, response digests, malicious-pattern checks, and optional shadow replay evidence.
- Enforces gateway-scoped egress/containment decisions for provider credentials.
- Offers an optional host probe for suspicious process/network signals. It is a gateway-assist probe, not a full EDR, antivirus, or host firewall.
- Tracks usage, API key fingerprints, provider/model statistics, latency, and rough cost estimates.

## Quick start

```bash
git clone https://github.com/H1d3rOne/CornHub.git
cd CornHub
cp config.example.yaml config.yaml
# Edit config.yaml: set remote-management.secret-key and at least one provider/API key.
go run ./cmd/server --config config.yaml
```

Open:

```text
http://127.0.0.1:8317/management.html
```

Use the management key from `config.yaml`, then add providers under **Providers** and review security posture under **Security**.

Send an OpenAI-compatible request:

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H 'Authorization: Bearer your-api-key-1' \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}'
```

## Documentation

- [Quick start](docs/quick-start.md)
- [Security features](docs/security-features.md)
- [Configuration guide](docs/configuration.md)
- [Integrations](docs/integrations.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Deployment](docs/deployment.md)
- [Security management hardening](docs/security-management-hardening.md)
- [SDK usage](docs/sdk-usage.md)

## Development

```bash
gofmt -w .
go test ./...
go build -o cornhub ./cmd/server
```

Common flags:

```bash
go run ./cmd/server --config config.yaml
go run ./cmd/server --standalone
go run ./cmd/server --tui
go run ./cmd/server --local-model
```

## Security scope

CornHub protects traffic and providers connected through the gateway. Host Probe adds local suspicious-activity signals that can help detect provider-induced dangerous behavior, but it does not replace OS hardening, EDR, antivirus, host firewalls, or endpoint policy management.
