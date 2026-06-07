# CornHub Quick Start

This guide starts a local CornHub gateway and connects an OpenAI-compatible client in about five minutes.

## 1. Requirements

- Go 1.26 or newer.
- A terminal with access to this repository.
- At least one upstream provider credential.

## 2. Create a config

```bash
cp config.example.yaml config.yaml
```

Edit `config.yaml`:

```yaml
remote-management:
  allow-remote: false
  secret-key: "change-me-management-key"

api-keys:
  - "change-me-client-key"

providers:
  - name: "my-openai-compatible"
    type: "openai-compatible"
    base-url: "https://api.example.com/v1"
    api-key: "${UPSTREAM_API_KEY}"
    models:
      - name: "gpt-4o-mini"
        alias: "gpt-4o-mini"
```

Prefer environment variables for real provider secrets:

```bash
export UPSTREAM_API_KEY='...'
```

## 3. Run the server

```bash
go run ./cmd/server --config config.yaml
```

Default local URL:

```text
http://127.0.0.1:8317
```

## 4. Open the Management Console

Open:

```text
http://127.0.0.1:8317/management.html
```

Use `remote-management.secret-key` to log in.

Recommended first checks:

1. **Providers**: add or test upstream credentials.
2. **Security → Overview**: check provider health and redacted alert state.
3. **Security → Injection**: enable detection rules after validating traffic.
4. **Security → Host Probe**: enable only if you want gateway-assist host activity signals.
5. **Analytics**: review usage and API key fingerprint statistics.

## 5. Send a request

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H 'Authorization: Bearer change-me-client-key' \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}'
```

## 6. Production posture checklist

Before exposing CornHub beyond localhost:

- Set a strong `remote-management.secret-key`.
- Keep `remote-management.allow-remote: false` unless protected by TLS and network access controls.
- Use HTTPS (`tls.enable: true`) or place the gateway behind a trusted TLS reverse proxy.
- Store provider secrets in environment variables or a supported secret backend.
- Enable traffic/security features in monitor mode first, then move selected controls to enforce mode.
- Review `docs/deployment.md` and `docs/security-management-hardening.md`.
