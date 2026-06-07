# Configuration Guide

CornHub loads `config.yaml` by default. Use `--config <path>` to select another file. A `.env` file in the working directory is auto-loaded.

## Server

```yaml
host: ""
port: 8317
tls:
  enable: false
  cert: ""
  key: ""
```

- `host`: bind address. Use `127.0.0.1` for local-only access.
- `port`: HTTP listen port.
- `tls`: optional HTTPS certificate and key.

## Management API

```yaml
remote-management:
  allow-remote: false
  secret-key: ""
  disable-control-panel: false
  panel-github-repository: ""
```

- `secret-key` is required for `/v0/management` access.
- If empty, management routes are disabled.
- `allow-remote: false` keeps management restricted to localhost.
- `disable-control-panel` disables the bundled `/management.html` route.

## Downstream client keys

```yaml
api-keys:
  - "your-client-key"
```

Clients call the gateway with `Authorization: Bearer <api-key>`.

## Providers

Use provider-specific sections or the generic `providers` array. Prefer environment variables for upstream secrets.

```yaml
providers:
  - name: "example"
    type: "openai-compatible"
    base-url: "https://api.example.com/v1"
    api-key: "${UPSTREAM_API_KEY}"
    prefix: "team-a"
    priority: 100
    proxy-url: ""
    models:
      - name: "upstream-model"
        alias: "public-alias"
```

Important fields:

- `name`: provider identifier.
- `type`: protocol/translator hint.
- `base-url`: upstream endpoint.
- `api-key`: upstream credential, usually an environment reference.
- `api-key-entries`: optional multi-key form.
- `prefix`: optional routing prefix such as `team-a/model`.
- `priority`: scheduling weight/priority depending on routing mode.
- `proxy-url`: provider-specific proxy, `direct`, `none`, or `pool:<name>`.
- `models`: allowed model names and aliases.

## Routing and retry

```yaml
routing:
  strategy: "round-robin"
  session-affinity: false
  session-affinity-ttl: "1h"
request-retry: 3
max-retry-credentials: 0
max-retry-interval: 30
disable-cooling: false
```

- `round-robin`: distribute across available credentials.
- `fill-first`: prefer earlier/high-priority credentials.
- `session-affinity`: keep a conversation bound to the same credential when possible.
- Retry fields control failover across credentials after retryable failures.

## Traffic and injection detection

```yaml
traffic:
  enabled: false
  max-entries: 500
  persist-to-disk: false
  rules: []
  detection:
    enabled: false
    rules: []
```

- `traffic.enabled`: capture gateway traffic metadata and digest-safe evidence.
- `rules`: optional request/response rewrite rules.
- `detection.enabled`: enable prompt/context-injection detection.
- `detection.rules`: custom regex rules merged with built-ins.

## Security gateway

```yaml
security:
  mode: "monitor"
  egress:
    deny-private-network: true
    deny-metadata: true
    deny-unregistered: true
    allowed-schemes: ["https"]
    allowed-hosts: []
```

- `mode: monitor`: record and alert without fail-closed defaults.
- `mode: enforce`: enable wired enforcement paths after allowlists are validated.
- `allowed-hosts`: provider/API hosts allowed for scoped management calls and egress checks.

## Host Probe

```yaml
security:
  host-probe:
    enabled: false
    interval-seconds: 60
    inspect-process-args: false
    alert-sound: false
```

Host Probe is optional. It emits redacted suspicious process/network findings and can play a local alert sound. It does not install firewall rules or act as an endpoint security agent.

## Alerts

```yaml
security:
  alerts:
    max-events: 1024
    webhook:
      enabled: false
      url: ""
      cooldown-seconds: 30
```

Webhook payloads are redacted and bounded. They should still be sent only to trusted triage endpoints.

## Storage

The default backend is file-based. Optional storage backends are configured with environment variables such as `PGSTORE_*`, `GITSTORE_*`, and `OBJECTSTORE_*`.

## Comment coverage

`config.example.yaml` is the authoritative commented template. If you add a config field in code, add the corresponding example and comment there before release.
