# Management API Security Hardening

CornHub's Management API can change provider credentials, replay requests, inspect traffic, and call external APIs. Treat it as an administrative interface and keep it private by default.

## Recommended defaults

```yaml
host: "127.0.0.1"
remote-management:
  allow-remote: false
  secret-key: "" # Set a strong key before enabling the Management API.
security:
  mode: enforce
  management:
    api-call-mode: "disabled"
    api-call-max-response-bytes: 1048576
    allow-raw-config-export: false
```

## Access control

- Leave `remote-management.allow-remote` as `false` unless the API is behind a trusted private network or reverse proxy.
- Set `remote-management.secret-key` before exposing `/v0/management/*`. Plaintext keys in config are hashed on startup.
- All management requests, including localhost requests, must provide the management key when the Management API is enabled.
- Repeated failed authentication attempts are temporarily locked out per client IP and audited.

## Secret exposure controls

Management JSON endpoints redact API keys, provider credentials, sensitive headers, sensitive URL query parameters, proxy userinfo, and usage queue identifiers. Responses include stable fingerprints where operators need to identify a key without seeing the raw value.

`GET /v0/management/config.yaml` is a raw export endpoint. In `security.mode: enforce`, it is blocked unless `security.management.allow-raw-config-export` is explicitly set to `true`.

When updating credentials from the UI, the literal value `[REDACTED]` preserves the existing stored secret instead of overwriting it.

## Management `api-call` egress policy

`POST /v0/management/api-call` supports three modes:

- `disabled`: block the endpoint.
- `monitor`: legacy compatibility mode with auditing and response size limits.
- `scoped`: allow only safe methods, HTTPS targets, configured/provider-bound hosts, and requests without `Host` header override.

In `security.mode: enforce`, an empty `api-call-mode` defaults to `disabled`. Use `scoped` only for known provider/API hosts.

## Verification checklist

- `go test ./internal/api/handlers/management ./internal/config ./internal/security/egress`
- `go test ./...`
- `go build -o test-output ./cmd/server && rm test-output`
