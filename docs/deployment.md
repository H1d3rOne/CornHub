# Deployment

## Recommended topology

For a single-user or team gateway:

```text
client tools -> TLS reverse proxy -> CornHub -> upstream AI providers
```

Keep management access local or behind trusted network controls.

## Local service

```bash
go build -o cornhub ./cmd/server
./cornhub --config config.yaml
```

Use a process supervisor such as systemd, launchd, Docker, or your platform's service manager.

## Docker

Use the included Dockerfile or compose files as a starting point. Mount `config.yaml` and inject provider secrets through environment variables rather than baking them into images.

## TLS

Either configure CornHub TLS directly:

```yaml
tls:
  enable: true
  cert: "/path/fullchain.pem"
  key: "/path/privkey.pem"
```

or terminate TLS in a reverse proxy and bind CornHub to localhost/private network only.

## Management hardening

- Set a strong `remote-management.secret-key`.
- Prefer `remote-management.allow-remote: false`.
- If remote management is necessary, require TLS and network allowlists.
- Disable the control panel if you only need API-based management.
- Keep logs and traffic evidence redacted by default.

## Provider and egress hardening

- Use explicit provider hosts in `security.egress.allowed-hosts`.
- Start with `security.mode: monitor`.
- Enable `traffic.enabled` and `traffic.detection.enabled` in monitor mode.
- Review alerts and false positives.
- Move selected paths to enforce mode only after validation.

## Host Probe deployment

Host Probe is optional and should run only where CornHub itself is expected to observe host-side process/network signals.

Recommended settings for first rollout:

```yaml
security:
  host-probe:
    enabled: true
    inspect-process-args: false
    alert-sound: false
```

Enable argument inspection and alert sound only after confirming privacy and operator expectations.

## Backup and persistence

- Back up `config.yaml` and any configured storage backend.
- Avoid backing up raw provider secrets into shared artifacts.
- Retain audit and alert history according to local policy.

## Upgrade procedure

1. Build and test the new binary.
2. Review `config.example.yaml` for new fields.
3. Back up current config and state.
4. Start in monitor mode if security behavior changed.
5. Confirm Management Console, provider health, and a sample request.
