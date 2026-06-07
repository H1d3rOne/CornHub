# Troubleshooting

## Management Console does not open

1. Confirm the server is running and the port is correct.
2. Check `remote-management.secret-key`; if empty, management routes are disabled.
3. If connecting remotely, set `remote-management.allow-remote: true` only behind TLS and network access controls.
4. Check browser console/network errors for `/v0/management/config`.

## Management login fails

- Use the management key, not a downstream client API key.
- Restart after changing `config.yaml` if hot reload is not enabled for the edited field.
- Avoid copying trailing spaces.

## Provider returns 401 or 403

- Verify the upstream API key and base URL.
- Use **Providers → Test connectivity** if available.
- Check whether a provider-specific proxy is required.
- Confirm the requested model exists upstream or is mapped as an alias.

## Requests return 404 for a model

- Confirm provider `models` includes the upstream `name` or desired `alias`.
- If prefixes are enabled, call `prefix/model`.
- Check `force-model-prefix` behavior.

## Traffic or Guard shows no data

- Enable `traffic.enabled`.
- Enable `traffic.detection.enabled` for injection findings.
- Send a new request after enabling; previous traffic may not be retained.
- Increase `traffic.max-entries` if the ring buffer is too small.

## Host Probe shows no findings

- Enable `security.host-probe.enabled`.
- Wait for at least one `interval-seconds` cycle.
- On some systems, OS tools such as `lsof`, `netstat`, or `ps` may have limited permissions.
- Host Probe is signal-only; clean output does not prove the host is safe.

## Alert sound does not play

- Enable `security.host-probe.alert-sound` in config or the UI.
- Confirm the host running CornHub has an audio output command available.
- Check alert cooldown settings.

## Analytics is empty

- Enable `usage-statistics-enabled` if usage aggregation is disabled.
- Send new requests through the gateway.
- API key fingerprint data appears only for in-memory API-key auths known to the gateway.
- Estimated cost needs token data; providers that do not return token usage may show zero estimate.

## Enforce mode blocks too much

- Switch back to `security.mode: monitor`.
- Add required provider hosts to `security.egress.allowed-hosts`.
- Review Security → Audit and Security → Containment for the blocking decision.
- Re-enable enforce mode only after allowlists are validated.
