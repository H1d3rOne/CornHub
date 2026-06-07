# Integrations

CornHub is designed to sit between AI clients and upstream providers.

## OpenAI-compatible clients

Point the client base URL to CornHub:

```text
http://127.0.0.1:8317/v1
```

Use one of the downstream `api-keys` as the client API key.

Example:

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H 'Authorization: Bearer your-client-key' \
  -H 'Content-Type: application/json' \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}'
```

## Claude-compatible clients

Use the Claude-compatible route supported by the SDK/API layer and set the client API key to a CornHub downstream key. Configure Anthropic-compatible upstream credentials in the Management Console or config file.

## Gemini-compatible clients

Configure Gemini upstream credentials under the Gemini provider section. Clients should call the corresponding Gemini-compatible endpoint exposed by the gateway.

## Codex / WebSocket clients

Enable `ws-auth` unless the deployment is isolated. WebSocket clients must authenticate with a downstream API key when `ws-auth: true`.

## Model prefixes

If a provider has `prefix: team-a`, clients can target it with:

```text
team-a/model-name
```

Use `force-model-prefix: true` when you want unprefixed requests to avoid prefixed providers.

## Proxy pools

Create proxy pool entries in **Proxy Pool** and reference them from providers as:

```yaml
proxy-url: "pool:proxy-a"
```

Use `direct` or `none` to bypass global proxies for a provider.
