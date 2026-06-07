# Security Features

CornHub is a security-aware AI gateway. Its security scope is traffic, providers, credentials, and management surfaces connected to the gateway. It is not a full endpoint security product.

## Prompt and context injection detection

CornHub can inspect gateway traffic for instruction override, secret exfiltration, tool misuse, malicious response content, and other prompt-injection patterns.

Key properties:

- Request-phase scanning focuses on mutating methods such as `POST`, `PUT`, and `PATCH`.
- Response-phase scanning can flag or rewrite non-streaming responses. Streaming responses remain flag-first unless enforce-mode prebuffering is configured for high-risk routes.
- Built-in rules are always available; custom rules live under `traffic.detection.rules`.
- Findings are bridged through PDP and audit as redacted detector events.

## Response provenance and upstream tamper detection

CornHub tracks response origin confidence with multiple signals:

- Provider binding and egress context.
- Request/response body digests.
- Optional trusted relay signatures.
- Schema and shape anomalies.
- Malicious response-content patterns.
- Optional shadow replay using stored digest-safe evidence.

Low-confidence or suspicious responses can be routed to the review queue without exposing raw prompts, responses, headers, tokens, or local paths.

## Egress policy

`security.egress` classifies and controls gateway-visible provider destinations:

- Private network ranges.
- Link-local and metadata service addresses.
- Unregistered destinations.
- Allowed schemes and host allowlists.

In monitor mode, CornHub records and alerts. In enforce mode, wired high-risk paths can fail closed or restrict provider egress through PDP decisions.

## Containment

Security review and policy decisions can apply gateway-scoped containment actions, including provider credential `deny_egress`. This prevents the gateway from continuing to use a suspicious provider credential for outbound provider calls until released or expired.

## Audit and alerting

CornHub emits management-safe audit and alert records:

- Redacted event metadata.
- Bounded snippets and fingerprints.
- No raw provider keys.
- No raw prompts/responses by default.
- Optional webhook delivery with cooldown.
- Optional local alert sound for Host Probe findings.

## Host Probe

Host Probe is an optional gateway-assist probe that reads OS snapshots to detect suspicious outbound process activity.

It can flag:

- Sensitive commands.
- Sensitive file access patterns.
- HTTP upload methods such as `POST` and `PUT`.
- Connections to metadata/private/unregistered destinations.
- C2-like process and destination combinations.

Limitations:

- It does not install firewall rules.
- It does not kill or quarantine processes.
- It does not replace EDR, antivirus, OS hardening, or host firewalls.
- Raw process arguments are not stored in audit or UI records.

## Review workflow

Security review supports:

- Redacted traffic detail.
- Shadow replay detail and rerun.
- Mark-safe disposition.
- JSON export of safe summaries.
- Provider key containment actions.
