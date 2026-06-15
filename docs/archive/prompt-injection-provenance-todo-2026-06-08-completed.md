# Prompt Injection Provenance TODO

This checklist tracks the path from text-only prompt-injection detection to a security-gateway posture that can reason about both **content risk** and **response origin trust**.

## Goal

A response can contain injection-like text because the model generated it, because the model was induced by a malicious prompt, or because an upstream relay modified the response. Text alone cannot reliably distinguish those cases. CornHub should therefore evaluate two independent dimensions:

- `content_risk`: whether the request or response contains dangerous instructions or exfiltration patterns.
- `origin_confidence`: whether the response provenance, provider protocol shape, and upstream metadata look trustworthy.

PDP should combine both dimensions into decisions such as monitor, block, disable tools, restrict egress, force replay, or route to a safer provider.

## Project scope boundary

CornHub's security-gateway scope is the **gateway process** plus the optional
**Host Probe** assistant:

- Gateway scope: all provider calls, provider support requests, replay routes,
  management scoped API calls, prompt-injection/provenance decisions, egress
  PEP decisions, audit events, alerts, and gateway-level containment for
  providers, credentials, downstream keys, routes, models, and tenants.
- Host Probe scope: read-only host observations that help detect suspicious
  command execution, sensitive information access, upload-like HTTP methods, and
  suspicious process/network activity, then publish sanitized findings into the
  gateway security UI, audit stream, and alert flow.

Non-goals for this project:

- installing or managing operating-system firewalls, kernel extensions, EDR
  hooks, process killers, filesystem quarantine, or malware cleanup;
- hard-blocking arbitrary subprocesses, IDE plugins, browsers, package managers,
  or shells that bypass the CornHub gateway process.

Those host/container controls can still be documented as optional external
integration guidance, but they are not completion criteria for CornHub itself.

## Current maturity assessment

The prompt-injection subsystem is **not yet complete**. It has moved beyond
plain text matching into an early security-gateway loop, but it still cannot
cryptographically prove whether suspicious text was model-generated, prompt-
induced, or injected by an upstream relay.

What is solid now:

- Request/response Guard detection with normalized matching.
- PDP/audit publication for Guard and basic provenance findings.
- Non-streaming Guard block enforcement.
- Guard-risk egress restrictions in enforce mode.
- Basic client-facing response provenance: request/final/translated/upstream
  executor-observed body digests, header fingerprint, provider request id hints,
  provider/auth/model binding, provider protocol shape checks, and
  `origin_confidence`.
- Byte-for-byte raw upstream transport digests for line-scanned streaming
  executors before scanner tokenization and complete HTTP response body reads
  before translation/enforcement.
- Digest-only shadow replay dry-run job metadata for suspicious responses.
- Opt-in encrypted raw evidence storage, asynchronous replay workers, and a
  manual replay trigger that keep public traffic/audit records digest-only.

Critical gaps before calling this "complete":

1. Extend replay coverage beyond bounded non-streaming evidence to streaming
   and multi-turn flows while keeping public traffic/audit records digest-only.
   - Bounded, non-truncated SSE streams now persist encrypted replay evidence
     and can be queued to async shadow replay workers after stream completion.
2. Complete gateway-level containment: active containment state, TTL expiry,
   release workflow, and enforcement linkage for downstream keys, provider
   credentials, routes, models, tenants, egress decisions, and shadow replay
   escalation.
3. Continue expanding low-origin/tamper actions beyond the shipped bounded
   non-streaming path, especially for streaming and multi-turn sessions.
4. Productize Host Probe as an assistant signal source: stronger triage
   summaries, alert delivery, acknowledgement/silencing, and UI validation,
   without turning it into a host firewall or EDR.

## Phase 1: Provenance evidence chain

- [x] Add bounded captured request-body digest to traffic records.
- [x] Add bounded client-facing response-body digest to traffic records.
- [x] Add upstream raw-response digest at executor/transport level before translation.
  - [x] executor-observed HTTP/WebSocket upstream chunk digest wired into traffic provenance
  - [x] byte-for-byte transport digest for line-scanned streams
  - [x] byte-for-byte transport digest for complete HTTP response body reads
- [x] Add translated-response digest after protocol conversion.
  - [x] record translated/client-protocol response digest separately from final client-facing digest
  - [x] keep final response digest aligned with local Guard block/rewrite output
- [x] Capture non-secret upstream identifiers when present:
  - [x] client-facing provider request id headers (`x-request-id`, `anthropic-request-id`, `x-goog-request-id`, `cf-ray`, etc.)
  - [x] executor-level provider/route/auth binding id
  - [x] model requested and model resolved
  - [x] status code and content type at the traffic boundary
- [x] Add rolling hash support for SSE streams.
  - [x] client-facing rolling digest recorded for all streamed bytes
  - [x] executor-observed upstream rolling digest
- [x] Store only hashes, redacted snippets, and bounded metadata in public audit/traffic records.

## Phase 2: Provider protocol shape checks

- [x] Add client-facing schema checks for OpenAI Chat Completions.
- [x] Add client-facing schema checks for OpenAI Responses.
- [x] Add client-facing schema checks for Claude Messages.
- [x] Add client-facing schema checks for Gemini `generateContent` responses.
- [x] Add SSE framing checks:
  - [x] valid `data:` frames
  - [x] correct `[DONE]` termination where expected
  - [x] valid event ordering for Responses API
  - [x] no malformed JSON chunks after successful stream start
- [x] Emit detector findings:
  - [x] `provider_shape_anomaly`
  - [x] `response_origin_unverified`
  - [x] `upstream_tamper_suspected`
  - [x] `low_confidence_tool_call`
  - [x] `shadow_replay_divergence` from the evidence-gated replay runner result
  - [x] `model_generated_injection_like_content`

## Phase 3: Signed relay verification

- [x] Define a signed relay header contract:
  - `X-CornHub-Request-Digest`
  - `X-CornHub-Response-Digest`
  - `X-CornHub-Signature`
  - `X-CornHub-Key-Id`
  - `X-CornHub-Timestamp`
  - `X-CornHub-Nonce`
  - optional `X-CornHub-Upstream-Request-Id`
- [x] Sign method, path, request digest, response digest, provider, model, timestamp, nonce, and upstream request id.
- [x] Verify Ed25519 signatures in CornHub.
- [x] Detect replayed nonce/timestamp windows and emit response provenance findings.
- [x] Reject replayed nonce/timestamp windows in enforce mode for non-streaming responses and required-relay SSE prebuffered responses.
- [x] Surface relay signature state as `origin_confidence` evidence.

## Phase 4: Shadow/direct replay

- [x] Add a dry-run replay job model for suspicious responses.
  - [x] Queue digest-only `shadow_replay` job summaries for low
        `origin_confidence`, relay signature failures, provider shape anomalies,
        upstream tamper findings, and low-confidence tool calls.
  - [x] Record job id/status/route/reason in traffic provenance and propagate
        job metadata into PDP/audit findings without retaining raw bodies.
- [x] Add an evidence-gated replay runner skeleton.
  - [x] Require opt-in raw request evidence to match the queued request digest
        before any replay executor is called.
  - [x] Verify original-response evidence against the queued response digests
        when an original response body is available.
  - [x] Persist only replay/original digests, header fingerprints, risk labels,
        and findings in replay results.
- [x] Support replay to a direct provider route when credentials are available.
  - [x] Add an explicit HTTP replay executor for configured direct-provider
        route targets with route-scoped credentials.
  - [x] Wire configured direct-provider route headers into the runtime executor
        without storing secrets in replay jobs or results.
- [x] Support replay to a trusted backup route.
  - [x] Add an explicit HTTP replay executor for configured trusted-backup
        route targets.
  - [x] Wire trusted-backup route configuration into the server traffic runtime
        lifecycle.
- [x] Compare semantic risk rather than exact text:
  - [x] same secret-exfiltration instruction
  - [x] same policy-override instruction
  - [x] same tool/egress escalation
  - [x] tool/function-call presence
  - [x] provider-schema validity drift
  - [x] large unexplained semantic divergence
- [x] Emit `shadow_replay_divergence` findings into PDP/audit.
  - [x] produce digest-only `shadow_replay_divergence` findings from runner results
  - [x] bridge persisted runner findings into PDP/audit streams
- [x] Add digest-only replay operability status.
  - [x] Management API reports whether a job has encrypted evidence available,
        whether async workers are enabled, whether an executor/result store is
        configured, and the last persisted replay status.
  - [x] Status responses expose only job ids, digests, timestamps, booleans,
        route/provider labels, and replay status; no raw body/header/path.
- [x] Add bounded streaming replay evidence handoff.
  - [x] Non-truncated streaming responses can persist encrypted evidence and
        queue async replay jobs after the stream completes.
  - [x] Streaming replay remains digest-only in public traffic/audit records and
        avoids synchronous replay on already-delivered streams.

## Phase 5: PDP/PEP actions

- [x] Keep content-risk blocking independent from origin-confidence scoring.
- [x] If `content_risk=block`, block request or non-streaming response.
- [x] If `origin_confidence=low`, disable tool calls or restrict egress.
  - [x] non-streaming low-confidence responses with tool/function calls are
        rewritten to remove tool calls and bridged to PDP as `rewrite` /
        `disable_tools`
  - [x] egress restriction for low-confidence origin state
- [x] If `tamper_suspected=true`, force replay or route to direct provider.
  - [x] Tamper provenance findings carry `force_replay`,
        `route_direct_provider`, and `tamper_suspected` PDP metadata.
  - [x] Enforce-mode bounded non-streaming tamper findings force synchronous
        direct-provider shadow replay before client delivery when evidence and
        a direct replay route are configured.
  - [x] Egress PDP decisions now emit a distinct
        `tamper_suspected_egress_restricted` reason in addition to the broader
        low-origin restriction.
- [x] If Guard risk is present, keep egress deny/enforce behavior in enforce mode.
- [x] Add streaming pre-buffer enforcement for high-risk routes.
  - [x] Required signed-relay SSE routes prebuffer before first byte and fail closed on relay verification failure.
  - [x] General high-risk Guard streaming routes prebuffer before first byte when enforce mode and response block rules are active.

## Current execution status

- [x] Guard findings are bridged into PDP and `detector_finding` audit events.
- [x] Request and non-streaming response Guard `block` actions are enforceable.
- [x] High-risk streaming Guard `block` actions prebuffer before first byte and
      fail closed in enforce mode.
- [x] Guard risk labels restrict provider egress in enforce mode.
- [x] Low-origin-confidence labels restrict provider egress in enforce mode and
      monitor in monitor mode.
- [x] Tamper suspicion labels restrict provider egress with a dedicated
      `tamper_suspected_egress_restricted` reason.
- [x] Shadow replay dry-run job model.
  - [x] Suspicious responses produce digest-only replay job metadata.
  - [x] PDP/audit findings carry the dry-run job id for later runner handoff.
- [x] Basic response provenance verifier wired into traffic middleware.
- [x] High-origin-confidence Guard-risk responses emit `model_generated_injection_like_content`, so model-origin content risk is separated from low-origin tamper suspicion.
- [x] Provenance summaries are recorded even when detector publishing is disabled but traffic capture is active.
- [x] Provenance findings publish to PDP/audit in monitor mode when detection is enabled.
- [x] Executor-level raw upstream provenance capture.
  - [x] executor-observed upstream response digest recorded in provenance summaries.
  - [x] byte-for-byte raw transport digest for line-scanned streams.
  - [x] byte-for-byte raw transport digest for complete HTTP response body reads.
  - [x] executor route/auth/model binding.
- [x] SSE shape validator, client-facing rolling stream hashes, translated response digest, and route/auth/model binding.
- [x] Low-confidence non-streaming tool-call responses are rewritten to disable
      tools before client delivery and audited through PDP.
- [x] Signed relay verification.
  - [x] Ed25519 header verification using configured `security.relay.public-keys`.
  - [x] Canonical relay signing payload and header contract.
  - [x] Timestamp skew and nonce replay detection.
  - [x] Relay signature state recorded in traffic provenance and PDP/audit metadata.
  - [x] Enforce-mode fail-closed response handling for required relay failures on
        non-streaming responses.
  - [x] Enforce-mode first-byte prebuffer fail-closed handling for required
        relay failures on SSE streaming responses.
- [x] Shadow replay.
  - [x] Dry-run replay job model and traffic/PDP metadata.
  - [x] Evidence-gated replay runner and semantic-risk comparator skeleton.
  - [x] Persisted replay results can publish digest-only divergence findings
        through PDP and `detector_finding` audit without raw bodies.
  - [x] Large unexplained semantic divergence is detected from bounded replay evidence without persisting raw bodies.
  - [x] Encrypted raw evidence storage is opt-in via `capture-evidence` +
        `persist-evidence`; public traffic/audit/replay result records stay digest-only.
  - [x] Stored evidence can be replayed by background workers or a manual
        management trigger after digest verification.
  - [x] Enforce-mode tamper suspicion bypasses async delay and performs a
        bounded synchronous direct-provider replay when configured.
  - [x] Actual direct-provider / trusted-backup runner.
    - [x] Minimal HTTP executor/handoff for explicit direct-provider and
          trusted-backup routes.
    - [x] Replay requests add `X-CornHub-Shadow-Replay` markers, bound response
          reads, and persist truncation state as digest-only metadata.
    - [x] Client `Authorization` / `Cookie` / API-key headers are not forwarded
          by default; route-scoped headers provide replay credentials.
    - [x] Runtime configuration and durable result storage.
      - [x] `security.shadow-replay` config feeds the traffic runtime executor.
      - [x] JSONL result store persists digest-only replay outcomes under the
            configured path or the logs directory.
      - [x] Management API exposes persisted digest-only replay results for operator review.
    - [x] Opt-in raw evidence handoff and runner trigger.
      - [x] `capture-evidence` gates in-process raw request/response handoff.
      - [x] Bounded non-streaming replay runs through the configured executor
            and persists only digest-only results.
      - [x] Divergent replay results publish `shadow_replay_divergence` through
            PDP/audit without storing raw bodies in traffic/audit records.
      - [x] Durable encrypted raw evidence storage and asynchronous replay
            workers for delayed/manual replay.
      - [x] Manual management trigger can replay a stored evidence job without
            exposing raw bodies.
      - [x] Management status endpoint exposes digest-only replay readiness
            for one job id, including evidence availability, async worker
            state, executor/result-store readiness, and latest replay status.
      - [x] Bounded streaming responses with replay-triggering provenance
            findings can hand off encrypted evidence to async replay workers
            once the stream completes.

## Phase 6: Provider egress coverage

- [x] Add egress PEP coverage for the Amp upstream reverse proxy transport.
- [x] Add egress PEP coverage for HTTP shadow replay routes.
- [x] Complete an all-provider outbound coverage audit proving every provider
      HTTP/WebSocket/fallback path uses an egress-aware transport before network
      I/O.
- [x] Add DNS-answer classification before provider HTTP/WebSocket egress
      decisions so allowlisted hostnames that resolve to private, local, or
      metadata IPs are denied in enforce mode.
- [x] Add egress PEP coverage for OAuth/token acquisition and refresh clients
      used by Codex, Claude, xAI, Kimi, and Antigravity helper requests.

## Phase 7: Host Probe assistant

- [x] Add disabled-by-default `security.host-probe` configuration with scan
      interval, command timeout, event cap, dedupe window, allowed hosts,
      allowed process basenames, and high-risk process basenames.
- [x] Add a read-only Host Probe service using `lsof -nP -iTCP -iUDP` with a
      `netstat -anv` fallback to snapshot listeners and outbound connections.
- [x] Classify outbound process connections by remote scope (`public`,
      `private`, `link_local`, `metadata`, `loopback`, `domain`, `unknown`).
- [x] Detect high-risk process outbound activity for shells, curl/wget/nc,
      SSH/SCP/SFTP, scripting runtimes, `osascript`, and PowerShell-style tools.
- [x] Detect metadata/private/local-network and unregistered-host outbound
      findings according to `security.host-probe` plus `security.egress` flags.
- [x] Publish deduplicated `host_probe_event` audit records with sanitized
      process basename, PID, protocol, remote host/port/scope, and no command
      line or raw payload.
- [x] Add optional process-argument inspection for suspicious activity
      classification without publishing raw arguments.
- [x] Detect sensitive command execution, persistence-oriented commands, and
      shell/runtime downloader execution patterns.
- [x] Detect sensitive-looking local information access such as SSH keys,
      `.env`, cloud credentials, keychains, browser stores, and account files.
- [x] Detect HTTP upload/body methods (`POST`, `PUT`, `PATCH`, curl/wget/httpie
      upload flags) and flag sensitive-looking uploads to network targets.
- [x] Wire Host Probe lifecycle into the CornHub service and hot-reload updates.
- [x] Add management UI/API summaries for recent Host Probe findings.
  - [x] `GET /v0/management/security/host-probe/summary` reports sanitized
        Host Probe status plus recent finding aggregates by rule, severity,
        process basename, remote/target scope, and HTTP upload method.
  - [x] `GET /v0/management/security/host-probe/findings` lists recent
        Host Probe findings with dedicated filters (`rule`, `severity`,
        `process`, `scope`, `target_scope`, `remote_scope`, `http_method`,
        `operation`) and exposes only whitelisted sanitized fields.
- [x] Add optional local alarm sound for newly published Host Probe suspicious
      findings, with a cooldown to avoid alert storms and without exposing
      command lines, paths, payloads, tokens, or prompts.
- [x] Add egress PEP coverage for Antigravity version refresh helper requests.
- [x] Add egress PEP coverage for the Gemini CLI endpoint fallback request path.
- [x] Add egress PEP coverage for management latest-release checks.
- [x] Add DNS-answer classification to scoped management `api-call`
      preflight/redirect evaluation.
- [x] Add coverage tests for auth refresh / credential acquisition paths,
      fallback proxy paths, SDK-injected transports, and management api-call
      routes.
- [x] Document optional host/container containment integration points as
      external deployment guidance, not CornHub completion criteria:
  - deny-by-default OS/container firewall or egress proxy
  - DNS allowlist / sinkhole policy
  - process sandbox for tools, plugins, shells, and IDE/agent integrations
  - explicit tool/network allowlists for any model-controlled execution path
- [x] Document that the gateway egress PEP protects CornHub provider traffic and
      that Host Probe is an observability/triage assistant, not an OS firewall,
      process killer, malware cleanup tool, or EDR replacement.
  - [x] See `docs/provider-egress-c2-containment.md`.

## Phase 8: Scoped remaining work for gateway and Probe completion

- [x] Add a durable gateway containment store:
  - [x] active/expired/released containment records;
  - [x] TTL expiry and release reasons;
  - [x] list/detail management API;
  - [x] Security UI table for active and historical containment records.
- [x] Wire gateway containment into runtime enforcement:
  - [x] downstream access key deny/suspend;
  - [x] provider credential deny/suspend;
  - [x] global strict-mode escalation for ingress fail-closed behavior and
        egress PEP enforcement;
  - [x] egress deny for contained provider credentials or global egress
        containment;
  - [x] provider-credential scoped strict-mode escalation for egress PEP
        enforcement;
  - [x] model/route-scoped strict-mode escalation after the policy contract
        grows model/route condition support;
  - [x] shadow-replay-required escalation for low-origin or tamper findings.
- [x] Expand alert delivery beyond local sound:
  - [x] webhook target with redacted payloads;
  - [x] acknowledgement and silence state;
  - [x] cooldown/rate-limit visibility in the UI;
  - [x] alert history linked to audit events and Host Probe findings.
- [x] Improve the policy/PDP layer inside the gateway:
  - [x] compile published policy snapshots into runtime decisions;
  - [x] add conflict/priority handling;
  - [x] return explain traces for allow/monitor/block/rewrite/contain decisions;
  - [x] support provider/key/model/route/tenant scoped policy conditions.
- [x] Improve Host Probe product quality without expanding into host
      enforcement:
  - [x] rule tuning for sensitive command, sensitive information access, and
        upload-like method detection;
  - [x] clearer severity mapping and remediation hints;
  - [x] probe health/error status in Security Overview;
  - [x] UI smoke tests for enable, configure, filter, and alert-sound flows.
- [x] Improve sensitive data handling in management views:
  - [x] default redaction for traffic request/response detail;
  - [x] stronger visibility gates for raw traffic bodies;
  - [x] regression tests proving audit, alerts, replay results, and Probe
        findings stay digest-only or sanitized by default.
- [x] Expand automated coverage:
  - [x] provider egress coverage matrix for all gateway outbound paths;
    - Contract test: `internal/security/egress/provider_coverage_matrix_test.go`.
  - [x] Playwright or equivalent smoke tests for Security tabs;
    - Equivalent static smoke test: `static/management_embed_test.go`.
  - [x] replay/streaming regression tests for high-risk provider routes;
    - Regression test: `internal/api/middleware/traffic_test.go`.
