<h1 align="center">CornHub</h1>

<p align="center">
  <strong>One endpoint for multi-provider AI traffic.</strong><br>
  OpenAI, Claude, Gemini, Responses, Codex, and compatible provider protocols unified behind a Go gateway with routing, translation, reliability, observability, and security controls.
</p>

<p align="center">
  <a href="https://github.com/H1d3rOne/CornHub"><img src="https://img.shields.io/badge/GitHub-H1d3rOne%2FCornHub-181717?logo=github" alt="GitHub repository"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3DA639" alt="MIT License"></a>
  <a href="https://hub.docker.com/r/eceasy/cornhub"><img src="https://img.shields.io/badge/Docker-eceasy%2Fcornhub-2496ED?logo=docker&logoColor=white" alt="Docker image"></a>
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="README_JA.md">日本語</a>
</p>

---

## Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Build and run](#build-and-run)
- [Configuration and storage](#configuration-and-storage)
- [Providers and API surface](#providers-and-api-surface)
- [Request lifecycle](#request-lifecycle)
- [Thinking and model catalog](#thinking-and-model-catalog)
- [Security model](#security-model)
- [Project structure](#project-structure)
- [Development](#development)
- [Deployment](#deployment)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)

## Overview

CornHub is a Go-based AI provider aggregation gateway. It accepts client requests in familiar API formats, selects an available upstream credential, translates the request when necessary, applies model and thinking policies, and returns a response in the client's expected protocol.

| Layer | What CornHub provides |
| --- | --- |
| **Ingress** | OpenAI Chat Completions, Claude Messages, Gemini, OpenAI Responses, Codex aliases, WebSocket, image, and video routes |
| **Routing** | Multiple providers and credentials, model aliases, prefixes, internal model pools, round-robin, fill-first, and optional session affinity |
| **Execution** | Provider-specific executors, directional protocol translators, streaming and non-streaming responses |
| **Reliability** | Credential failover, retryable-status handling, cooldown, quota backoff, and safe pre-first-byte streaming retries |
| **Operations** | Bundled management console, usage analytics, configuration hot reload, file/Postgres/Git/object-store backends |
| **Security** | Monitor-first injection detection, response provenance, egress policy, containment, audit, alerts, and optional host probe |

> CornHub is a gateway, not a model host. You still need at least one reachable upstream provider and valid credentials.

## Architecture

The gateway separates **client authentication**, **upstream credential scheduling**, **protocol translation**, and **security policy** so each concern can evolve independently.

```mermaid
flowchart LR
    Clients["OpenAI / Claude / Gemini / Codex clients"] --> API["Gin HTTP and WebSocket routes"]

    subgraph Gateway["CornHub Gateway"]
        API --> Access["Client authentication<br/>sdk/access"]
        Access --> Security["Security context<br/>containment and audit"]
        Security --> Handlers["Protocol handlers<br/>BaseAPIHandler"]

        Handlers --> Core["Core auth manager<br/>credential selection and retry"]
        Core --> Selector["Round-robin / fill-first<br/>session affinity"]
        Selector --> Executor["Provider executor"]

        Executor --> Translate["Request translation"]
        Translate --> Thinking["Thinking normalization"]
        Thinking --> Payload["Payload and tool policies"]
        Payload --> Transport["Egress-aware HTTP / WebSocket transport"]

        Registry["Embedded model catalog"] --> Selector
        Registry --> Thinking
        Config["YAML configuration"] --> Watcher["fsnotify watcher"]
        Watcher --> Core
        Watcher --> Access
        Watcher --> Executor
    end

    Transport --> Upstream["Upstream provider"]
    Upstream --> Response["Response translation"]
    Response --> Clients
```

### Core components

| Component | Responsibility |
| --- | --- |
| `internal/api` | Gin routes, middleware, management API, and Amp integration |
| `sdk/access` | Authenticates downstream clients and resolves route credentials |
| `sdk/cornhub/auth` | Selects upstream credentials, executors, retry candidates, and cooldown state |
| `internal/runtime/executor` | Provider-specific request execution and transport behavior |
| `internal/translator` | Directional request and response format conversion |
| `internal/thinking` | Canonical thinking configuration and provider-specific output |
| `internal/security` | Egress policy, containment, provenance, audit, alerts, and host probe |
| `internal/watcher` | Configuration reload and runtime component rebinding |
| `internal/store` | Local, Postgres, Git, and S3-compatible object storage |

## Quick start

### Requirements

- Go **1.26 or newer**
- At least one upstream provider credential
- A client that speaks one of the supported API protocols

### 1. Clone and configure

```bash
git clone https://github.com/H1d3rOne/CornHub.git
cd CornHub
cp config.example.yaml config.yaml
```

Replace the example values in `config.yaml`. A minimal local configuration looks like this:

```yaml
host: "127.0.0.1"
port: 8317

remote-management:
  allow-remote: false
  secret-key: "replace-with-a-long-random-management-key"

api-keys:
  - "replace-with-a-client-key"

providers:
  - name: "my-openai-compatible"
    type: "openai-compatible"
    base-url: "https://api.example.com/v1"
    api-key: "replace-with-the-upstream-key"
    models:
      - name: "upstream-model"
        alias: "my-model"
```

> **Secret handling:** `.env` is loaded from the working directory, but YAML values do not currently expand `${ENV_VAR}` syntax. Render secrets into the configuration before startup or manage them through your deployment secret mechanism.

### 2. Start the gateway

```bash
go run ./cmd/server --config config.yaml
```

Open the bundled management console:

```text
http://127.0.0.1:8317/management.html
```

Use `remote-management.secret-key` to sign in. If the secret is empty, management routes are disabled.

### 3. Send a request

```bash
curl http://127.0.0.1:8317/v1/chat/completions \
  -H 'Authorization: Bearer replace-with-a-client-key' \
  -H 'Content-Type: application/json' \
  -d '{
    "model": "my-model",
    "messages": [
      {"role": "user", "content": "Hello from CornHub"}
    ],
    "stream": true
  }'
```

The downstream client key and the upstream provider key are intentionally separate: CornHub authenticates the caller first, then selects an upstream credential for execution.

## Build and run

### Build

```bash
go build -o cornhub ./cmd/server
./cornhub --config config.yaml
```

The repository also includes a multi-stage `Dockerfile` and Docker Compose files for container deployments.

### Common flags

| Flag | Behavior |
| --- | --- |
| `--config <path>` | Select a configuration file |
| `--tui` | Start the terminal management client; the server must already be running |
| `--tui --standalone` | Start an embedded local server and connect the TUI to it |
| `--home-jwt <jwt>` | Fetch configuration from a Home control plane and connect to it |
| `--home-disable-cluster-discovery` | Keep using the configured Home address instead of discovered cluster nodes |
| `--local-model` | Compatibility flag; the model catalog is already embedded |

```bash
# Normal server
go run ./cmd/server --config config.yaml

# TUI client against an existing server
go run ./cmd/server --tui --config config.yaml

# Embedded server plus TUI
go run ./cmd/server --tui --standalone --config config.yaml
```

`--standalone` only enables the embedded server when combined with `--tui`.

## Configuration and storage

### Configuration source priority

CornHub selects one configuration source at startup:

```mermaid
flowchart TD
    Start["Start"] --> Home{"HOME_JWT or --home-jwt?"}
    Home -->|yes| HomeConfig["Fetch configuration from Home"]
    Home -->|no| Postgres{"PGSTORE_DSN?"}
    Postgres -->|yes| PG["Bootstrap Postgres-backed config"]
    Postgres -->|no| Object{"OBJECTSTORE_ENDPOINT?"}
    Object -->|yes| S3["Bootstrap object-store config"]
    Object -->|no| Git{"GITSTORE_GIT_URL?"}
    Git -->|yes| Repo["Clone or pull Git config"]
    Git -->|no| Explicit{"--config provided?"}
    Explicit -->|yes| File["Load selected file"]
    Explicit -->|no| Default["Load ./config.yaml"]

    HomeConfig --> Mirror["Local configuration mirror"]
    PG --> Mirror
    S3 --> Mirror
    Repo --> Mirror
    File --> Mirror
    Default --> Mirror

    Mirror --> Load["Parse configuration"]
    Load --> Service["Start gateway services"]
    Service --> Watch["Watch local mirror"]
    Watch --> Debounce["150 ms debounce"]
    Debounce --> Changed{"SHA-256 changed?"}
    Changed -->|no| Watch
    Changed -->|yes| Reload["Reload and rebind runtime components"]
    Reload --> Persist["Asynchronously persist when using a remote store"]
```

Home mode intentionally disables the Postgres, object-store, and Git backends.

### Storage backends

| Backend | Enablement | Typical environment variables |
| --- | --- | --- |
| Local file | Default | None |
| Postgres | `PGSTORE_DSN` | `PGSTORE_SCHEMA`, `PGSTORE_LOCAL_PATH` |
| Git | `GITSTORE_GIT_URL` | `GITSTORE_USERNAME`, `GITSTORE_TOKEN`, `GITSTORE_BRANCH`, `GITSTORE_LOCAL_PATH` |
| S3-compatible object store | `OBJECTSTORE_ENDPOINT` | `OBJECTSTORE_ACCESS_KEY`, `OBJECTSTORE_SECRET_KEY`, `OBJECTSTORE_BUCKET`, `OBJECTSTORE_LOCAL_PATH` |

Remote stores bootstrap or synchronize a local configuration mirror. The watcher observes that mirror, reloads the runtime after a content change, and persists successful updates back to the selected backend.

### Important defaults

`config.example.yaml` is the authoritative commented template. Its values are recommended examples, not a complete table of loader defaults.

For a predictable deployment, explicitly set at least:

```yaml
host: "127.0.0.1"   # Use "" only when you intend to bind all interfaces
port: 8317
request-retry: 3
max-retry-interval: 30
ws-auth: true
```

Other behavior worth reviewing before production:

- `security.mode` defaults to monitor-style behavior unless set to `enforce`.
- `usage-statistics-enabled` is disabled by default.
- Traffic interception, injection detection, Host Probe, and shadow replay are disabled by default.
- A plaintext `remote-management.secret-key` is hashed on startup and written back when possible.
- `remote-management.allow-remote: false` keeps management access local; a key is still required.

## Providers and API surface

### Supported provider integrations

| Integration | Executor | Notes |
| --- | --- | --- |
| Codex | `NewCodexAutoExecutor` | HTTP and Responses WebSocket behavior |
| OpenAI-compatible | `NewOpenAICompatExecutor` | Generic upstreams through the `providers` array |
| Anthropic-compatible | `NewAnthropicCompatExecutor` | Generic Claude-compatible upstreams |
| Claude | `NewClaudeExecutor` | Claude Messages API |
| Gemini | `NewGeminiExecutor` | Gemini API |
| Vertex-compatible | `NewGeminiVertexExecutor` | Gemini-compatible Vertex endpoints |
| Gemini CLI | `NewGeminiCLIExecutor` | Gemini CLI internal protocol |
| AI Studio | `NewAIStudioExecutor` | AI Studio integration with optional WebSocket gateway |
| Antigravity | `NewAntigravityExecutor` | Antigravity provider flow |
| Kimi | `NewKimiExecutor` | Kimi-specific execution |
| xAI | `NewXAIExecutor` | Grok chat plus image/video endpoints |

New generic integrations should use `providers` with `type: openai-compatible` or `type: anthropic-compatible`. Legacy `openai-compatibility` entries remain accepted.

### HTTP and WebSocket routes

| Protocol / area | Routes |
| --- | --- |
| Health | `GET /healthz`, `HEAD /healthz` |
| OpenAI | `GET /v1/models`, `POST /v1/chat/completions`, `POST /v1/completions` |
| Claude | `POST /v1/messages`, `POST /v1/messages/count_tokens` |
| Responses | `GET /v1/responses`, `POST /v1/responses`, `POST /v1/responses/compact` |
| Codex aliases | `GET/POST /backend-api/codex/responses`, `POST /backend-api/codex/responses/compact` |
| Gemini | `GET /v1beta/models`, `GET/POST /v1beta/models/*action` |
| Gemini CLI | `POST /v1internal:method` |
| Images | `POST /v1/images/generations`, `POST /v1/images/edits` |
| Videos | `POST /v1/videos`, `POST /v1/videos/generations`, `POST /v1/videos/edits`, `POST /v1/videos/extensions`, `GET /v1/videos/:request_id` |
| WebSocket relay | `/v1/ws` by default |
| Management | `/management.html`, `/v0/management/*` when configured |
| Amp | Amp-compatible control-plane and proxy routes under `internal/api/modules/amp` |

Important route constraints:

- Gemini CLI internal endpoints are disabled by default and remain localhost-only when enabled.
- Video routes currently target xAI `grok-imagine-video` models; they are not a general Sora-compatible video API.
- `disable-image-generation: true` disables image routes; `"chat"` only disables image-tool injection on non-image endpoints.
- WebSocket authentication follows `ws-auth`; the example configuration enables it.

### Protocol translation

The translator registry currently contains **27 directional registrations**. Each registration handles request conversion, streaming response conversion, and non-streaming response conversion; 15 also register token counting.

| Client format | Registered upstream formats |
| --- | --- |
| OpenAI Chat | OpenAI Chat, Claude, Gemini, Gemini CLI, Codex, Antigravity |
| OpenAI Responses | OpenAI Chat, Claude, Gemini, Gemini CLI, Codex, Antigravity |
| Claude | OpenAI Chat, Gemini, Gemini CLI, Codex, Antigravity |
| Gemini | OpenAI Chat, Claude, Gemini, Gemini CLI, Codex, Antigravity |
| Gemini CLI | OpenAI Chat, Claude, Gemini, Codex |

Codex and Antigravity currently appear as upstream formats rather than standalone client rows. Unregistered directions may use fallback or passthrough behavior with model remapping; translator availability does not guarantee perfect field or event equivalence for every provider feature.

## Request lifecycle

The following sequence shows the normal execution path. Retry and cooldown handling wraps the upstream call, while response translation converts the result back into the caller's protocol.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant G as Gateway
    participant A as Access auth
    participant M as Core auth manager
    participant E as Provider executor
    participant P as Upstream provider

    C->>G: HTTP, SSE, or WebSocket request
    G->>A: Authenticate downstream caller
    A-->>G: Principal and route credential
    G->>M: Execute / ExecuteStream / ExecuteCount
    M->>M: Select credential, executor, and provider

    loop Retry budget or first payload not sent
        M->>E: Translate request and apply thinking policy
        E->>P: Upstream HTTP or WebSocket call
        P-->>E: Response or stream
    end

    E-->>G: Normalized response
    G-->>C: Client protocol, SSE, or WebSocket frames
```

Key behaviors:

- Invalid request parameters fail immediately instead of consuming retry budget.
- Non-streaming failures can fail over across model pools and credentials.
- Streaming retries are limited to the safe period before the first payload is delivered.
- Cooldown, quota backoff, and unavailable state are updated after execution results.
- Downstream authentication and upstream credential selection are separate managers with separate responsibilities.

## Thinking and model catalog

CornHub normalizes thinking configuration before provider-specific output is generated:

```text
provider routing
  -> model capability lookup
  -> suffix and body extraction
  -> validation and canonical normalization
  -> provider applier
```

Model-name suffixes take precedence over body settings:

| Suffix | Meaning |
| --- | --- |
| `model(8192)` | Explicit thinking token budget |
| `model(high)` | Named thinking level |
| `model(none)` | Disable thinking |
| `model(auto)` | Automatic thinking behavior |
| `model(-1)` | Numeric alias for automatic/dynamic thinking |

The model metadata catalog is embedded in the binary through `internal/registry/models/models.json`. There is no remote model refresh in the current code path; `--local-model` is retained as a compatibility flag.

## Security model

CornHub uses a **monitor-first** posture. Security features can record findings, enrich audit events, and alert operators without immediately breaking existing integrations.

| Mode / feature | Default behavior |
| --- | --- |
| `security.mode: monitor` | Compatibility-oriented observation; deny findings are not automatically enforced |
| `security.mode: enforce` | Fail-closed behavior where wired, after allowlists and workflows are validated |
| Traffic interception | Disabled |
| Injection detection | Disabled |
| Response provenance | Optional relay verification; signatures are not required by default |
| Shadow replay | Disabled; evidence is digest-only unless explicitly enabled |
| Host Probe | Disabled; read-only process/network signals when enabled |
| Alert webhook | Disabled |
| Management raw config export | Disabled by default |

Security capabilities include:

- Prompt and context injection detection on request and response paths.
- Relay signature, digest, replay-window, and provenance checks.
- Egress policy for schemes, private networks, metadata addresses, and unregistered hosts.
- Gateway-scoped containment for provider credentials and ingress contexts.
- Redacted audit records and bounded alert delivery.
- Optional Host Probe for suspicious process and network activity.

> Host Probe and containment are gateway-assist controls. They do not replace OS hardening, EDR, antivirus, host firewalls, or endpoint policy management.

See [Security features](docs/security-features.md) and [Management security hardening](docs/security-management-hardening.md) before enabling enforce mode.

## Project structure

```text
CornHub/
├── cmd/
│   └── server/                 # Entrypoint, CLI, config-source selection
├── internal/
│   ├── api/                    # Gin routes, middleware, management API
│   │   └── modules/amp/        # Amp integration
│   ├── config/                 # Config schema, defaults, sanitization
│   ├── thinking/               # Thinking suffix parsing and normalization
│   ├── runtime/
│   │   └── executor/           # Provider executors and transports
│   ├── translator/             # Directional protocol translators
│   ├── registry/
│   │   └── models/             # Embedded model catalog
│   ├── security/               # Egress, containment, provenance, audit, host probe
│   ├── store/                  # File, Postgres, Git, object-store backends
│   ├── watcher/                # Hot reload and runtime rebinding
│   ├── wsrelay/                # WebSocket relay sessions
│   ├── tui/                    # Bubble Tea terminal UI
│   └── usage/                  # Usage and token accounting
├── sdk/
│   ├── access/                 # Downstream authentication abstractions
│   ├── api/                    # Shared protocol handlers
│   ├── cornhub/                # Service, builder, auth conductor, executor contracts
│   └── translator/             # Translator registry and format definitions
├── static/                     # Bundled management console
├── docs/                       # Guides and design notes
├── examples/                   # Integration examples
├── test/                       # Cross-module integration tests
├── config.example.yaml         # Authoritative commented configuration template
├── Dockerfile
├── docker-compose.yml
└── docker-compose.cluster.yml
```

## Development

### Required checks

```bash
gofmt -w .
go test ./...
go build -o cornhub ./cmd/server
```

Useful focused commands:

```bash
go test -v -run TestName ./path/to/pkg
go test -race ./internal/watcher
go run ./cmd/server --config config.yaml
```

### Conventions

- Keep changes small and composable.
- Keep comments in English.
- Preserve the thinking pipeline's canonical representation and per-provider applier design.
- Place executor helpers under `internal/runtime/executor/helps/`.
- Return errors from libraries; avoid terminating the process with `log.Fatal`.
- Do not leak credentials or tokens into logs.
- After changing Go code, run `gofmt` and verify the server still builds.

## Deployment

### Docker Compose

```bash
cp config.example.yaml config.yaml
# Edit config.yaml before starting the service.
docker compose up -d --build
```

The Compose file mounts the configuration, auth directory, and logs into the container. The gateway listens on port `8317` by default.

For Home or cluster-oriented deployments, use:

```bash
docker compose -f docker-compose.cluster.yml up -d --build
```

Before exposing the gateway beyond localhost:

1. Set a strong management key and strong downstream API keys.
2. Keep remote management disabled unless protected by TLS and network access controls.
3. Enable TLS in CornHub or terminate TLS at a trusted reverse proxy.
4. Validate provider and egress allowlists in monitor mode.
5. Move selected controls to `enforce` only after testing failure behavior.
6. Review the [deployment guide](docs/deployment.md).

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `401` from the gateway | Missing or invalid downstream client key |
| `403` from the gateway | Enforce-mode policy, containment, or an access restriction |
| `403` from an upstream provider | Invalid upstream credential or provider-side access policy |
| `404` for a model | Model alias, prefix, or provider model mapping is not configured |
| Management console returns `404` | `remote-management.secret-key` is empty or the panel is disabled |
| Analytics is empty | `usage-statistics-enabled` is disabled |
| No traffic or Guard data | Traffic interception or detection is not enabled |
| Enforce mode blocks expected traffic | Review egress allowlists, provider hosts, and strict containment state |

More detail is available in [Troubleshooting](docs/troubleshooting.md).

## Documentation

| Guide | Purpose |
| --- | --- |
| [Quick start](docs/quick-start.md) | Minimal local setup |
| [Configuration guide](docs/configuration.md) | Configuration fields and examples |
| [Integrations](docs/integrations.md) | Client setup, prefixes, and proxy behavior |
| [Deployment](docs/deployment.md) | Local, Docker, TLS, and production posture |
| [Security features](docs/security-features.md) | Detection, provenance, egress, containment, and audit |
| [Management hardening](docs/security-management-hardening.md) | Management API and secret exposure controls |
| [SDK access](docs/sdk-access.md) | Downstream access-provider integration |
| [SDK advanced](docs/sdk-advanced.md) | Advanced SDK usage |
| [SDK watcher](docs/sdk-watcher.md) | Configuration watcher integration |
| [Troubleshooting](docs/troubleshooting.md) | Common operational failures |

`config.example.yaml` remains the most complete and current reference for supported configuration fields.

## License

CornHub is released under the [MIT License](LICENSE).
