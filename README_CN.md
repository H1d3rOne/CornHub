<h1 align="center">CornHub</h1>

<p align="center">
  <strong>用一个网关统一多 Provider AI 流量。</strong><br>
  在 Go 网关中统一 OpenAI、Claude、Gemini、Responses、Codex 及兼容 Provider 协议，并提供路由、协议转换、可靠性、可观测性与安全控制。
</p>

<p align="center">
  <a href="https://github.com/H1d3rOne/CornHub"><img src="https://img.shields.io/badge/GitHub-H1d3rOne%2FCornHub-181717?logo=github" alt="GitHub 仓库"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white" alt="Go 1.26+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-3DA639" alt="MIT License"></a>
  <a href="https://hub.docker.com/r/eceasy/cornhub"><img src="https://img.shields.io/badge/Docker-eceasy%2Fcornhub-2496ED?logo=docker&logoColor=white" alt="Docker 镜像"></a>
</p>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README_CN.md">简体中文</a> ·
  <a href="README_JA.md">日本語</a>
</p>

---

## 目录

- [项目概览](#项目概览)
- [整体架构](#整体架构)
- [快速启动](#快速启动)
- [构建与运行](#构建与运行)
- [配置与存储](#配置与存储)
- [Provider 与 API](#provider-与-api)
- [请求生命周期](#请求生命周期)
- [Thinking 与模型目录](#thinking-与模型目录)
- [安全模型](#安全模型)
- [项目结构](#项目结构)
- [开发指南](#开发指南)
- [部署](#部署)
- [常见问题](#常见问题)
- [延伸文档](#延伸文档)

## 项目概览

CornHub 是一个基于 Go 的 AI Provider 聚合网关。它接收客户端熟悉的 API 格式，选择可用的上游凭证，按需进行协议转换，应用模型与 thinking 策略，并以客户端期望的协议返回响应。

| 层次 | 能力 |
| --- | --- |
| **接入层** | OpenAI Chat Completions、Claude Messages、Gemini、OpenAI Responses、Codex 别名、WebSocket、图片和视频路由 |
| **路由层** | 多 Provider、多凭证、模型别名、前缀、内部模型池、轮询、fill-first、可选会话亲和 |
| **执行层** | Provider 专属 executor、单向协议转换、流式与非流式响应 |
| **可靠性** | 凭证故障转移、可重试状态处理、冷却、配额退避、首字节前安全重试 |
| **运维层** | 内置管理台、用量分析、配置热更新、文件/Postgres/Git/对象存储 |
| **安全层** | 默认 monitor 的注入检测、响应溯源、egress 策略、containment、审计、告警和可选主机探针 |

> CornHub 是网关，不是模型托管服务。你仍然需要至少一个可访问的上游 Provider 和有效凭证。

## 整体架构

网关将**客户端认证**、**上游凭证调度**、**协议转换**和**安全策略**分开处理，使各部分可以独立演进。

```mermaid
flowchart LR
    Clients["OpenAI / Claude / Gemini / Codex 客户端"] --> API["Gin HTTP 与 WebSocket 路由"]

    subgraph Gateway["CornHub Gateway"]
        API --> Access["客户端认证<br/>sdk/access"]
        Access --> Security["安全上下文<br/>containment 与审计"]
        Security --> Handlers["协议 Handler<br/>BaseAPIHandler"]

        Handlers --> Core["核心 Auth Manager<br/>凭证选择与重试"]
        Core --> Selector["轮询 / fill-first<br/>会话亲和"]
        Selector --> Executor["Provider Executor"]

        Executor --> Translate["请求协议转换"]
        Translate --> Thinking["Thinking 归一化"]
        Thinking --> Payload["Payload 与工具策略"]
        Payload --> Transport["Egress-aware HTTP / WebSocket 传输"]

        Registry["内嵌模型目录"] --> Selector
        Registry --> Thinking
        Config["YAML 配置"] --> Watcher["fsnotify Watcher"]
        Watcher --> Core
        Watcher --> Access
        Watcher --> Executor
    end

    Transport --> Upstream["上游 Provider"]
    Upstream --> Response["响应协议转换"]
    Response --> Clients
```

### 核心组件

| 组件 | 职责 |
| --- | --- |
| `internal/api` | Gin 路由、middleware、管理 API 和 Amp 集成 |
| `sdk/access` | 认证下游客户端并解析路由凭证 |
| `sdk/cornhub/auth` | 选择上游凭证、executor、重试候选，维护冷却状态 |
| `internal/runtime/executor` | Provider 专属请求执行与传输行为 |
| `internal/translator` | 单向请求和响应格式转换 |
| `internal/thinking` | 统一 thinking 配置及 Provider 专属输出 |
| `internal/security` | Egress、containment、溯源、审计、告警和主机探针 |
| `internal/watcher` | 配置重载与运行时组件重新绑定 |
| `internal/store` | 本地、Postgres、Git 和 S3 兼容对象存储 |

## 快速启动

### 环境要求

- Go **1.26 或更高版本**
- 至少一个上游 Provider 凭证
- 支持项目 API 协议之一的客户端

### 1. 克隆并配置

```bash
git clone https://github.com/H1d3rOne/CornHub.git
cd CornHub
cp config.example.yaml config.yaml
```

将 `config.yaml` 中的示例值替换为真实值。最小本地配置如下：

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

> **凭证处理：**程序会从工作目录加载 `.env`，但当前 YAML 配置不会展开 `${ENV_VAR}` 语法。请在启动前渲染密钥，或通过部署系统的密钥管理机制注入配置。

### 2. 启动网关

```bash
go run ./cmd/server --config config.yaml
```

打开内置管理台：

```text
http://127.0.0.1:8317/management.html
```

使用 `remote-management.secret-key` 登录。如果该值为空，管理路由不会启用。

### 3. 发送请求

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

下游客户端 Key 和上游 Provider Key 是两个独立层次：CornHub 先认证调用方，再为请求选择上游凭证。

## 构建与运行

### 构建

```bash
go build -o cornhub ./cmd/server
./cornhub --config config.yaml
```

仓库同时提供多阶段 `Dockerfile` 和 Docker Compose 文件用于容器部署。

### 常用参数

| 参数 | 行为 |
| --- | --- |
| `--config <path>` | 指定配置文件 |
| `--tui` | 启动终端管理客户端，服务需要已经运行 |
| `--tui --standalone` | 内嵌启动本地服务器并连接 TUI |
| `--home-jwt <jwt>` | 从 Home 控制面获取配置并建立连接 |
| `--home-disable-cluster-discovery` | 禁用 Home 集群节点发现，继续使用配置的 Home 地址 |
| `--local-model` | 兼容参数；模型目录当前已经内嵌 |

```bash
# 普通服务
go run ./cmd/server --config config.yaml

# 连接已有服务的 TUI
go run ./cmd/server --tui --config config.yaml

# 内嵌服务器 + TUI
go run ./cmd/server --tui --standalone --config config.yaml
```

`--standalone` 只有与 `--tui` 组合时才会启用内嵌服务器。

## 配置与存储

### 配置来源优先级

CornHub 启动时按以下顺序选择一个配置来源：

```mermaid
flowchart TD
    Start["启动"] --> Home{"存在 HOME_JWT 或 --home-jwt？"}
    Home -->|是| HomeConfig["从 Home 获取配置"]
    Home -->|否| Postgres{"存在 PGSTORE_DSN？"}
    Postgres -->|是| PG["初始化 Postgres 配置"]
    Postgres -->|否| Object{"存在 OBJECTSTORE_ENDPOINT？"}
    Object -->|是| S3["初始化对象存储配置"]
    Object -->|否| Git{"存在 GITSTORE_GIT_URL？"}
    Git -->|是| Repo["克隆或拉取 Git 配置"]
    Git -->|否| Explicit{"是否传入 --config？"}
    Explicit -->|是| File["加载指定文件"]
    Explicit -->|否| Default["加载 ./config.yaml"]

    HomeConfig --> Mirror["本地配置镜像"]
    PG --> Mirror
    S3 --> Mirror
    Repo --> Mirror
    File --> Mirror
    Default --> Mirror

    Mirror --> Load["解析配置"]
    Load --> Service["启动网关服务"]
    Service --> Watch["监听本地镜像"]
    Watch --> Debounce["150 ms debounce"]
    Debounce --> Changed{"SHA-256 是否变化？"}
    Changed -->|否| Watch
    Changed -->|是| Reload["重载并重新绑定运行时组件"]
    Reload --> Persist["使用远程存储时异步持久化"]
```

Home 模式会禁用 Postgres、对象存储和 Git 后端。

### 存储后端

| 后端 | 启用方式 | 常用环境变量 |
| --- | --- | --- |
| 本地文件 | 默认 | 无 |
| Postgres | `PGSTORE_DSN` | `PGSTORE_SCHEMA`、`PGSTORE_LOCAL_PATH` |
| Git | `GITSTORE_GIT_URL` | `GITSTORE_USERNAME`、`GITSTORE_TOKEN`、`GITSTORE_BRANCH`、`GITSTORE_LOCAL_PATH` |
| S3 兼容对象存储 | `OBJECTSTORE_ENDPOINT` | `OBJECTSTORE_ACCESS_KEY`、`OBJECTSTORE_SECRET_KEY`、`OBJECTSTORE_BUCKET`、`OBJECTSTORE_LOCAL_PATH` |

远程存储会初始化或同步本地配置镜像。Watcher 监听该镜像，内容变化后重载运行时，并在成功后将更新持久化回对应后端。

### 重要默认值

`config.example.yaml` 是最完整的注释配置模板。其中的值是推荐示例，不等同于代码加载器的全部默认值。

为了获得可预测的部署行为，建议至少显式设置：

```yaml
host: "127.0.0.1"   # 仅在需要监听所有网卡时使用 ""
port: 8317
request-retry: 3
max-retry-interval: 30
ws-auth: true
```

上线前还应确认：

- 未设置 `security.mode` 时按 monitor 行为运行。
- `usage-statistics-enabled` 默认关闭。
- 流量拦截、注入检测、Host Probe 和 shadow replay 默认关闭。
- 明文 `remote-management.secret-key` 在启动时会被哈希，并在可行时写回配置。
- `remote-management.allow-remote: false` 将管理访问限制在本地，但仍需要 Key。

## Provider 与 API

### 支持的 Provider 集成

| 集成 | Executor | 说明 |
| --- | --- | --- |
| Codex | `NewCodexAutoExecutor` | HTTP 与 Responses WebSocket |
| OpenAI-compatible | `NewOpenAICompatExecutor` | 通过 `providers` 接入通用上游 |
| Anthropic-compatible | `NewAnthropicCompatExecutor` | 通用 Claude 兼容上游 |
| Claude | `NewClaudeExecutor` | Claude Messages API |
| Gemini | `NewGeminiExecutor` | Gemini API |
| Vertex-compatible | `NewGeminiVertexExecutor` | Gemini 兼容 Vertex 端点 |
| Gemini CLI | `NewGeminiCLIExecutor` | Gemini CLI 内部协议 |
| AI Studio | `NewAIStudioExecutor` | AI Studio 集成，可选 WebSocket 网关 |
| Antigravity | `NewAntigravityExecutor` | Antigravity Provider 流程 |
| Kimi | `NewKimiExecutor` | Kimi 专属执行逻辑 |
| xAI | `NewXAIExecutor` | Grok 对话及图片、视频端点 |

新的通用集成应使用 `providers`，并设置 `type: openai-compatible` 或 `type: anthropic-compatible`。旧式 `openai-compatibility` 配置仍然兼容。

### HTTP 与 WebSocket 路由

| 协议 / 领域 | 路由 |
| --- | --- |
| 健康检查 | `GET /healthz`、`HEAD /healthz` |
| OpenAI | `GET /v1/models`、`POST /v1/chat/completions`、`POST /v1/completions` |
| Claude | `POST /v1/messages`、`POST /v1/messages/count_tokens` |
| Responses | `GET /v1/responses`、`POST /v1/responses`、`POST /v1/responses/compact` |
| Codex 别名 | `GET/POST /backend-api/codex/responses`、`POST /backend-api/codex/responses/compact` |
| Gemini | `GET /v1beta/models`、`GET/POST /v1beta/models/*action` |
| Gemini CLI | `POST /v1internal:method` |
| 图片 | `POST /v1/images/generations`、`POST /v1/images/edits` |
| 视频 | `POST /v1/videos`、`POST /v1/videos/generations`、`POST /v1/videos/edits`、`POST /v1/videos/extensions`、`GET /v1/videos/:request_id` |
| WebSocket relay | 默认 `/v1/ws` |
| 管理 | 配置后启用 `/management.html`、`/v0/management/*` |
| Amp | `internal/api/modules/amp` 中的 Amp 兼容控制面与代理路由 |

需要注意的路由约束：

- Gemini CLI 内部端点默认关闭，启用后仍仅允许本地访问。
- 视频路由当前面向 xAI `grok-imagine-video` 模型，不是通用 Sora 视频 API。
- `disable-image-generation: true` 会关闭图片路由；`"chat"` 只关闭非图片端点上的图片工具注入。
- WebSocket 是否认证由 `ws-auth` 控制，示例配置默认启用。

### 协议转换

Translator 注册表当前包含 **27 个单向注册项**。每个注册项都支持请求转换、流式响应转换和非流式响应转换，其中 15 个还注册了 token 计数。

| 客户端格式 | 已注册的上游格式 |
| --- | --- |
| OpenAI Chat | OpenAI Chat、Claude、Gemini、Gemini CLI、Codex、Antigravity |
| OpenAI Responses | OpenAI Chat、Claude、Gemini、Gemini CLI、Codex、Antigravity |
| Claude | OpenAI Chat、Gemini、Gemini CLI、Codex、Antigravity |
| Gemini | OpenAI Chat、Claude、Gemini、Gemini CLI、Codex、Antigravity |
| Gemini CLI | OpenAI Chat、Claude、Gemini、Codex |

Codex 和 Antigravity 当前作为上游格式出现，而不是独立的客户端行。未注册方向可能使用回退或透传逻辑并更新模型名；存在转换器并不意味着所有 Provider 特性、字段和流式事件都完全等价。

## 请求生命周期

下面的时序图展示正常执行路径。重试与冷却逻辑包裹上游调用，响应转换器再将结果还原为调用方协议。

```mermaid
sequenceDiagram
    autonumber
    participant C as 客户端
    participant G as 网关
    participant A as 接入认证
    participant M as 核心 Auth Manager
    participant E as Provider Executor
    participant P as 上游 Provider

    C->>G: HTTP、SSE 或 WebSocket 请求
    G->>A: 认证下游调用方
    A-->>G: Principal 与路由凭证
    G->>M: Execute / ExecuteStream / ExecuteCount
    M->>M: 选择凭证、Executor 和 Provider

    loop 重试预算内或首个 Payload 尚未发送
        M->>E: 转换请求并应用 thinking 策略
        E->>P: 上游 HTTP 或 WebSocket 调用
        P-->>E: 响应或流
    end

    E-->>G: 归一化响应
    G-->>C: 客户端协议、SSE 或 WebSocket 帧
```

关键行为：

- 非法请求参数立即失败，不消耗重试预算。
- 非流式失败可以在模型池和凭证之间故障转移。
- 流式重试仅限首个 Payload 交付前的安全窗口。
- 执行结果会更新冷却、配额退避和不可用状态。
- 下游认证和上游凭证选择由两个独立 Manager 负责。

## Thinking 与模型目录

CornHub 在生成 Provider 专属输出前，会先归一化 thinking 配置：

```text
Provider 路由
  -> 模型能力查询
  -> suffix 与请求体提取
  -> 校验与标准化
  -> Provider Applier
```

模型名 suffix 的优先级高于请求体设置：

| Suffix | 含义 |
| --- | --- |
| `model(8192)` | 显式 thinking token 预算 |
| `model(high)` | 命名 thinking 等级 |
| `model(none)` | 关闭 thinking |
| `model(auto)` | 自动 thinking 行为 |
| `model(-1)` | 自动或动态 thinking 的数字别名 |

模型元数据通过 `internal/registry/models/models.json` 内嵌到二进制中。当前代码路径没有远程模型刷新；`--local-model` 仅作为兼容参数保留。

## 安全模型

CornHub 采用 **monitor-first** 安全 posture。安全功能可以记录 finding、丰富审计事件并触发告警，而不会立即破坏现有集成。

| 模式 / 功能 | 默认行为 |
| --- | --- |
| `security.mode: monitor` | 兼容性观察，deny finding 不会自动阻断 |
| `security.mode: enforce` | 在已接入路径中启用 fail-closed，使用前需验证白名单和流程 |
| 流量拦截 | 关闭 |
| 注入检测 | 关闭 |
| 响应溯源 | 可选 relay 校验，默认不要求签名 |
| Shadow replay | 关闭；除非显式启用，否则证据仅保留摘要 |
| Host Probe | 关闭；启用后只读采集进程和网络信号 |
| 告警 Webhook | 关闭 |
| 管理端原始配置导出 | 默认关闭 |

安全能力包括：

- 请求和响应路径上的 Prompt 与 Context Injection 检测。
- Relay 签名、digest、重放窗口和 provenance 校验。
- 面向 scheme、私网、metadata 地址和未注册主机的 Egress 策略。
- 面向 Provider 凭证和 ingress 上下文的网关级 Containment。
- 脱敏审计记录和有界告警投递。
- 可选 Host Probe，用于发现可疑进程和网络活动。

> Host Probe 和 Containment 属于网关辅助控制，不能替代操作系统加固、EDR、杀毒软件、主机防火墙或终端策略管理。

启用 enforce 模式前，请阅读[安全功能](docs/security-features.md)和[管理端安全加固](docs/security-management-hardening.md)。

## 项目结构

```text
CornHub/
├── cmd/
│   └── server/                 # 入口、CLI、配置来源选择
├── internal/
│   ├── api/                    # Gin 路由、middleware、管理 API
│   │   └── modules/amp/        # Amp 集成
│   ├── config/                 # 配置结构、默认值、脱敏
│   ├── thinking/               # Thinking suffix 解析与归一化
│   ├── runtime/
│   │   └── executor/           # Provider executor 与传输
│   ├── translator/             # 单向协议转换器
│   ├── registry/
│   │   └── models/             # 内嵌模型目录
│   ├── security/               # Egress、containment、溯源、审计、主机探针
│   ├── store/                  # 文件、Postgres、Git、对象存储
│   ├── watcher/                # 热更新与运行时重新绑定
│   ├── wsrelay/                # WebSocket relay 会话
│   ├── tui/                    # Bubble Tea 终端 UI
│   └── usage/                  # 用量与 token 统计
├── sdk/
│   ├── access/                 # 下游认证抽象
│   ├── api/                    # 共享协议 Handler
│   ├── cornhub/                # Service、Builder、Auth Conductor、Executor 契约
│   └── translator/             # Translator 注册表与格式定义
├── static/                     # 内置管理台
├── docs/                       # 指南和设计文档
├── examples/                   # 集成示例
├── test/                       # 跨模块集成测试
├── config.example.yaml         # 权威的注释配置模板
├── Dockerfile
├── docker-compose.yml
└── docker-compose.cluster.yml
```

## 开发指南

### 必需检查

```bash
gofmt -w .
go test ./...
go build -o cornhub ./cmd/server
```

常用定向命令：

```bash
go test -v -run TestName ./path/to/pkg
go test -race ./internal/watcher
go run ./cmd/server --config config.yaml
```

### 代码约定

- 保持改动小而清晰。
- 注释使用英文。
- 保持 thinking 管道的标准化表示和 Provider Applier 设计。
- Executor 辅助文件放在 `internal/runtime/executor/helps/`。
- 库函数返回错误，避免使用 `log.Fatal` 终止进程。
- 不要在日志中泄露凭证或 token。
- 修改 Go 代码后运行 `gofmt` 并验证服务可以构建。

## 部署

### Docker Compose

```bash
cp config.example.yaml config.yaml
# 启动前编辑 config.yaml。
docker compose up -d --build
```

Compose 会将配置、认证目录和日志目录挂载到容器中。网关默认监听 `8317` 端口。

Home 或集群部署可以使用：

```bash
docker compose -f docker-compose.cluster.yml up -d --build
```

将网关暴露到 localhost 之外之前：

1. 设置强管理 Key 和强下游 API Key。
2. 除非有 TLS 和网络访问控制，否则关闭远程管理。
3. 在 CornHub 中启用 TLS，或在可信反向代理处终止 TLS。
4. 先在 monitor 模式验证 Provider 和 Egress 白名单。
5. 测试失败行为后，再将选定控制切换到 `enforce`。
6. 阅读[部署指南](docs/deployment.md)。

## 常见问题

| 现象 | 可能原因 |
| --- | --- |
| 网关返回 `401` | 下游客户端 Key 缺失或无效 |
| 网关返回 `403` | enforce 策略、containment 或访问限制 |
| 上游返回 `403` | 上游凭证无效或 Provider 侧访问策略 |
| 模型返回 `404` | 模型别名、前缀或 Provider 模型映射未配置 |
| 管理台返回 `404` | `remote-management.secret-key` 为空或面板被禁用 |
| 用量分析为空 | `usage-statistics-enabled` 未启用 |
| Traffic 或 Guard 无数据 | 未启用流量拦截或检测 |
| enforce 模式阻断预期流量 | 检查 Egress 白名单、Provider 主机和严格 containment 状态 |

更多细节见[故障排查](docs/troubleshooting.md)。

## 延伸文档

| 文档 | 用途 |
| --- | --- |
| [快速开始](docs/quick-start.md) | 最小本地启动流程 |
| [配置指南](docs/configuration.md) | 配置字段和示例 |
| [集成](docs/integrations.md) | 客户端配置、前缀和代理行为 |
| [部署](docs/deployment.md) | 本地、Docker、TLS 和生产环境 |
| [安全功能](docs/security-features.md) | 检测、溯源、Egress、Containment 和审计 |
| [管理端加固](docs/security-management-hardening.md) | 管理 API 与凭证暴露控制 |
| [SDK access](docs/sdk-access.md) | 下游 access-provider 集成 |
| [SDK advanced](docs/sdk-advanced.md) | SDK 高级用法 |
| [SDK watcher](docs/sdk-watcher.md) | 配置 watcher 集成 |
| [故障排查](docs/troubleshooting.md) | 常见运维问题 |

`config.example.yaml` 仍是支持配置字段最完整、最当前的参考。

## License

CornHub 基于 [MIT License](LICENSE) 发布。
