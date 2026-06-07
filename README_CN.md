# CornHub

CornHub 是一个 Go 实现的 AI provider 聚合网关，兼容 OpenAI、Gemini、Claude、Codex 以及通用 OpenAI-compatible 客户端。它提供统一 API 入口、provider 负载均衡、管理台、安全检测、告警、审查、containment 和使用统计。

## 核心能力

- 多 provider / 多 credential 聚合。
- OpenAI-compatible、Gemini、Claude、Codex 兼容路由。
- Management Console：`/management.html`。
- Prompt Injection / Context Injection 请求与响应检测。
- 上游响应 provenance、digest、恶意模式和 shadow replay 校验。
- 网关作用域 egress policy 与 provider credential containment。
- 可选 Host Probe：检测可疑命令、敏感访问、POST/PUT 上传、C2-like 外连等信号。它是网关辅助探针，不是完整 EDR/杀毒/主机防火墙。
- Analytics：请求量、tokens、延迟、API key fingerprint 使用量和粗略成本估算。

## 5 分钟启动

```bash
git clone https://github.com/H1d3rOne/CornHub.git
cd CornHub
cp config.example.yaml config.yaml
# 编辑 config.yaml：设置 remote-management.secret-key 和至少一个 provider/API key
go run ./cmd/server --config config.yaml
```

打开：

```text
http://127.0.0.1:8317/management.html
```

使用 `config.yaml` 里的 management key 登录，在 **Providers** 添加 provider，在 **Security** 查看安全态势。

## 文档

- [Quick start](docs/quick-start.md)
- [Security features](docs/security-features.md)
- [Configuration guide](docs/configuration.md)
- [Integrations](docs/integrations.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Deployment](docs/deployment.md)
- [Security management hardening](docs/security-management-hardening.md)
