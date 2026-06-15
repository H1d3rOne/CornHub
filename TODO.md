# CornHub TODO List

> 最后更新：2026-06-09
> 当前状态：Traffic 历史访问日志持久化已完成，当前无开放任务。

本文件是 CornHub 后续工作的活动 TODO 入口。已完成的历史计划已经归档，不再视为开放任务。

## 当前任务

| ID | 优先级 | 任务 | 范围 | 状态 | 验证目标 |
| --- | --- | --- | --- | --- | --- |
| CH-TODO-001 | P1 | 流量日志仅展示原始边界流量 | Traffic 页面/API 展示层；请求显示下游客户端原始请求，响应只显示上游 Provider 原始响应；不再在 Traffic 日志中展示脱敏正文、摘要、Provider/模型/token、provenance 或 findings 等处理/安全元数据 | Done | Traffic 日志详情仅包含请求行、原始请求 Header/Body、响应状态、上游响应 Header/Body；安全复核页通过独立 `include_security_meta=true` 视图继续使用脱敏摘要元数据 |
| CH-TODO-002 | P2 | 删除日志菜单 | 管理台导航和相关页面入口 | Done | 侧边栏不再显示 Logs/日志菜单，已有流量菜单保持可用 |
| CH-TODO-003 | P1 | 代理池中每个代理增加启用开关和测试按钮 | 代理池配置 UI/API；代理连通性测试 | Done | 每个代理可单独启用/停用，并能触发连通性测试显示结果 |
| CH-TODO-004 | P2 | 概览和分析里去掉最近请求记录 | Overview 和 Analytics 页面 | Done | 两个页面不再显示 Recent Requests/最近请求记录，其它指标不受影响 |
| CH-TODO-005 | P1 | 安全系统态势拆分本地/远端地址和端口字段 | Security → 系统态势表格 | Done | 表格列包含本地地址、本地端口、远端地址、远端端口，不再合并显示地址端口 |
| CH-TODO-006 | P1 | 优化概览页 UI，增加更清晰的视觉层级、动效和设计感 | Overview 页面 | Done | 概览页首屏清晰展示关键指标、趋势、Provider 构成和运行状态，卡片/图表具备一致视觉风格与轻量动效 |
| CH-TODO-007 | P1 | 优化分析页 UI，并增加数据分析 Tab，结合流量日志和安全日志做整体数据分析 | Analytics 页面；Traffic/Security 管理 API 数据 | Done | 分析页有清晰的 Tab 架构；新增数据分析 Tab 能结合流量日志、安全扫描/告警/注入记录输出健康度、风险、流量和异常洞察 |
| CH-TODO-008 | P1 | 系统态势增加远端 IP 类型字段（国内/国外/未知），并接入 GeoIP/CIDR 判定 | Security → 系统态势表格；Guard 扫描 API；GeoIP CIDR 数据入口 | Done | 表格显示 IP 类型；公网远端可区分国内/国外，私网/回环/域名显示未知；后端测试覆盖分类 |
| CH-TODO-009 | P1 | Traffic 菜单按 new-api 流量管理对齐 | Traffic Logs / Live Intercept / Intercept Rules UI | Done | 对齐 DataTablePage、LogsFilterToolbar、ViewOptions、Pagination、Live Intercept 和 Intercept Rules 结构；不改变 `/traffic` 默认 raw-only 后端语义 |
| CH-TODO-010 | P1 | Traffic 菜单 new-api parity 细节修正 | 继续严格参照 `/Users/Apple/Documents/Projects/Github/new-api/web/default/src/features/traffic-management/`，修正 Traffic Logs / Live Intercept / Intercept Rules 的分页、ViewOptions、规则页、实时拦截页和多余功能入口差异 | Done | 页面视觉和交互结构进一步贴近 new-api；Traffic 默认仍只展示下游客户端请求与上游 Provider 响应，不默认启用安全元数据 |
| CH-TODO-011 | P1 | 保存历史流量访问日志 | Traffic 中间件、历史日志存储和管理 API/UI | Done | Provider 调用会追加写入 `traffic.log`；服务重启后可从磁盘回放历史；Traffic 页面默认读取历史日志；详情可从历史文件 fallback 读取 |

## 完成记录

- 2026-06-09：完成 Traffic 原始边界流量 raw-only 调整：Traffic 页面/API 默认只返回下游客户端原始请求和上游 Provider 原始响应，不再返回脱敏正文、摘要、Provider/模型/token、provenance、findings 等额外展示数据；Security Review 改用 `include_security_meta=true` 获取脱敏摘要元数据。
- 2026-06-08：完成 Traffic 原始边界流量视图增强：中间件保留客户端原始请求与上游 Provider 原始响应，管理 API/UI 默认 digest-only，`include_raw=true` 时才展示脱敏正文，同时记录模型、延迟和 token 数，并补充流量元数据/原始边界记录测试。
- 2026-06-08：删除管理台 Logs/日志菜单入口，保留 Traffic/流量菜单作为统一流量入口。
- 2026-06-08：完成代理池启用开关、代理测试接口和 UI 测试按钮，禁用的代理不会被 provider 解析使用。
- 2026-06-08：移除 Overview 和 Analytics 页面中的 Recent Requests/最近请求记录。
- 2026-06-08：完成 Security → System Posture 表格本地/远端地址与端口拆分。
- 2026-06-08：完成 Overview 视觉升级，新增网关指挥中心 Hero、健康评分、Provider 构成、健康矩阵、处理后流量趋势卡片和轻量动效。
- 2026-06-08：完成 Analytics 视觉升级，新增数据分析 Tab，关联处理后流量、安全审计、告警、Guard 态势和注入扫描信号，输出整体健康分、风险洞察、HTTP 方法分布、Provider/模型风险关联和安全日志摘要。
- 2026-06-08：完成系统态势远端 IP 类型增强：Guard 扫描 API 输出 `remote_ip_type`，Security → System Posture 表格新增 IP 类型列，支持 `CORNHUB_GEOIP_CN_CIDR_FILE` 或 `data/geoip/cn-cidr.txt` 扩展中国 CIDR 数据。
- 2026-06-09：按 `/Users/Apple/Documents/Projects/Github/new-api` 的 Traffic Management 继续对齐 Traffic 菜单：日志页采用 DataTablePage/LogsFilterToolbar/ViewOptions/Pagination 类结构，加载态改为 skeleton 表格，Live Intercept 和 Intercept Rules 增加同源页面容器与表格容器；默认仍只请求 `/traffic?limit=...`，不启用安全元数据参数。
- 2026-06-09：二次对照 new-api Traffic Management 精修 Traffic 菜单：筛选栏去除非同源额外控件，移动端改为抽屉式过滤，分页文案/按钮、Live Intercept 卡片和 Intercept Rules 分页进一步按 DataTablePage/LogsFilterToolbar 结构收敛。
- 2026-06-09：完成 Traffic 菜单 parity 细节收尾：Intercept Rules 的规则 JSON 存储 textarea 改为真正隐藏，不再暴露到可访问性快照；Traffic Logs 和 Intercept Rules 分页结构继续向 new-api DataTablePagination 收敛，并用 Playwright 验证 8900 端口页面加载的是最新静态资源。
- 2026-06-09：完成历史流量访问日志持久化：`traffic.persist-to-disk` 开启后 Provider 调用会追加写入 `traffic.log`，启动时回放最近历史到内存，管理 API 支持 `history=true`/`source=history` 从磁盘读取，Traffic 页面默认读取历史日志，详情接口支持磁盘 fallback。

## 验证命令

```bash
go test ./internal/traffic ./internal/api/handlers/management ./static
# 当前沙箱禁止 httptest 监听端口，涉及 httptest.NewServer 的整包测试会失败；已改用不需要监听端口的聚焦测试验证本次变更。
go test ./internal/security/geoip ./internal/api/handlers/management -run 'Test(ParseLsofGuardConnections|GuardHostScope|GuardRemoteIPType)$' ./static
go test ./internal/api/middleware ./internal/api ./sdk/api/handlers/openai
go test ./internal/traffic ./internal/api/middleware ./internal/api/handlers/management ./static
node --check /tmp/management-script-1.js
go test ./static
go test ./...
go build -o test-output ./cmd/server && rm test-output
```

本次变更的聚焦测试与编译已通过；其中 `node --check` 使用从 `static/management.html` 提取的内联脚本进行语法校验。当前 Codex 沙箱禁止本地监听端口，包含 `httptest.NewServer` 的整包测试需在正常开发环境中复跑。

## 待评估任务

新需求先登记到这里，再进入实现。每个任务应保持边界清晰，并能用一次聚焦变更完成验证。

| ID | 优先级 | 任务 | 范围 | 状态 |
| --- | --- | --- | --- | --- |
| | | | | |

## 工作流

- 新任务先加入 `待评估任务`，写清范围和验证目标。
- 开始实现前，把确认要做的任务移入 `当前任务`。
- 完成后记录完成日期和验证命令。
- 阶段性完成的历史计划归档到 `docs/archive/`。

## 已归档 TODO 文档

- `docs/archive/TODO-2026-06-08-completed.md`
- `docs/archive/prompt-injection-provenance-todo-2026-06-08-completed.md`
