<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Hoopa Logo">
</p>

<h1 align="center">Hoopa</h1>

<p align="center">
  <strong>面向开发者与多 AI Agent 工作流的 SSH 原生、多出口代理控制面。</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · 简体中文
</p>

<p align="center">
  <a href="docs/PRD.zh-CN.md">顶层需求文档 (PRD)</a> ·
  <a href="docs/ROADMAP.zh-CN.md">产品路线图 (Roadmap)</a> ·
  <a href="CONTRIBUTING.zh-CN.md">开发与提交规范</a> ·
  <a href="LICENSE">MIT 协议</a>
</p>

---

> **项目状态** — Linux `v0.1` 核心控制面已实现。单个 Go 可执行文件 `hoopa` 提供 CLI、用户级守护进程和带鉴权的回环 Control API。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机上同时运行多个终端会话与 AI 编程 Agent（Cursor CLI、T3 Code、Pi、Codex、Claude Code 等）时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生 Mihomo 内核**：绝不魔改或锁死定制内核，Mihomo 独立运行、独立升级。
- **逻辑路由（Route）为一等公民**：把已有外部代理（如本地/国内 HTTP 代理）与多份 Mihomo 订阅、多监听端口纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：借鉴 Clash Verge 的分层配置编译思想，叠加变更前校验与运行态回滚；锁定出口失效时明确报错，绝不静默回退到 `DIRECT` 或其他地区。
- **终端优先的日常体验**：支持当前终端会话一键启停与切换代理（关闭时恢复原环境变量），并一键输出适用于各 Shell、Node/Cursor、Pi、Docker、IDE 与 T3 Local ACP 的可复制参数片段。

## 在 Linux 上构建与测试

安装 Go 1.24 或更高版本。托管路由使用未经修改的官方 Mihomo。
外部路由和离线测试不依赖 Mihomo。

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
# 将官方 Mihomo 安装到 /bin/mihomo 后，运行完整测试。
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race ./...
```

完整配置步骤和 Tier 1 测试命令见 [v0.1 快速入门](specs/001-core-control-plane/quickstart.md)。

## v0.1 已实现的 CLI 工作流

将 `hoopa` 加入 PATH。若已有 HTTP 代理监听 28080 端口，可配置外部路由并在 Bash 中使用。

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa env resolve domestic --json
hoopa env show domestic --target cursor
eval "$(hoopa env init bash)"
hoopa-env on domestic
hoopa-env status
hoopa-env off
hoopa run domestic -- /bin/true
```

注册另一条路由后，可用 `hoopa-env switch <route>` 切换当前终端会话的路由。

使用 `hoopa sub add primary --file ./primary.yaml` 注册本地订阅，或通过
`--url-file` 读取保存 URL 的 `0600` 私有文件。`hoopa sub update --all`
更新缓存，期间 Mihomo 持续运行。远程更新默认直连，可通过 `--route <name>`
指定代理路由。使用 `hoopa policy blacklist add --type domain_suffix example.org`
等命令独立管理持久化的本地规则。

使用 `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US`
添加托管路由，再通过 `hoopa apply --dry-run` 预览变更。在另一个终端运行
`hoopa daemon run` 后，用 `hoopa apply` 发布。通过 `hoopa daemon status`、
`hoopa status` 或 `hoopa status --offline` 查看状态，通过 `hoopa rollback` 恢复到
最近一次验证成功的快照。`hoopa daemon stop` 停止控制守护进程，Mihomo 继续运行。

使用 `hoopa groups` 查看当前选中的节点，用 `hoopa nodes overseas-us`
查看带序号的候选节点，或用 `hoopa select overseas-us 2` 选择第二个候选节点。
`hoopa pick overseas-us --delay` 会先探测列表中的节点，再提示输入选择。
通过 `hoopa delay overseas-us 2` 探测单个节点，按 Ctrl-C 可停止等待并取消排队中的探测。
使用 `hoopa conns list` 查看连接，或通过 `hoopa conns close-all --route overseas-us`
关闭指定路由上的连接。`hoopa watch --route overseas-us --json` 以 NDJSON 持续输出带版本号的快照。

通过守护进程使用 `hoopa core start`、`hoopa core status`、`hoopa core restart`
和 `hoopa core stop` 管理 Mihomo。
启动时优先使用已保留的最近一次验证成功的快照。
`hoopa core logs --lines 100 --follow` 持续输出最近和新增的脱敏日志。
守护进程离线时仍可运行 `hoopa core geodata check`。在 `core.geodata_sources`
配置来源 URL 后，可用 `hoopa core geodata download` 更新缓存，供后续 `apply` 使用。

## v0.1 架构总览

```text
  [上游代理源]     多份 Mihomo 订阅缓存  +  已有外部本地代理
        │
        ▼
  [分层策略编译]   本地黑白名单 + 可选 GFWList + 三类路由规则
                   (mihomo -t 校验 · Fail-Closed · 原子发布与回滚)
        │
        ▼
  [数据面转发]     官方原生 Mihomo (规则分流 / 锁定出口 Listeners)
                   + 外部代理直通
        │
        ▼
  [Hoopa 控制面]   Go 单二进制：CLI · 用户级守护进程 · 本地 Control API
        │
        ▼
  [客户端]         终端 Shell env · 包装命令 · JSON / NDJSON 消费端
```

## 计划中的版本

| 版本 | 阶段重点 |
| --- | --- |
| **[v0.2](docs/ROADMAP.zh-CN.md#v02--精准用量计量订阅健康与主动告警)** | 基于内核累计字节差值的 SQLite 持久化计量、远端快照 + 本机增量配额估算、订阅有效性监控、防误报全灭检测与钉钉/Webhook 通知。 |
| **[v0.3](docs/ROADMAP.zh-CN.md#v03--hoopa-ringnvim多-agent-接入与深度诊断)** | **`hoopa-ring.nvim`** Neovim 路由控制插件、Cursor CLI / T3 Local ACP / Pi / Codex 规范接入、分层 `doctor` 与跨路由模型/流式 `diff`。 |
| **[v1.0](docs/ROADMAP.zh-CN.md#v10--跨平台完整体工作站护栏与平滑迁移)** | macOS & Windows 跨平台支持、工作站护栏（大下载审计、定时工作时段启停、安全空闲提醒/护栏）以及从既有 Mihomo 配置/脚本的平滑导入与迁移。 |
| **[Future](docs/ROADMAP.zh-CN.md#future--按需扩展的可插拔前端)** | 视无 Neovim SSH 场景需求决定是否交付轻量独立 Go TUI；按远程图形看板需求交付复用同一本地 API 的轻量 Web UI。 |

详细交付项与验收标准见 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)。

## 明确不做（Non-Goals）

- 不魔改或自研代理转发内核。
- 不做重型桌面 GUI 客户端（Electron / Tauri）。
- 不接管 AI Agent 的运行时安装、技能、Prompt 与账号凭证。
- 锁定出口失效时绝不静默回退到 `DIRECT` 或其他路由。

## 相关文档与开发规范

- [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md) · [Product Requirements Document (English)](docs/PRD.md)
- [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md) · [Product Roadmap (English)](docs/ROADMAP.md)
- [贡献与开发规范（简体中文）](CONTRIBUTING.zh-CN.md) · [Contributing Guide (English)](CONTRIBUTING.md)
- [安全上报策略](SECURITY.md) · [AI Agent 仓库协作规范](AGENTS.md)
- [English README](README.md)

本地开发前，建议执行一次命令启用仓库自带的防呆钩子（拦截误提交 `main`、非法身份、临时/敏感文件与不规范提交信息）：

```sh
git config core.hooksPath .githooks
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
