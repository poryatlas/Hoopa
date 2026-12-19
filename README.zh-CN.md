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

> **项目状态** — Hoopa 已实现 Linux `v0.2` 的功能。单个 Go 可执行文件 `hoopa` 提供 CLI、用户级守护进程和带鉴权的回环 Control API。除了管理路由，还可以统计用量、估算订阅配额、检查健康状态并接收告警。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机上同时运行多个终端会话与 AI 编程 Agent（Cursor CLI、T3 Code、Pi、Codex、Claude Code 等）时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生 Mihomo 内核**：绝不魔改或锁死定制内核，Mihomo 独立运行、独立升级。
- **逻辑路由（Route）为一等公民**：把已有外部代理（如本地/国内 HTTP 代理）与多份 Mihomo 订阅、多监听端口纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：借鉴 Clash Verge 的分层配置编译思想，叠加变更前校验与运行态回滚；锁定出口失效时明确报错，绝不静默回退到 `DIRECT` 或其他地区。
- **终端优先的日常体验**：支持当前终端会话一键启停与切换代理（关闭时恢复原环境变量），并一键输出适用于各 Shell、Node/Cursor、Pi、Docker、IDE 与 T3 Local ACP 的可复制参数片段。

## 在 Linux 上构建与测试

安装 Go 1.24 或更高版本。托管路由使用未经修改的官方 Mihomo。
外部路由和 Tier 1 测试不依赖 Mihomo。

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

CLI 版本为 `0.2.0`。配置格式、编译器和 Control API 均沿用 `v1`。

[v0.1 快速入门](specs/001-core-control-plane/quickstart.md)介绍核心功能的配置和测试。[v0.2 快速入门](specs/002-metering-health-alerts/quickstart.md)提供完整的测试命令、验证脚本用法和端到端场景。

Tier 1 需要 `/bin/bash` 和 `/bin/zsh` 运行原生 Shell 测试。如果在 `PATH` 中找到 `fish` 或 PowerShell（`pwsh`），也会运行对应的原生测试。竞态检测需要启用 CGO 并安装 C 编译器，测试结果校验脚本需要 Python 3。

| 层级 | 验证范围 |
| --- | --- |
| **Tier 1 — 离线单元与契约测试** | 无需 Mihomo 二进制文件。使用 `scripts/check-test-evidence.py --mode tier1` 校验 Go 测试结果。 |
| **Tier 2 — 本地集成测试** | 在隔离环境中使用未经修改的官方 `/bin/mihomo`（`v1.19.9+`）和本地测试夹具。使用 `scripts/check-test-evidence.py --mode full` 校验 Tier 1 和 Tier 2 的完整结果。 |
| **Tier 3 — 外部实网验证** | 在离线 CI 之外按需手动验证，使用外部网络、真实订阅 URL 或真实的钉钉、飞书 Webhook。当前仓库没有由 `HOOPA_LIVE_TESTS=1` 启用的自动化 Go 测试目标。[`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) 会明确将 Tier 3 报告为未执行。 |

## 路由与终端会话管理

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

PowerShell 用户升级后请重新加载 Shell 集成。需要向子命令传递 `-v` 等选项的脚本请使用 `hoopa -- run`。第一个 `--` 结束 PowerShell 的参数绑定。如果旧写法 `hoopa run domestic '--' …` 中的子命令选项被 PowerShell 截获，包装函数会拒绝执行，避免丢失参数。

```powershell
Invoke-Expression ((hoopa env init pwsh) -join [Environment]::NewLine)
hoopa -- run domestic -- /bin/true
```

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

## v0.2 用量计量、订阅健康与告警

从 `v0.1` 升级时，可直接沿用原有配置启动新版守护进程。它默认在本机记录用量和事件。以下命令可按路由查看本周用量，并查询配额、健康状态和事件，不会触发订阅刷新。

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

用 `hoopa events show <event-id> --json` 查看告警详情。v0.2 可运行其中的 `diagnostic_command` 排查问题，`doctor_command` 指向计划在 v0.3 实现的命令。

### CLI

[v0.2 CLI 契约](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md)定义了以下命令。

```text
hoopa usage [summary | by-route | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa events [list | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

用量窗口按 UTC 自然日、周一开始的自然周和自然月划分。`--compare` 对比所选类型中最近两个已结束的周期。`--from` 和 `--to` 自定义范围不在 v0.2 CLI 契约内。

使用 `--offline` 时，用量、配额、健康状态和事件查询仅读取已发布的 `state/telemetry-ro.db` 快照，读取端零文件系统写入。`health check`、`notify channels` 和 `notify test` 要求守护进程正在运行。

### 默认设置与出站请求

- **外部定时监控需主动启用。** 沿用原有 `v0.1` 工作目录时，Hoopa 会启动本地计量和事件记录，不会自行发起任何外部网络请求。定时刷新订阅和全灭检测默认分别为 `health.refresh.enabled: false` 和 `health.outage.enabled: false`。
- **全灭检测至少需要两个独立探测目标。** 定时检测和手动 `health check --outage` 都要求至少两个独立目标直连返回 HTTP `200` 或 `204`，之后才探测路由候选节点。直连检查不跟随任何重定向。`health.outage.allow_loopback_targets: false` 为默认值，Hoopa 会拒绝回环目标，并在建立连接时拒绝实际对端 IP 为回环地址或未指定地址的连接。使用本地测试夹具时可显式启用回环目标。
- **外部 Webhook 渠道需主动启用。** 权限为 `0600` 的 `config/notify.yaml` 只保存 Webhook URL、签名密钥和请求头的引用。按渠道需要使用 `url_file`、`secret_file` 和 `headers_file` 指向各自独立的 `0600` 私有文件。告警投递和测试发送均不跟随重定向，且标准输出、标准错误、日志和事件历史均不会泄露密钥。详见[配置架构](specs/002-metering-health-alerts/contracts/config-schemas-v2.md)。

### 报告的计量范围

- **用量**总计来自 Mihomo 累计字节计数器，并分别展示代理、`DIRECT` 和未归因的流量。外部路由显示 `unknown`，原因为 `external_route`。内核替换和守护进程停机均记录明确的采集缺口，例如 `core_replaced_tail` 和 `daemon_downtime`。查询窗口仅覆盖部分缺口时，报告会显示实测小计并标记覆盖不完整，缺口流量不会按 UTC 午夜或其他窗口边界分摊。
- **配额**估算分别展示服务商报告的用量和 `raw_local_delta_bytes`。共享状态未知（默认）或显式使用 `hoopa sub add --shared true` 声明多设备共享时，均报告 `local_delta_is_lower_bound: true`。使用 `--shared false` 声明仅单设备使用。
- **健康**报告分别展示套餐配额、订阅刷新健康和实时节点可用性。缺少有效探测证据时，节点可用性显示 `unknown`，原因为 `no_probe_evidence`。刷新失败时保留最近一次有效的订阅缓存。

## 架构总览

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
                   SQLite 计量 · 健康检查 · 事件历史 · 告警通知
        │
        ▼
  [客户端]         终端 Shell env · 包装命令 · JSON / NDJSON 消费端
```

## 计划中的版本

| 版本 | 阶段重点 |
| --- | --- |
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
