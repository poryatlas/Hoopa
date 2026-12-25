<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Hoopa Logo">
</p>

<h1 align="center">Hoopa</h1>

<p align="center">
  <strong>面向开发者的开源、SSH 原生多出口代理控制面。</strong>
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

> **项目状态** — 本分支包含基于 `v0.2` 的 Linux `v0.2.1` 实用增强，以及尚未发布的 `v0.3` 通用可扩展启动配置与分层 `doctor` 诊断能力。单个 Go 可执行文件 `hoopa` 提供独立可用的 CLI、用户级守护进程和带鉴权的回环 Control API。除了管理多出口路由，还可以统计用量、估算订阅配额、检查健康状态、分层排障并接收告警。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机上同时运行多个终端会话、容器、自动化任务或并发编程工作流时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生数据面**：绝不魔改或锁死定制内核；独立编排官方 Mihomo、已有外部代理，以及（规划中的）免 root 用户态 `tailscaled`。
- **逻辑路由（Route）为一等公民**：把已有外部代理（如本地或内网 HTTP 代理）与多份 Mihomo 订阅、多监听端口纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：借鉴 Clash Verge 的分层配置编译思想，叠加变更前校验与运行态回滚；锁定出口失效时明确报错，绝不静默回退到 `DIRECT` 或其他地区。
- **终端优先、零工具链绑定**：支持当前终端会话一键启停与切换代理（关闭时精确恢复原环境变量），一键输出 Shell、Node、Docker、dotenv/IDE 与可复用 `exec` 包装片段，并通过配置化的 `env.profiles` 干净适配任意外部工具。

## 在 Linux 上构建与测试

安装 Go 1.24 或更高版本。托管路由使用未经修改的官方 Mihomo。
外部路由和 Tier 1 测试不依赖 Mihomo。

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

CLI 版本为 `0.2.1`。配置格式、编译器和 Control API 均沿用 `v1`。

[v0.1 快速入门](specs/001-core-control-plane/quickstart.md)介绍核心功能的配置和测试。[v0.2 快速入门](specs/002-metering-health-alerts/quickstart.md)介绍计量和告警。分层诊断的测试命令和证据检查见 [v0.3 M1 验证指南](specs/003-nvim-agents-diagnostics/quickstart.md)。

Tier 1 需要 `/bin/bash` 和 `/bin/zsh` 运行原生 Shell 测试。如果在 `PATH` 中找到 `fish` 或 PowerShell（`pwsh`），也会运行对应的原生测试。竞态检测需要启用 CGO 并安装 C 编译器，测试结果校验脚本需要 Python 3。

| 层级 | 验证范围 |
| --- | --- |
| **Tier 1 — 离线单元与契约测试** | 无需 Mihomo 二进制文件。使用 `scripts/check-test-evidence.py --mode tier1` 校验 Go 测试结果。 |
| **Tier 2 — 本地集成测试** | 在隔离环境中使用未经修改的官方 `/bin/mihomo`（`v1.19.9+`）和本地测试夹具。使用 `scripts/check-test-evidence.py --mode full` 校验 Tier 1 和 Tier 2 的完整结果。 |
| **Tier 3 — 外部实网验证** | 在离线 CI 之外按需手动验证，使用真实客户端、外部服务、真实订阅 URL 或真实的钉钉、飞书 Webhook。当前仓库没有由 `HOOPA_LIVE_TESTS=1` 启用的自动化 Go 测试目标。[`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) 会明确将 Tier 3 报告为未执行。 |

## 路由与终端会话管理

将 `hoopa` 加入 PATH。若已有 HTTP 代理监听 28080 端口，可配置外部路由并在 Bash 中使用。

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa env resolve domestic --json
hoopa env show domestic --target node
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
`--url-file` 读取保存 URL 的 `0600` 私有文件。导入时会自动安全跳过 Mihomo
内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`，未知代理类型仍拒绝），
并清洗解析支持的内联 `rules:` 供规则分流路由按需复用。`hoopa sub update --all`
更新缓存，期间 Mihomo 持续运行。远程更新默认直连，可通过 `--route <name>`
指定代理路由。使用 `hoopa policy blacklist add --type domain_suffix example.org`
等命令独立管理持久化的本地规则；通过 `hoopa policy gfwlist update [--file | --url | --url-file]`
更新 GFWList（支持保守域级 `@@` 直连例外），并可按需使用 `hoopa policy gfwlist refresh`
配置 opt-in 定时刷新。

使用 `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US`
添加托管路由。托管路由支持通过 `--strategy select|url-test|fallback`（配合
`--strategy-url`、`--strategy-interval`、`--strategy-tolerance`、`--strategy-timeout`、
`--strategy-lazy`）启用路由级自动故障转移；`rule-routed` 路由支持通过
`--rule-mode custom|hybrid|subscription`（及可选 `--rule-source <sub-name>`）在本地分流策略与清洗后的订阅规则间选择。
通过 `hoopa apply --dry-run` 预览变更。在另一个终端运行
`hoopa daemon run` 后，用 `hoopa apply` 发布。通过 `hoopa daemon status`、
`hoopa status` 或 `hoopa status --offline` 查看状态，通过 `hoopa rollback` 恢复到
最近一次验证成功的快照。`hoopa daemon stop` 停止控制守护进程，Mihomo 继续运行。

使用 `hoopa groups` 查看当前选中的节点与路由策略，用 `hoopa nodes overseas-us`
查看带序号的候选节点，或用 `hoopa select overseas-us 2` 选择第二个候选节点
（在 `url-test`/`fallback` 路由上可用 `hoopa select overseas-us auto` 切回自动组）。
使用 `hoopa best overseas-us` 一键测速并切换到最快可达节点（加 `--dry-run` 仅预览不切换；若无可达节点则 Fail-Closed 不改选）。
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

## 可扩展启动配置与分层诊断

为逻辑路由保存一次启动命令即可。每次启动时 Hoopa 会重新解析当前入口，端口变更或回滚后仍可沿用原命令。新的代理环境仅对本次子进程生效。

```sh
hoopa run domestic --target generic -- /bin/true
hoopa run domestic --target node -- node -e "console.log(process.env.HTTPS_PROXY)"
hoopa env show domestic --target exec --json
hoopa env show domestic --target node --launch --json
hoopa doctor
hoopa doctor --route domestic --target node --offline --json
```

内置启动 Profile 为 `generic`（默认，标准 8 个代理环境变量）和 `node`（额外注入 `NODE_USE_ENV_PROXY=1` 与 `GLOBAL_AGENT_*`）。在静态片段导出（`hoopa env show`）中，还内置了 `bash`、`zsh`、`fish`、`pwsh`、`docker`、`dotenv`、`ide` 与 `exec`（可复用 JSON `{"command","args"}` 启动模板，调用方将最后一个 `<command>` 占位符替换为实际可执行文件和参数）。

如需为特定外部工具补充自定义环境变量，无需在 Hoopa 源码中硬编码工具名，直接在 `config.yaml` 的 `env.profiles` 下声明即可：

```yaml
env:
  default_no_proxy:
    - localhost
    - 127.0.0.1
    - "::1"
  profiles:
    my-cli:
      extends: node          # 可选：generic（默认）或 node
      resident_warning: true # 可选：提醒用户可能存在常驻后台进程复用
      extra_env:
        MY_CLI_PROXY: "{{proxy_url}}"
        MY_CLI_NO_PROXY: "{{no_proxy}}"
        MY_CLI_ROUTE: "{{route}}"
```

导出可复用启动片段时会固定显式指定的 `--home` 或 `HOOPA_HOME`。使用 XDG 时，重放命令需沿用相同的 XDG 目录，并保持 `HOOPA_HOME` 未设置。普通静态环境片段记录导出时的即时设置。若目标工具可能复用常驻后台进程，建议开启新会话。

直接运行 `doctor` 会检查路由是否可用、本机入口是否可达以及订阅健康状态，不会发起外部探测。守护进程可用时读取实时数据。`--offline` 只读取本地证据，不联网、不写入，历史信号会标注观测时间。仅确认入口可达时，报告仍显示 **client path unknown**（客户端路径未知）。

| 单条 `--route` 上的显式操作 | 结果含义 |
| --- | --- |
| `--probe <echo-url>` | 经指定路由发送一次 GET，报告这次请求的出口 IP 和可选地区。需自行提供 HTTPS 服务或本机回环 HTTP 夹具。 |
| `--observe <host:port> -- <command> [args...]` | 配合在线守护进程和托管路由，可验证前台子进程的一条 TCP 连接。请求过短或证据不足时仍可能显示未知。 |
| `--self-check -- <adapter> [args...]` | 受信任的适配器最多执行**两次**。第二次使用保留但不监听的代理端口，若仍获得新响应则提示绕过风险。测试可能产生上游费用，也可能经预期路由之外的路径发出请求。 |

自检仅适用于可重复、非交互并[实现挑战应答协议的适配器](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter)。命令总时限默认为 10 秒，`--timeout` 可设为 `1s` 至 `60s`。Ctrl+C 取消诊断时退出码为 130。处理 JSON 时请同时读取[退出码](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits)和报告。完整报告即使是 `ok:true`，也可能因发现问题退出 1，或因指定路由不可用退出 6。

## v0.2 用量计量、订阅健康与告警

从 `v0.1` 升级时，可直接沿用原有配置启动新版守护进程。它默认在本机记录用量和事件。以下命令可按路由查看本周用量，并查询配额、健康状态和事件，不会触发订阅刷新。

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

用 `hoopa events show <event-id> --json` 查看告警详情。仍可用 `diagnostic_command` 缩小排查范围。本分支也支持在同一个 Hoopa 工作目录运行原有 `doctor_command` 字段指向的 `hoopa doctor`。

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

- **外部定时监控需主动启用。** 沿用原有 `v0.1` 工作目录时，Hoopa 会启动本地计量和事件记录，不会自行发起任何外部网络请求。定时刷新订阅、全灭检测与定时刷新 GFWList 默认分别为 `health.refresh.enabled: false`、`health.outage.enabled: false` 与 `gfwlist.refresh.enabled: false`（且 `gfwlist.refresh.auto_apply: false`）。
- **全灭检测至少需要两个独立探测目标。** 定时检测和手动 `health check --outage` 都要求至少两个独立目标直连返回 HTTP `200` 或 `204`，之后才探测路由候选节点。直连检查不跟随任何重定向。`health.outage.allow_loopback_targets: false` 为默认值，Hoopa 会拒绝回环目标，并在建立连接时拒绝实际对端 IP 为回环地址或未指定地址的连接。使用本地测试夹具时可显式启用回环目标。
- **外部 Webhook 渠道需主动启用。** 权限为 `0600` 的 `config/notify.yaml` 只保存 Webhook URL、签名密钥和请求头的引用。按渠道需要使用 `url_file`、`secret_file` 和 `headers_file` 指向各自独立的 `0600` 私有文件。告警投递和测试发送均不跟随重定向，且标准输出、标准错误、日志和事件历史均不会泄露密钥。详见[配置架构](specs/002-metering-health-alerts/contracts/config-schemas-v2.md)。

### 报告的计量范围

- **用量**总计来自 Mihomo 累计字节计数器，并分别展示代理、`DIRECT` 和未归因的流量。外部路由显示 `unknown`，原因为 `external_route`。内核替换和守护进程停机均记录明确的采集缺口，例如 `core_replaced_tail` 和 `daemon_downtime`。查询窗口仅覆盖部分缺口时，报告会显示实测小计并标记覆盖不完整，缺口流量不会按 UTC 午夜或其他窗口边界分摊。
- **配额**估算分别展示服务商报告的用量和 `raw_local_delta_bytes`。共享状态未知（默认）或显式使用 `hoopa sub add --shared true` 声明多设备共享时，均报告 `local_delta_is_lower_bound: true`。使用 `--shared false` 声明仅单设备使用。
- **健康**报告分别展示套餐配额、订阅刷新健康和实时节点可用性。缺少有效探测证据时，节点可用性显示 `unknown`，原因为 `no_probe_evidence`。刷新失败时保留最近一次有效的订阅缓存。

## 架构总览

```text
  [上游代理源]     多份 Mihomo 订阅缓存  +  已有外部本地代理  +  (规划中) Tailscale
        │
        ▼
  [分层策略编译]   本地黑白名单 + 可选 GFWList + 三类路由规则
                   (mihomo -t 校验 · Fail-Closed · 原子发布与回滚)
        │
        ▼
  [数据面转发]     官方原生 Mihomo (规则分流 / 锁定出口 Listeners)
                   + 外部代理直通
                   + (规划中) 官方用户态 tailscaled (按需临时 Gate)
        │
        ▼
  [Hoopa 控制面]   Go 单二进制：CLI · 用户级守护进程 · 本地 Control API
                   SQLite 计量 · 健康检查 · 分层诊断 · 告警通知
        │
        ▼
  [客户端]         终端 Shell env · 可扩展启动 Profile · JSON / NDJSON · 可选 UI
```

## 计划中的版本

| 版本 | 阶段重点 |
| --- | --- |
| **[v0.3](docs/ROADMAP.zh-CN.md#v03--通用扩展配置分层诊断与用户态-tailscale)** | 通用启动 Profile 与 `env.profiles`、分层 `doctor`，以及基于官方 `tailscaled` 的免 root 用户态 Tailscale 出站与限时 Gate。 |
| **[v1.0](docs/ROADMAP.zh-CN.md#v10--跨平台完整体与平滑迁移)** | macOS & Windows 跨平台支持、可选高流量阈值告警以及从既有 Mihomo 配置的平滑导入与迁移。 |
| **[Future](docs/ROADMAP.zh-CN.md#future--按需扩展的可插拔前端)** | 复用同一本地 Control API 的可选薄前端：`hoopa-ring.nvim`、轻量独立 Go TUI 与轻量 Web 控制台。 |

详细交付项与验收标准见 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)。

## 明确不做（Non-Goals）

- 不魔改或自研 Mihomo 或 Tailscale 数据面内核。
- 不做重型桌面 GUI 客户端（Electron / Tauri）。
- 不硬编码私人/特定厂商工具适配、不内置 AI 接口协议、不接管应用凭证。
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
