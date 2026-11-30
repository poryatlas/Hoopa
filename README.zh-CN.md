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

> **项目状态**：当前处于顶层产品需求与架构规划阶段，尚未开始核心代码实现。仓库现阶段沉淀正式的产品定位、功能范畴与版本路线图。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机上同时运行多个终端会话与 AI 编程 Agent（Cursor CLI、T3 Code、Pi、Codex、Claude Code 等）时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生 Mihomo 内核**：绝不魔改或锁死定制内核，Mihomo 独立运行、独立升级。
- **逻辑路由（Route）为一等公民**：把已有外部代理（如本地/国内 HTTP 代理）与多份 Mihomo 订阅、多监听端口纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：借鉴 Clash Verge 的分层配置编译思想，叠加变更前校验与运行态回滚；锁定出口失效时明确报错，绝不静默回退到 `DIRECT` 或其他地区。
- **终端优先的日常体验**：支持当前终端会话一键启停与切换代理（关闭时恢复原环境变量），并一键输出适用于各 Shell、Node/Cursor、Pi、Docker、IDE 与 T3 Local ACP 的可复制参数片段。
- **精准用量、分层诊断与主动告警**：将远端 `Subscription-Userinfo` 快照与本地累计字节增量结合，订阅失效也能推算余量；提供分层链路诊断、跨路由模型/流式对比，以及终端/钉钉/通用 Webhook 告警。

## 规划中的 CLI 交互预览

> *以下为规划在 `v0.1`–`v0.3` 交付的典型日常命令示意：*

```sh
# 1. 当前终端会话一键开启、切换路由与关闭（关闭时自动恢复开启前的变量状态）
hoopa env on overseas
hoopa env switch domestic
hoopa env off

# 2. 生成可直接复制填入各客户端/容器/编排器的规范代理参数
hoopa env show overseas --target cursor
hoopa env show overseas-us --target docker

# 3. 多会话并发使用独立出口（锁定出口失效直接报错，不静默泄流）
hoopa run overseas-us -- cursor-agent --list-models

# 4. 分层链路排障与同账号跨路由模型/流式对比
hoopa doctor overseas-us
hoopa diff domestic overseas --client cursor
```

## 核心能力域

| 能力域 | Hoopa 提供什么 |
| --- | --- |
| **分层配置编译与三类路由** | 多订阅共存 + 外部代理纳管，更新订阅保留本地黑白名单与可选 GFWList，明确区分**外部代理**、**规则分流**与**锁定出口（Fail-Closed）**三类路由。 |
| **终端 `env` 高频工作流** | 支持 `bash` / `zsh` / `fish` / `PowerShell` 当前会话开关与切换（`off` 恢复原值），并提供 `env show` 多目标可复制环境变量参考。 |
| **精准用量与订阅健康** | 远端用量快照与内核累计字节增量融合统计，断订仍可估算本机增量与到期状态；支持订阅链接有效性检查与防误报的全节点失效告警。 |
| **多 Agent 接入与深度诊断** | 统一多客户端代理注入，提供证据分层的 `doctor`（入口 → 客户端路径归因 → 防泄露自检）与同账号跨路由模型列表及最小流式 `diff`。 |
| **可插拔前端与通知护栏** | 核心仅交付 CLI（含 `pick`/`watch`/`--json`）与带鉴权的本地 Control API；首个富交互界面采用 Neovim 路由控制插件 **`hoopa-ring.nvim`**；支持异步去重多渠道通知与可选工作站护栏。 |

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
                   SQLite 计量 · 分层诊断 · 事件总线与通知
        │
        ▼
  [可插拔消费端]   终端 Shell env · 多 Agent 适配 (Cursor / T3 / Pi / Codex)
                   Neovim 路由控制插件 (hoopa-ring.nvim) · 远期独立 TUI / Web UI
```

## 技术栈与跨平台策略

- **语言与模块路径**：采用 **Go**（`github.com/poryatlas/hoopa`）按平台发布单个可执行文件（CLI + 用户级守护进程 + 本地 Control API，纯 Go SQLite 免 CGO）；官方 Mihomo 独立部署与升级。
- **跨平台策略**：**Linux SSH** 为一等公民优先闭环；**macOS** 与 **Windows** 共享同一套路由模型、配置编译、CLI、计量、诊断与通知能力，操作系统相关的进程启动语义、目录权限/ACL、服务自启与进程检测在 `v1.0` 分级补齐。

## 路线图概览

| 版本 | 阶段重点 |
| --- | --- |
| **[v0.1](docs/ROADMAP.zh-CN.md#v01--核心控制面与日常终端体验)** | Linux SSH 下的 Go 控制面、官方 Mihomo 生命周期、多订阅分层编译与回滚、三类路由、CLI/API（`pick`/`watch`），以及完整的 `env` 会话开关与多目标参数参考。 |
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
