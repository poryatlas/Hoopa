# Hoopa 产品路线图（ROADMAP）

[English](ROADMAP.md) · 简体中文 · [返回 README](../README.zh-CN.md) · [顶层需求文档](PRD.zh-CN.md)

---

> **路线图原则**：本路线图仅包含**正式产品的功能交付与演进计划**。用于前期探索或环境摸底的临时验证脚本仅作本地临时产物，不纳入产品里程碑、正式发布或主干提交历史。

## 版本总览

| 版本 | 里程碑主题 | 平台覆盖范围 |
| --- | --- | --- |
| **v0.1** | 核心控制面与日常终端体验 | Linux SSH |
| **v0.2** | 精准用量计量、订阅健康与主动告警 | Linux SSH |
| **v0.2.1** | 日常主力场景实用增强（订阅兼容、GFWList、路由故障转移与规则模式） | Linux SSH |
| **v0.3** | 通用扩展配置、分层诊断与用户态 Tailscale | Linux SSH |
| **v1.0** | 跨平台完整体与平滑迁移 | Linux / macOS / Windows |
| **Future** | 按需扩展的可插拔前端与生态集成 | 跨平台 |

---

## v0.1 — 核心控制面与日常终端体验

**目标**：在 Linux SSH 下交付稳固的 Go 核心控制面，跑通官方 Mihomo 管控、多订阅分层编译、并发多出口以及高频终端代理用法。

### 核心交付
- **控制面与内核生命周期**：
  - 单一 Go 可执行文件（`CLI` + 用户级守护进程 + 带鉴权本地回环 Control API）。
  - 官方原生 Mihomo 生命周期管理（`start` / `stop` / `restart` / `logs`、GeoData 检查与下载）。
- **分层配置编译与三类路由**：
  - 多订阅离线缓存与命名空间隔离。
  - 持久化本地分流策略（白名单直连、黑名单代理、可选 GFWList），订阅更新不丢失。
  - 原生支持**外部代理**、**规则分流**与**锁定出口（Fail-Closed）**三类路由与多 `listeners`。
  - 变更前校验（`mihomo -t` + 空组/缺目标语义拦截）、原子发布与运行态回滚。
- **日常 CLI 与轻量交互**：
  - 节点/组切换、可取消测速、活跃连接查看与断开、`--json` 结构化输出、非全屏单步 `pick` 及便于复制的 `watch`。
- **完整 `env` 模块**：
  - `bash` / `zsh` / `fish` / `PowerShell` 当前终端会话一键开关与切换（`on` / `switch` / `off` 恢复原值 / `status`）。
  - `env show <route> --target ...` 输出各 Shell、Node、Docker、dotenv/IDE 与可复用命令包装（`exec`）的可复制参数片段。

### 版本验收标准
- 使用独立端口与既有代理环境并行运行，不干扰现有会话。
- 两个终端会话同时选不同路由，路由 A 切换节点时，路由 B 的流式连接不中断。
- 规则分流路由与锁定出口路由各自通过独立语义验收；坏配置能保留旧态并干净回滚。
- `env off` 准确恢复首次开启前的原始环境变量状态。

---

## v0.2 — 精准用量计量、订阅健康与主动告警

**目标**：通过精准的本地持久化计量和低噪音主动通知，彻底消除“订阅失效后不知剩余额度、直到全节点超时才发现”的盲区。

### 核心交付
- **精准持久化本地计量**：
  - 基于内核累计字节计数差值的 SQLite 计量（跨核心重启自动分段、采集盲区显式标记），避免低频轮询漏掉短连接。
  - 支持按路由、订阅、应用/进程、域名、节点汇总与日/周/月趋势对比。
  - 单列规则分流中的直连与未归属流量，外部代理缺遥测时明确标“未知”。
- **双源套餐配额估算**：
  - 持久化 `Subscription-Userinfo` 快照（已用、总量、到期时间、采集时间）。
  - 同账期按「快照已用 + 此后本机归属增量」估算已用，断订时显式展示快照年龄，并诚实提示共享套餐下界与原始字节口径。
- **订阅有效性检查与防误报全灭检测**：
  - 定时/手动检查订阅链接 HTTP 状态、YAML 合法性与节点非空、到期倒计时及余量阈值；刷新失败保留有效缓存并分别上报更新状态与缓存可用状态。
  - 全灭检测先排除本机断网与单探针故障，再限速分批复测，区分**路由全灭**与**订阅全灭**。
- **事件总线与可扩展通知**：
  - 异步去重投递，故障通知附带受影响范围与 `doctor` 排查入口，恢复时补发恢复通知。
  - 内置终端/日志、**钉钉 Webhook** 与通用 Webhook（适配飞书 / Slack / Telegram / 自建通道）。

### 版本验收标准
- 高频短连接流量能准确计入持久化累计字节，不被轮询遗漏。
- 模拟订阅链接失效后，有效缓存继续工作，同时发出“更新失败”通知并持续累计本机增量估算。
- 模拟路由全灭与订阅全灭能在终端和钉钉/Webhook 收到合并去重的故障告警，恢复后收到恢复通知。

---

## v0.2.1 — 日常主力场景实用增强

**目标**：消除使用 Hoopa 日常主力替换 Linux SSH Mihomo 管理脚本时的核心阻塞，同时保持 `v1` 配置、快照与 Fail-Closed 安全语义 100% 向后兼容。

### 核心交付
- **订阅安全过滤伪节点与内联规则清洗**：
  - 导入订阅时安全跳过 Mihomo 内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`），同时继续严格拒绝未知代理类型、零有效远程节点订阅以及引用被跳过伪节点的 `dialer-proxy`。
  - 在 YAML 展开预算内清洗解析顶层 `rules:`（支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`GEOSITE`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`MATCH`），安全跳过不支持的第三方规则而不阻断订阅导入，并在 `sub add/update/list/show` 中提示跳过伪节点告警与可用规则数。
- **GFWList 保守 `@@` 直连例外与可选定时刷新**：
  - 保守解析纯域名级 `@@` 直连例外（跳过带路径/正则/通配符的例外），以向后兼容的 `!domain` 缓存行格式落盘。
  - 在守护进程接入 opt-in GFWList 定时刷新（默认 `gfwlist.refresh.enabled: false`、`auto_apply: false`）及 `hoopa policy gfwlist refresh` CLI 配置；拉取或解析失败保留最近有效缓存，`auto_apply: true` 仅在摘要实际变化时触发原子 `apply`（失败自动回滚 LKG）。
- **路由级自动故障转移与 `hoopa best`**：
  - 托管路由支持可选 `strategy`（`select` | `url-test` | `fallback`）与 `strategy_options`，采用零破坏双层 Mihomo 拓扑（内层 `hoopa-auto::<route>` + 外层 `hoopa-route::<route>` `select`），保持 `Candidates` 仅为真实远程节点，支持手动覆盖与 `hoopa select <route> auto` 切回自动组。
  - 新增 `hoopa best <route>` 命令，经由 Control API 测速过滤后的候选节点并切换至最快可达节点（支持 `--dry-run`、`--apply`、同延迟候选序 tie-break，零可达节点 Fail-Closed 不改选）。
- **规则分流路由规则模式选择（`custom` | `hybrid` | `subscription`）**：
  - 为 `rule-routed` 路由提供 `custom`（本地规则 + GFWList）、`hybrid`（本地黑白名单优先 + 清洗后订阅规则）与 `subscription`（纯清洗后订阅规则）三种模式，GeoData 预检覆盖订阅内联 `GEOSITE`/`GEOIP` 规则，`pinned` 路由保持全局直投 Fail-Closed 语义不变。

### 版本验收标准
- 混排内置伪节点与第三方规则的真实订阅可安全导入，同时严格守住 Fail-Closed 校验边界。
- 默认 `select` / `custom` 配置编译结果与 `v0.2.0` 快照保持字节级一致，全部 `v1` 契约回归金标通过。

---

## v0.3 — 通用扩展配置、分层诊断与用户态 Tailscale

**目标**：保持独立 CLI 干净、通用且经过实战打磨，同时补齐免 root 的用户态 Tailscale 出站与限时入站（Gate）管理能力。

### 核心交付
- **通用启动 Profile 与配置化扩展**（*已实现*）：
  - 内置通用预设（`generic`、`node`）及可复用的 `exec` / `--launch` 启动片段，每次启动动态解析逻辑路由。
  - 在 `config.yaml` 中提供用户可配置的 `env.profiles`（支持 `extends`、安全占位符 `extra_env` 与可选 `resident_warning`），源码中零硬编码私人或特定厂商工具名。
- **证据分层的 `doctor`**（*已实现*）：
  - 入口层：路由可用性、监听归属与端口连通性、订阅健康及显式出口 IP 探测。
  - 客户端层：前台子进程 TCP 路径归因（证据不足明确标 `client path unknown`）。
  - 防泄露自检：基于挑战应答适配器的失效端口负对照校验。
- **用户态 Tailscale 出站与按需限时入口 Gate**（*下一里程碑*）：
  - 一等本地 Tailscale 出站支持：复用官方 Mihomo `type: tailscale`（隔离 `0700` `state-dir`、可选 `exit-node`、`accept-routes`、自建 Headscale `control-url`、`ts://` MagicDNS），并提供与宿主机原生 `tailscaled` 共存的 `100.64.0.0/10`、`*.ts.net` 直连规则。
  - 守护进程托管的单入口多端口临时 Tailnet Gate：编排官方未修改的 `tailscaled --tun=userspace-networking` + `tailscale serve`（隔离 `0700` 目录与私有 socket），默认仅限私有 Tailnet（禁用公网 Funnel）、仅允许转发回环目标、强制/默认 TTL 自动关闭（含重启补偿）、临时节点自动回收，并接入事件通知。

> **范围取舍说明**：跨路由 AI 模型列表与流式 `diff` 属于应用层业务验证，已移出 Hoopa 代理控制面范畴；交互式前端（`hoopa-ring.nvim`、独立 TUI）从 v0.3 解耦，优先确保独立 CLI 简洁可靠、率先投入日常使用。

### 版本验收标准
- 修改 Hoopa 路由表端口或上游绑定后，所有已保存的 `exec` / `--launch` 启动定义（内置及自定义 `env.profiles`）自动生效，无需修改外部配置。
- `doctor` 能准确归因真实客户端路径，并在失效端口自检中暴露绕过或 `NO_PROXY` 泄露。
- 用户态 Tailscale 出站免 root 跑通并与宿主机 Tailnet 和平共存；临时 Gate 经 Tailnet 暴露声明的回环端口、可靠执行 TTL 自动关闭（含守护进程重启恢复），且默认绝不开启公网 Funnel。
- 在发布正式版本前，完成真实订阅、真实通知与日常 SSH 工作流的实网（Tier 3）试用验收。

---

## v1.0 — 跨平台完整体与平滑迁移

**目标**：完成 Linux / macOS / Windows 跨平台支持，并提供从既有原生 Mihomo 配置的无损导入与平滑切换。

### 核心交付
- **macOS 与 Windows 支持**：
  - 遵循各系统用户目录与凭据权限规范（Unix `0700`/`0600`、Windows ACL）。
  - 跨平台进程启动语义（Unix `exec`；Windows 子进程标准流、取消与退出码透传），三端分别验收。
  - 平台化控制通道增强（Unix Socket / Windows 命名管道）与可选系统服务集成。
  - 跨平台用户态 Tailscale 出站与临时 Gate 支持。
- **可选高流量阈值告警**：
  - 直接复用现有 `meter` 与 `notify` 管线提供轻量可配的大流量阈值提醒（不单设重型应用护栏子系统，也不重复造系统定时排程）。
- **平滑导入、共存切换与迁移**：
  - 支持从原生 Mihomo 配置及旧命令行脚本导入订阅、本地黑白名单、GFWList 与偏好，并提供一键回退方案。

### 版本验收标准
- 核心能力（`env`、`run`、多路由选路、计量、健康告警、`doctor`、用户态 Tailscale）在 Linux、macOS、Windows 分别通过验收。
- 导入配置在停用旧脚本后独立稳定跑完完整的订阅刷新、异常回滚恢复与日常多路由使用周期。

---

## Future — 按需扩展的可插拔前端

全部建立在既有本地 Control API 之上，不改动核心逻辑，按真实场景需求演进：

- **Neovim 路由控制插件（`hoopa-ring.nvim`）**：位于 `clients/nvim/`（兼容 `lazy.nvim` `subdir`）的薄可选 Lua 客户端，分屏查看路由、分组/节点（可取消测速）、活跃连接、套餐用量、Tailscale Gate 与日志，支持模糊搜索与寄存器拷贝。
- **独立轻量 Go TUI**：面向无 Neovim 纯 SSH 机器的键盘优先多窗格控制端（不劫持终端选区复制、窄屏单列与 ASCII 降级）。
- **轻量 Web 控制台**：以嵌入式静态页面形式复用本地 Control API，通过 SSH 端口转发或临时 Tailscale Gate 访问。
- **更多通知集成**：按需扩展本机系统桌面通知与更多 Webhook 模板。
