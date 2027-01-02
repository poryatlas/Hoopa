# Hoopa 产品路线图（ROADMAP）

[English](ROADMAP.md) · 简体中文 · [返回 README](../README.zh-CN.md) · [顶层需求文档](PRD.zh-CN.md)

---

> **路线图原则**：本路线图仅包含**正式产品的功能交付与演进计划**。用于前期探索或环境摸底的临时验证脚本仅作本地临时产物，不纳入产品里程碑、正式发布或主干提交历史。

**007 · v1.0 入站扩展（开发中）**　默认关闭。临时 Gate 仍默认 TCP，最长 12 小时。显式登记并批准的服务使用可撤销的有限授权。两种入口均可选择单目标 HTTPS。取证须确认绑定节点的完整域名，该名称会写入公开证书透明度日志。仅限 Tailnet，保留已有配对。 [范围与验收](../specs/007-ring-https-services/spec.md) · [Ring 服务与 T3 路由](RING-SERVICES.zh-CN.md)

## 版本总览

| 版本 | 里程碑主题 | 平台覆盖范围 |
| --- | --- | --- |
| **v0.1** | 核心控制面与日常终端体验 | Linux SSH |
| **v0.2** | 精准用量计量、订阅健康与主动告警 | Linux SSH |
| **v0.2.1** | 日常主力场景实用增强（订阅兼容、GFWList、路由故障转移与规则模式） | Linux SSH |
| **v0.2.2** | 单端口多目标分流、命名出口池（DAG）、受控规则集与双向流量风控 | Linux SSH |
| **v0.3** | 通用扩展配置、分层诊断与用户态 Tailscale | Linux SSH |
| **v1.0** | Hoopa Ring 按需插件、严格安全管控、深度诊断与 Linux/macOS 双平台对等交付 | Linux (`amd64`/`arm64`) 与 macOS (`arm64`/`amd64`) |
| **Future** | 可选平台、前端与生态集成 | 按需评估 |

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

## v0.2.2 — 单端口多目标分流、命名出口池、受控规则集与流量风控

**目标**：在不破坏 Hoopa `pinned` 专口强隔离、零默认外联与 `v1` 向后兼容底线的前提下，同时支持类 Clash 单端口多目标分流、无端口命名出口池、跨订阅分层主备、受控开源规则集托管以及双向异常流量风控。

### 核心交付
- **Quick Wins、拒绝规则与日常运维闭环**：
  - `hoopa groups` 递归穿透展示嵌套自动组/出口池/分层主备下的真实叶子节点与缓存延迟（`resolved_node`、`resolved_chain`、`resolved_delay_ms`）。
  - 持久化本地 `hoopa policy reject`（`custom`/`hybrid` 模式遵循 `whitelist -> reject -> blacklist -> gfwlist/sub -> MATCH`）及纯离线零外联规则模拟 `hoopa policy test <host-or-ip> [--route <name>]`。
  - GeoData opt-in 定时自动更新（`hoopa core geodata refresh`）、核心日志过滤（`--level`、`--match`、`--direct-errors`）、`hoopa service render systemd` 与 `hoopa daemon stop --with-core`。
  - 升级 `hoopa usage` 终端视图（默认可读单位、`UP / DOWN / TOTAL / CONNS` 拆列、`--raw-bytes`、`--top`、`--tz utc|local`、`--trend hourly|daily`、`--export-csv` 与最长 93 天小时桶保留，同时保持 `--json` `v1` 原始字节契约不变）。
- **命名出口池（DAG）、跨订阅分层主备与单端口多目标分流**：
  - 独立 `config/pools.yaml` 与 `hoopa pool <add|update|remove|list|show>`，支持无端口叶子池与有界无环组合池（最大 3 层，`select`/`url-test`/`fallback`），与路由共享防重命名空间并无缝复用 `groups`/`nodes`/`select`/`best`/`delay`/`pick`。
  - `pinned` 路由支持内联 `--tier` 跨订阅分层主备（保持完全独立选择器）；`rule-routed` 路由支持 `rule_mode: rules`，消费 `config/routing.yaml` 全局有序 `rules:`（`hoopa policy rule`），支持 `--default-target` 与纯分发入口（省略自身 `subscriptions`），同时严禁分流规则指向独立 `pinned` 路由。
  - 将 Pool 纳入 `health status --pool` 与 `pool_outage` 全灭检测，新增 `hoopa usage by-pool` 出口策略组归因及 `hoopa conns list --pool` 过滤。
- **受控开源规则集、漏网直连发现与双向流量风控**：
  - 双轨受控规则集（`hoopa policy ruleset <add|update|remove|list|show|refresh>`）：Phase A 支持 `domain`/`ipcidr`/`classical` 文本与 YAML（控制面显式 `--direct`/`--route` 拉取、白名单清洗、SHA256 缓存并内联进 `sub-rules` 实现热重载）；Phase B 支持 `.mrs` 二进制校验固化至 `state/ruleset-blobs/` 并经只读 `mihomo-home/rulesets/` 作为本地 `type: file` `rule-providers` 挂载（绝不透传远端 HTTP `rule-providers`）。
  - 在 `hoopa core logs --direct-errors` 与 `hoopa doctor` 中聚合近期 `DIRECT` 拨号超时/重置/EOF 域名，辅助定位漏网海外域名。
  - 可选双向异常流量风控（默认 `metering.guardrails.enabled: false`、`action: alert`）：支持本地月预算、滚动窗口总流量/上行突增告警、单连接大流量审计以及显式 opt-in Fail-Closed 熔断（`action: reject`：多目标分流保留 `DIRECT` 仅熔断超限 Pool/代理目标，`pinned` 专口整口切 `REJECT` 并断开活跃连接、留存 Top 域名/进程快照，支持 TTL 自动恢复与 `hoopa breaker list|reset` 手动解除）。

> **SSH 后续计划** — `hoopa env status` 全终端代理体检、`doctor` 可选的多目标对比探测与 Tailscale 共存预设仍在队列中。

### 版本验收标准
- 单端口多目标路由按有序规则准确分发至命名出口池、`DIRECT` 与 `REJECT`，同时 `pinned` 专口保持独立选择器与严格 Fail-Closed 语义。
- 受控文本/YAML 规则集通过内联 `sub-rules` 零断流热重载，`.mrs` 规则集仅通过本地只读 `type: file` provider 挂载且零远端 URL 透传。
- 可选流量风控默认关闭/仅告警，Fail-Closed 熔断绝不回退 `DIRECT`，且既有 `v1` 配置编译与全部 `v1`/`v2`/`v3` 契约回归测试保持 100% 兼容。

---

## v0.3 — 通用扩展配置、分层诊断与用户态 Tailscale

**目标**：保持独立 CLI 干净、通用且经过实战打磨，同时补齐免 root 的用户态 Tailscale 出站与限时入站（Gate）管理能力。

### 核心交付
- **通用启动 Profile 与配置化扩展**（*已实现*）：
  - 内置通用预设（`generic`、`node`）及可复用的 `exec` / `--launch` 启动片段，每次启动动态解析逻辑路由。
  - 在 `config.yaml` 中提供用户可配置的 `env.profiles`（支持 `extends`、安全占位符 `extra_env` 与可选 `resident_warning`），源码中零硬编码私人或特定厂商工具名。
- **日常 SSH 命令（Pack 4，已实现）**
  - Bash、Zsh 与 Fish 离线补全、私有配置初始化 `config init` 和脱敏查看 `config show`。
  - 四种受支持的 Shell 均可用 `hoopa-env on` 与 `switch` 指定 Profile，支持失败回滚和原值恢复。
  - `nodes`、`pick`、`delay`、`select` 与 `best` 可省略路由名，显式指定路由或出口池时保留原有语义。
- **证据分层的 `doctor`**（*已实现*）：
  - 入口层：路由可用性、监听归属与端口连通性、订阅健康及显式出口 IP 探测。
  - 客户端层：前台子进程 TCP 路径归因（证据不足明确标 `client path unknown`）。
  - 防泄露自检：基于挑战应答适配器的失效端口负对照校验。
- **统一用户态/宿主机 Tailscale 出站与按需限时入口 Gate**（*已实现*）：
  - 默认关闭的统一单身份 `config/tailscale.yaml`（`mode: disabled | host | userspace`）：`host` 模式通过 `DIRECT` 共存规则（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net`）复用宿主机原生 `tailscaled`，并在 `--operator` 授权下非破坏式管理逐条 `serve` 映射；`userspace` 模式在独立 `0700` 目录与私有 Socket 下编排单一免 root `tailscaled --tun=userspace-networking`，同时承载可选出站（`hoopa-ts-default`）与多端口限时 Gate（`hoopa gate`），并在 `hoopa daemon stop` 时 Fail-Closed 回收停机。
  - 可选 `extra_mihomo_outbounds` 编译为官方 Mihomo 原生 `type: tailscale` 代理（`hoopa-ts-<name>`），在只读 `mihomo-home` 之外使用受控 `SAFE_PATHS` 隔离 `0700` `state-dir`、`TmpDir` 沙箱 `mihomo -t` 校验及无端口内部 `ts://` MagicDNS。
  - 子进程默认剥离终端代理变量（`control_proxy.mode: direct`），支持固定 `--udp-port`、显式防回环的 `control_proxy.mode: route`（仅代理控制面 HTTPS 与 TCP DERP 中继，不代理 UDP WireGuard）、`gate status` / `doctor --tailscale` 中的 `direct` vs `DERP` / `netcheck` 诊断以及 `scope_kind: gate` 事件与通知。

- **Linux SSH 首次使用与迁移（Pack 5–10，待发行）**
  - 按场景检查与管理官方依赖，支持离线安装、选版与回退。按路由报告本机就绪状态，提供可选严格退出码、命令帮助、构建信息和脱敏诊断。
  - 通过 `setup`、`config set` 和用户服务管理引导首次使用。增加有界的已验证发布历史、运行态撤销和可选冷启动恢复。
  - 核对 Gate 映射和重试清理，报告投递健康并去重补发，离线检查、备份和恢复计量数据。按[迁移指南](LINUX-SSH.zh-CN.md)和[恢复指南](RECOVERY.zh-CN.md)完成发布前验收。

> **范围取舍说明**：跨路由 AI 模型列表与流式 `diff` 属于应用层业务验证，已移出 Hoopa 代理控制面范畴；交互式前端（`hoopa.nvim`、独立 TUI）从 v0.3 解耦，优先确保独立 CLI 简洁可靠、率先投入日常使用。

### 版本验收标准
- 修改 Hoopa 路由表端口或上游绑定后，所有已保存的 `exec` / `--launch` 启动定义（内置及自定义 `env.profiles`）自动生效，无需修改外部配置。
- `doctor` 能准确归因真实客户端路径，并在失效端口自检中暴露绕过或 `NO_PROXY` 泄露。
- 用户态 Tailscale 出站无需 root 权限，可与宿主机 Tailnet 共存。临时 Gate 仅通过私有 Tailnet 暴露声明的回环端口，守护进程重启后重试逾期回收。异常停机期间存活的 Serve 映射可能超过 TTL。Hoopa 始终禁止启用公网 Funnel，也不支持 Funnel，并拒绝宿主机上已启用 Funnel 的端口。
- 在发布正式版本前，完成真实订阅、真实通知与日常 SSH 工作流的实网（Tier 3）试用验收。

---

## v1.0 — Hoopa Ring 按需插件、严格安全管控、深度诊断与 Linux/macOS 双平台对等交付

交付 Linux（`amd64`、`arm64`）与 macOS（`arm64`、`amd64`）双平台原生支持，并以按需安装的独立伴生插件 `hoopa-ring`（`hoopa ring`）取代 v0.3 的外部 `tailscaled` 进程编排。

### 核心交付
- **按需 `hoopa-ring` 伴生插件与动态路由**：
  - 保持主程序 `hoopa` 轻量化、零 Tailnet 依赖（主模块依赖闭包中 `0` 个 `tailscale.com` 包）；通过 `hoopa deps install hoopa-ring` 按需安装匹配版本，经私有双向 HMAC UDS IPC 通信。
  - 统一 `hoopa ring` CLI、`config/ring.yaml` v2 与本地回环鉴权 `/v2/ring/*` Control API，支持规则分流自动命中（`ring: auto` + `ring_domains`）、选择器切换（`hoopa select <route> ring`）及独立 `pinned`（`target: ring`）路由，Ring 状态切换零重载 Mihomo，出站严格走 netstack 纯 Peer TCP Fail-Closed。
- **三开关安全管控、限时 Gate 与可选私有 Peer Relay**：
  - 默认全关的三独立能力开关（`outbound`、`inbound`、`relay`），支持持久化 `lockdown`/`unlock`、五级生命周期优先级、带时区/DST 的周期性定时窗、静默自动停机抑制以及墙钟、单调时钟与计入休眠时间的连续时钟联合保护。
  - 限时本地回环 TCP 入站 Gate（`hoopa ring open|list|extend|close|audit`），具备三层 `WhoIs` 来源白名单交集、修订号 CAS 校验与保留代理/控制端口禁止暴露，并支持带三证撤权与强制预睡眠闸门的可选私有 Peer Relay。
- **007 · 原生 HTTPS 与长期服务**
  - 保留 v2 配置与本地 `/v2/ring/*` API。守护进程和插件配套交付，使用私有 IPC v2、有界心跳状态及显式 `bounded_heartbeat`、`https_gate`、`services` 能力。激活前拒绝不兼容组合。
  - 支持独立入站提交，分别确认长期续期与域名公开，持久化停止，复核目标，恢复证书，并可撤销活跃 TCP、HTTP 和 WSS 连接。
- **008 · Ring 会话人机工学、72h 有界会话与无计数唤醒恢复**
  - 严格分离认证（`ring login`，`template_armed=false`）与已提交模板激活（无参 `ring up` 拒绝 `template_empty`/`outside_window`），非零手动覆盖强制 `--for`，并在 `hoopa ring status` 暴露 `hard_end`、`wire_end`、`rotate_at`、`stop_trigger_reason` 与 `clock_diagnostics`。
  - 将 `schedule.max_session` 默认调整为 `12h`、上限提升至 `72h`（`inbound.max_ttl` 严格保持 `<= 12h`）并与提前 15 分钟轮换的 `<= 12h` 线缆切片解耦，采用 `DigestVersion: 2` 服务同意摘要，落地插件无锁 `AdmissionState`、250ms 三分支时钟策略与无计数非 Relay 有限自动恢复（Relay 严格保留三证撤权与人工重新授权），并在 IPC v2 握手协商 `"clock_policy_v2"`。
- **持续诊断、SQLite v1→v2 隔离计量与 v0.3 安全迁移互锁**：
  - 六态路径判定、15 类确定性根因归因、L0–L6 + Relay 分层 `hoopa ring doctor`、有界多帧 `/v2/ring/watch`、脱敏告警以及与订阅计费严格隔离的 `ring` / `ring_peer` 事件作用域。
  - 强制旧版 Serve 清理互锁（`hoopa ring migrate --dry-run` / `--apply`，需过渡版封存清理回执且严禁 `--force` 绕过），门禁通过后彻底退役旧版 `hoopa tailscale` / `hoopa gate` 与外部 `tailscaled` 编排。
- **Linux 与 macOS 双架构原生对等与工作站迁移**：
  - 支持 `linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`，涵盖官方 Mihomo 校验（`debug/elf` 与 thin `debug/macho`）、零 CGO `libproc`/`kqueue`/APFS 安全原语、前台 `hoopa daemon run`、macOS 受控重启与 LKG 回滚，以及既有 Linux SSH Mihomo 配置并行过渡与回退方案。

### 版本验收标准
- 双模块 Go `1.27.4` 离线门禁（`scripts/offline-gate.sh`）、SC-001 体积与启动基准（`scripts/bench-footprint.sh`）、隔离多进程 Tier 2 与原生主机 Tier 3 在声称支持的 Linux（`amd64`/`arm64`）与 macOS（`arm64`/`amd64`）目标上验证通过（未实测平台明确标为未验证/预览）。
- 授权开启的 Tier 4 真实 Tailnet 验收（含三节点 Peer Relay）与离线/隔离层级分列报告。
- [007 验收记录](../specs/007-ring-https-services/evidence.md)须分列模拟时间、隔离进程与原生实测。覆盖同一进程连续 96 小时且成功心跳超过 65,536 次、TCP 与 WSS 跨授权期、两秒内撤销、唤醒检查与往返升级。公开签发和真实客户端试点另需授权。

---

## Future — 按需扩展

### Windows 原生支持

根据后续实际需求独立评估 Windows 原生支持，当前未排期也不纳入 v1.0 验收范围。声明支持前，需在 Windows 真机上独立验证权限、进程执行、本地控制通道、路由与 Ring 隔离。各平台要求见 [PRD](PRD.zh-CN.md#跨平台分级支持矩阵)。

### 前端与生态集成

可选客户端复用现有本地 Control API，路由决策由 Hoopa 统一处理。

- **Neovim 路由控制插件（`hoopa.nvim`）**：位于 `clients/nvim/`（兼容 `lazy.nvim` `subdir`）的薄可选 Lua 客户端，分屏查看路由、分组/节点（可取消测速）、活跃连接、套餐用量、Ring 状态/Gate 与日志，支持模糊搜索与寄存器拷贝。
- **独立轻量 Go TUI**：面向无 Neovim 纯 SSH 机器的键盘优先多窗格控制端（不劫持终端选区复制、窄屏单列与 ASCII 降级）。
- **轻量 Web 控制台**：以嵌入式静态页面形式复用本地 Control API，通过 SSH 端口转发或临时 Tailscale Gate 访问。
- **更多通知集成**：按需扩展本机系统桌面通知与更多 Webhook 模板。
