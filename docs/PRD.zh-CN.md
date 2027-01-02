# Hoopa 顶层产品需求文档（PRD）

[English](PRD.md) · 简体中文 · [返回 README](../README.zh-CN.md) · [产品路线图](ROADMAP.zh-CN.md)

---

**007 · v1.0 入站扩展（开发中）**　默认关闭。临时 Gate 仍默认 TCP，最长 12 小时。显式登记并批准的服务使用可撤销的有限授权。两种入口均可选择单目标 HTTPS。取证须确认绑定节点的完整域名，该名称会写入公开证书透明度日志。仅限 Tailnet，保留已有配对。 [范围与验收](../specs/007-ring-https-services/spec.md) · [Ring 服务与 T3 路由](RING-SERVICES.zh-CN.md)

## 一、产品定位与形态

**Hoopa** 是一款干净、通用的开源**开发者多出口代理控制面**，原生覆盖 **Linux SSH 服务器（`amd64`、`arm64`）**与 **macOS 工作站（`darwin/arm64`、`darwin/amd64`）**。它以轻量 Go 可执行文件交付，全程零宿主机 TUN、零 VPN 驱动、零管理员权限要求，用来替代零散脆弱的单端口代理脚本，同时补足桌面 GUI 代理客户端（如 Clash Verge Rev）在无头 SSH 与并发多出口场景下的能力空白。

多终端并行、自动化脚本、容器以及多 AI Agent 并发多出口都是 Hoopa 的一等使用场景；但 Hoopa 本身严格聚焦于**网络与代理控制面**，不耦合任何特定应用、AI 接口协议或私人工具链。

### 产品形态
- **核心控制面主程序（`hoopa`）**：按平台发布单个轻量 **Go 1.27.4** 可执行文件（根依赖闭包中 `0` 个 `tailscale.com` 包），统一提供三部分能力：
  1. **独立完整的 CLI**：极低启动延迟，脱离任何图形/全屏前端即可顺手完成日常全部操作——终端代理开关、脚本自动化（`--json`）、不接管全屏的单步节点选择器（`pick`）、便于复制的实时表格查看（`watch`）、分层诊断（`doctor`）以及统一的 `hoopa ring` 管理。
  2. **用户级守护进程**：独占配置编译与原子发布、运行态回滚、官方 Mihomo 生命周期管理、流量计量、订阅/节点健康探测、异步通知投递以及可选 `hoopa-ring` 伴生插件的监管与授权。
  3. **带鉴权的本地 Control API**：CLI、外部自动化与所有可选交互前端共享的唯一回环控制契约（`/v1/*` 与 `/v2/ring/*`）。
- **官方数据面与按需伴生插件分离**：Hoopa **绝不魔改、补丁或在主程序中内嵌重型转发内核**，而是编排：
  - **官方原生 Mihomo（`v1.19.36`）**（独立安装、独立升级；Linux 校验 `debug/elf`，macOS 校验 thin `debug/macho`）：承担多订阅路由与本地分流策略；
  - **已有外部代理**（如本地或内网 HTTP/SOCKS 代理）；
  - **按需安装的伴生插件（`hoopa-ring`）**：维护于独立 Go `1.27.4` 模块（`plugins/hoopa-ring/`），仅在用户显式运行 `hoopa deps install hoopa-ring` 时安装（校验和与版本严格匹配，以裁剪发布标签链接官方未修改的 `tailscale.com/tsnet` 与 `tailscale.com/feature/relayserver`）。未安装 `hoopa-ring` 的用户零 Tailnet 依赖膨胀与运行时开销。
- **可插拔的可选前端**：
  - 核心体验不依赖全屏 UI，独立 CLI 始终保持克制、稳定、支持终端选区复制；
  - 薄交互前端（如 Neovim 控制插件 **`hoopa.nvim`**、轻量独立 Go TUI 或轻量 Web 控制台）均按需复用同一套本地 Control API 接入，绝不在 UI 层复制业务逻辑，也不直接接触私有插件 Socket。

---

## 二、核心设计目标与明确边界

### 顶层目标
1. **终端下的 Clash Verge 级顺手体验**：非破坏性的分层配置增强（更新订阅绝不丢本地规则）、快捷选节点、可取消测速，以及清晰的路由、连接与流量视图。
2. **真正的多出口并发**：多个终端、脚本或编排会话可以同时走不同出口；切换节点、刷新订阅或切换 `hoopa-ring` 能力开关均不中断无关路由上正在进行的长连接。
3. **默认 Fail-Closed 且可验证**：锁定出口与受保护 Ring 匹配在目标消失或撤权时必须明确拒绝，绝不静默回退到 `DIRECT`、宿主机 DNS 或其他地区；排障时清晰区分实证观测与未知状态。
4. **断订不盲、全灭先知**：即使订阅链接失效导致远端用量不可见，也能通过精准的本地累计增量推算余量，并在订阅临期、更新失败或节点全灭时主动告警，同时保持 Ring 计量与代理订阅用量严格隔离。
5. **带严格安全管控的按需私有 Tailnet（`hoopa-ring`）**：让 Linux 与 macOS 开发者以单一受管身份按需获得动态 Peer 出站（`Reach`）、临时 Gate 或已批准服务提供的回环入站访问（`Expose`）以及可选私有 Peer Relay（`Relay`），具备默认全关三开关、持久化 `lockdown`、定时窗、休眠/唤醒保护与分层连通性诊断，无需宿主机 TUN/VPN、root 权限或外部 `tailscaled` 编排。
6. **平滑共存、原生双平台对等与安全迁移**：交付 Linux（`amd64`、`arm64`）与 macOS（`arm64`、`amd64`）原生对等能力，与既有代理及系统 Tailscale 桌面端/宿主机服务和平共存，并在退役 v0.3 外部 `tailscaled` 编排时强制执行安全可逆的迁移互锁。

### 明确不做（Non-Goals）
- **不魔改或自研转发内核，且主程序 `hoopa` 零 `tailscale.com` 依赖**：代理转发留在官方原生 Mihomo 与外部代理，可选 Tailnet 能力严格隔离于独立安装的 `hoopa-ring` 伴生插件。
- **不提供 Tailnet Exit Node、子网路由、公网 Funnel 或 HTTP/HTTPS 路径 Serve**：Ring 既不充当也不消费 Exit Node（公网出口由 Hoopa 代理订阅负责），拒绝 `accept_routes`，绝不启用公网 Funnel，也不提供 HTTP/HTTPS 路径改写式 Serve 或未经确认的 TLS 证书签发。
- **不创建宿主机 TUN/VPN 网卡，也不自动编排外部系统 `tailscaled`**：Hoopa 全程运行在普通用户态、无需管理员权限，并通过强制迁移互锁退役 v0.3 的外部 `tailscaled` 与宿主机 `tailscale serve` 管理。
- **普通代理流量绝不自动唤醒 `stopped` 状态的 Ring**：Ring 关闭或锁定时，命中受保护 Ring 规则的请求直接 Fail-Closed 拒绝，绝不静默冷启动 `hoopa-ring`。
- **不做重型桌面 GUI**：不采用 Electron / Tauri 桌面外壳。
- **不绑定特定工具、不内置 AI 应用层协议、不接管应用凭证**：不硬编码私人或特定厂商客户端 profile，不实现 LLM API 客户端或跨路由模型 `diff`，不接管任何 Agent 运行时、技能、Prompt 或账号凭证。
- **不做跨出口静默回退**：宁可显式失败，绝不静默漂移出口 IP 或地区。
- **临时验证原型不纳入正式产品**：探索性验证脚本仅作本地临时产物，不进入正式 ROADMAP、发布包或主干提交。

---

## 三、核心抽象：逻辑路由与 Hoopa Ring

### 逻辑路由（`Routes` — 出站）
所有消费端（终端会话、包装命令、容器、控制前端、诊断命令）统一通过**逻辑路由名**选路，屏蔽底层端口、订阅节点名变更与内核拓扑。

由于 Mihomo 的 listener 直绑 `proxy:` 会跳过普通分流规则，Hoopa 在顶层模型中明确区分**三类路由语义**：

| 路由类型 | 示意示例 | 行为与语义保障 |
| --- | --- | --- |
| **外部代理路由** | `domestic` → `http://127.0.0.1:10802` | 纳管已有外部代理；负责路由映射、客户端环境变量注入与基础连通/出口探测，不接管其上游进程。 |
| **规则分流路由** | `overseas` → Mihomo `10808` | 支持 `custom`（本地白名单直连、本地 `reject` 拒绝、黑名单走代理组及含保守域级 `@@` 直连例外的可选 GFWList）、`hybrid`（本地白/拒/黑名单优先于清洗后的订阅内联规则）、`subscription` 以及有序多目标 `rules` 模式（分发至 `DIRECT`、`REJECT`、`PROXY`、`ring` 或无端口命名出口池，严禁指向独立 `pinned` 路由）。启用 `ring: auto`（+ `ring_domains`）时生成最高优先级保护前缀，将 Tailnet 网段（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）、`*.ts.net` 与配置别名导向 `hoopa-ring-default`，并将 `ring` 追加为实时选择器候选。 |
| **锁定出口路由** | `overseas-us`、`private-net` → 独立 Mihomo `listener` | 该端口所有非回环流量强制走绑定的订阅/节点组、独立内联跨订阅主备 `tiers:`，或专属 `target: ring`（无需订阅）；严格 **Fail-Closed**——若绑定组为空、触发可选熔断或 Ring 出站关闭/撤权，直接阻断发布或显式拒绝，绝不回退 `DIRECT`。 |

无端口**命名出口池（Named Outbound Pools，`config/pools.yaml`）**作为内部策略组补充逻辑路由（支持叶子池或最大 3 层有界无环组合池 DAG，支持 `select`、`url-test` 与 `fallback`），供多目标 `rule-routed` 分流策略引用，不占用额外本地端口，也不与 `pinned` 专口共享选择器。

### Hoopa Ring：按需伴生私有 Mesh（`Reach` / `Expose` / `Relay`）
承载于独立安装的 **`hoopa-ring`** 伴生插件、默认全关且严格可选的单身份私有 Tailnet 子系统，由 `config/ring.yaml`（`schema_version: v2`）、统一 `hoopa ring` CLI 与鉴权 `/v2/ring/*` Control API 管控：
- **三个独立默认关闭的能力开关**（`outbound`、`inbound`、`relay`，配合快捷模式 `stopped`、`outbound-only`、`inbound-only`、`relay-only`、`bidirectional`）。三项全关后 `hoopa-ring` 彻底退出（零进程、零内存占用、零监听端口）。
- **`Reach`（纯 Peer TCP 出站）**：经由守护进程稳定的本地 TLS 固定桥接（`hoopa-ring-default`）走纯 netstack Peer TCP 拨号，支持 `ring: auto` + `ring_domains`、实时选择器切换（`hoopa select <route> ring`）及专属 `pinned` `target: ring` 路由；Ring 能力切换或插件重启期间**零重载、零重启 Mihomo**。
- **`Expose`（限时本地回环 TCP Gate）**：将字面回环 TCP 目标（`127.0.0.1:<port>` / `[::1]:<port>`）限时暴露给获授权的 Tailnet Peer，强制有界 TTL（默认 `2h`、上限 `12h`）、三层 `WhoIs` 来源白名单交集（全局、预设、命令行严格求交）、修订号 CAS 保护（`--lease-id` / `--revision`）以及保留端口禁区（严禁暴露 Hoopa Control API、受管代理/控制器/DNS 及插件/Relay 端口）。
- **`Expose`（007 扩展）**　协议与期限独立选择。TCP 透传字节。HTTPS 只为绑定节点的单一域名终止 TLS，校验 SNI 和 HTTP 主机信息，将 HTTP/1.1 及 WebSocket 升级转发到单个回环后端。生产仅接受绑定 Ring 身份的公开可信证书。须明确同意将完整域名写入公开证书透明度日志。禁止自动配置 Serve、私有根证书或 Funnel。
- **`Relay`（可选私有 Peer Relay）**：独立于 `outbound` 与 `inbound` 的用户自建 UDP Peer Relay（`relay.enabled: true`，需显式 UDP 端口 `1024-65535` 与 `tailscale.com/cap/relay` Grant），受三证撤权与强制操作系统预睡眠阻断护栏约束（无法证明预睡眠保护时以 `relay_suspend_guard_unavailable` 拒绝启用）。

---

## 四、核心功能范畴

### 4.1 多源分层配置编译与内核管控
- **多订阅并存**：离线缓存并校验多份订阅，通过订阅级命名空间隔离节点名，导入时安全跳过内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`）并清洗解析支持的订阅内联 `rules:`，编译进同一份官方 Mihomo 运行配置，使不同路由可同时使用不同订阅。
- **分层配置编译管线**（借鉴 Clash Verge Rev 分层增强）：
  1. 原始订阅缓存 + 外部代理声明 + 可选声明式 `config/ring.yaml`（`schema_version: v2`）；
  2. 本地分流策略（白名单直连、拒绝规则、黑名单代理、支持保守域级 `@@` 直连例外的可选 GFWList、由控制面受控拉取清洗的内联文本/YAML 或本地固化 `.mrs` `type: file` 开源规则集、`ring: auto` 保护前缀以及有序多目标 `rules:`），跨订阅刷新持久保留并支持 `policy test` 纯离线模拟；
  3. 命名出口池（无端口叶子池与有界无环组合池）与逻辑路由定义（支持 `custom`/`hybrid`/`subscription`/`rules` 模式与可选 `ring: auto`/`ring_domains` 的规则分流端口、支持独立内联主备 `tiers:` 或专属 `target: ring` 的锁定出口 Fail-Closed listeners，以及支持手动覆盖与 `auto` 切回的路由/池级 `select`/`url-test`/`fallback` 策略）；
  4. 本机运行参数（监听地址、控制 API、DNS、支持可选定时刷新的 GeoData 路径）+ 可选校验级覆盖出口。
- **安全发布、桥接隔离与运行态回滚**：Mihomo 配置变更先经 `mihomo -t` 及语义检查（空组/缺必需目标拦截），由守护进程独占原子发布；激活失败自动回滚到上一份运行验证通过的快照。落盘快照中的 `hoopa-ring-default` 始终保持为 `type: reject`（绝不写入桥接凭证），仅在守护进程活态发布时替换为经验证的本地 TLS 固定桥接。任何回滚或冷恢复均严禁加载旧版 v0.3 `DIRECT` 共存快照或已退役的原生 `type: tailscale` 出站，且绝不扩大 Ring 权限、复活过期 Gate 或清除持久化 `lockdown`。
- **内核日常管控**：官方 Mihomo 启停、重启、热重载/受控重启、日志查看、GeoData 检查与下载、节点组切换（含 `best` 最快节点一键切换、`select <route> auto` 与 `select <route> ring`）、可取消测速以及活跃连接查看与断开。
- **节点操作的默认路由** — `nodes`、`pick`、`select`、`delay` 和 `best` 省略组名时使用 `default_route`。显式路由和出口池保留原有含义。`delay` 的单个位置参数始终表示组名，探测默认路由上的单个节点用 `--node`。默认路由不可用时绝不改选其他路由。
- **本地配置与补全** — `config init` 创建私有默认配置，保留已有数据。`config show` 只提供脱敏的只读摘要。Bash、Zsh 和 Fish 补全可离线提示本地声明的名称，必须保护端点、凭据与环境变量值。

### 4.2 终端代理开关与可扩展环境配置（`env` 模块）
两个极高频的终端用法共用同一张逻辑路由表：

1. **当前终端会话代理一键开关与切换（`on` / `switch` / `off` / `status`）**
   - 为 `bash`、`zsh`、`fish`、`PowerShell` 提供一次性加载的极薄 shell 函数。
   - `on [route] [--target <profile>]` 与 `switch [route] [--target <profile>]` 一次解析路由与 Profile，默认使用 `default_route` 和 `generic`。设置仅影响当前终端及后续启动的子进程。
   - 切换时恢复新 Profile 不再使用的变量。更新失败时保留原会话。**`off` 恢复变量原值及导出状态**，并区分空值与未设置状态。
2. **可复制参数参考与可扩展启动 Profile（`env show` / `run`）**
   - 内置静态导出格式，自动处理大小写 `HTTP(S)_PROXY`、`ALL_PROXY`、`NO_PROXY` 与转义：
     - **Shell 语法**（`bash` / `zsh` / `fish` / `pwsh`）；
     - **Docker**（给出容器可达的宿主机地址，避免误填 `127.0.0.1`）；
     - **键值对**（`dotenv` / `ide`）；
     - **可复用启动 JSON**（`exec`，输出通过 `hoopa run` 动态解析路由的 `{command, args}` 片段）。
   - 内置通用启动 Profile（通用于 `run --target`、`env show --target [--launch]` 与 `doctor --target`）：
     - **`generic`**（默认）：标准 8 个代理环境变量加 `HOOPA_ROUTE`。
     - **`node`**：标准代理变量加 Node.js 生态通用变量（`NODE_USE_ENV_PROXY=1` 与 `GLOBAL_AGENT_*`）。
   - **用户自定义 Profile（`config.yaml` 中的 `env.profiles`）**：可继承 `generic` 或 `node`，通过受校验的安全占位符（`{{proxy_url}}`、`{{no_proxy}}`、`{{route}}`）追加 `extra_env`，并可按需开启 `resident_warning: true` 提示常驻进程复用风险——任何外部工具或编排器都可干净扩展，无需在 Hoopa 源码中硬编码具体工具名。

### 4.3 精准本地用量计量、配额估算与订阅健康
Hoopa 严格将**「套餐用量」「订阅更新状态」「代理节点实际可用性」「Ring 传输健康」**四类信号分开呈现，避免混为一谈：

- **双源融合的套餐用量估算**
  - 每次订阅成功刷新时，持久化记录 `Subscription-Userinfo` 快照（已用、总量、到期时间与采集时间）。
  - 同账期内估算公式：
    ```text
    估算已用 = 最近有效快照已用 + 快照之后本机归属该订阅的上下行字节增量
    ```
  - 获取到新快照时立即重设基线，跨账期另起统计窗口。
  - **诚实边界声明**：
    - 订阅断连/失效时显式标注快照距今时长；缺少总额字段时明确显示“未知”。
    - 若套餐在多台设备共享，本机增量明确标注为**新增用量的下界**（估算余量可能偏乐观）。
    - 若机场节点存在倍率（如 `2x` / `5x`）且未暴露倍率元数据，不凭空猜测，单列本机真实传输字节。
- **保证本地计量准确性与 Ring 计量隔离**
  - **绝不只靠低频轮询 `/connections` 活跃列表**（会遗漏大量短连接）。
  - 总量以**内核累计字节计数差值**持久化至 SQLite 为准（`TelemetrySchemaVersion = 2`，带校验备份由 v1 事务式升级并保留历史 `gate` 作用域只读查询），跨核心重启自动分段，采集中断产生的盲区显式标记；实时速率积分仅作辅助估算。
  - 在遥测可用范围内按入口路由（`by-route`）、出口策略组/池（`by-pool`）、订阅、应用/进程、域名和节点聚合；混合分流路由中的直连与未归属流量单列；缺少遥测的外部代理明确标“未知”。
  - **Ring 的 Peer、Gate 与 Relay 观测计数与 Mihomo 订阅用量严格分离**，绝不对同时经过两者的流量重复计费。
  - 支持可选双向异常流量风控（`metering.guardrails`，默认关闭 / `action: alert`），覆盖本地月预算、滚动窗口总流量/上行突增告警、单连接大流量审计及显式 opt-in Fail-Closed 熔断（`action: reject`，绝不回退 `DIRECT`）。
- **订阅有效性检查与防误报全灭检测**
  - **订阅更新健康**：检查链接 HTTP 状态、YAML 可解析且节点非空、到期倒计时与余量阈值。刷新失败时**强制沿用有效缓存**，并分别报告“订阅更新失败”与“缓存节点当前仍可用”。
  - **全节点失效（全灭）告警**：先排除**本机断网**与**单一探测目标故障**，再限速分批复测；清晰区分**路由全灭**、**出口池全灭**与**订阅全灭**。

### 4.4 分层诊断（`doctor`）
- **核心代理 `hoopa doctor`（证据分层）**：
  - **入口层**：路由可用性、本机监听归属与端口连通性、当前生效订阅快照与年龄、三信号健康状态、脱敏核心日志中近期 `DIRECT` 拨号失败域名聚合摘要，以及显式请求的探针出口 IP/地区。
  - **客户端层**：在有界观测窗口内将前台子进程的实时 TCP 连接关联到目标托管监听与代理记录；证据不足时明确显示“客户端路径未知”。
  - **防泄露自检**：使用可重复、非交互的挑战应答适配器，分别经目标路由与故意保留的关闭本地代理端口测试；若关闭端口下仍收到新响应，明确提示排查 `NO_PROXY`、环境变量覆盖或常驻进程复用。
- **Ring 分层诊断（`hoopa ring doctor`、`ping`、`netcheck`、`status`、`watch`、`history`、`logs`）**：
  - **L0–L6 + Relay 分层验证**：L0 插件信任/IPC/定时窗 → L1 控制面连通性（`Self.Online` + 健康证据）与密钥过期倒计时（`7d`/`3d`/`1d`）→ L2 Home DERP 与区域历史最小延迟 → L3 节点缓存 vs 显式 `--standalone` 宿主机底层 NAT/UDP/IPv6 画像 → L4 多样本 Disco/TSMP Peer 探测（区分冷启动预热样本 1–2 与稳定样本 3–5，标注探测诱发的路径变化）→ L5 授权 Peer 目标 TCP 校验 → L6 端到端 Ring 路由与桥接归因校验（对 `:22` 等任意端口默认执行零载荷 TCP 握手，返回 `application_outcome: "inconclusive_no_app_probe"`，归因无法证实则报告 `client_path_unknown`）→ 本地 Peer Relay 健康检查。
  - **六态路径判定与 15 条确定性根因规则**：将路径明确分为 `direct`、`peer_relay`、`derp`、`derp_likely`、`idle`、`unknown` 并附带时间戳、来源与置信度（绝不单凭 Home DERP 推断正在中继），结构化区分实测事实与带置信度的可能成因及建议命令。
  - **受安全态约束的诊断权限矩阵**：在 `stopped`、`lockdown`、定时窗外、`inbound-only`、`relay-only` 或 `inbound+relay` 状态下，诊断绝不冷启动 `hoopa-ring` 或发出主动出站探测，仅返回显式带时间戳的缓存或被动观测结果。旧版 `hoopa doctor --tailscale` 已退役并固定退出 3（`migration_required`）。
- 应用层 API 验证（例如跨路由对比 AI 服务商的模型列表与流式响应）不属于代理控制面职责，有需要时由外层脚本或上层工具直接调用 `hoopa run <route> -- <command>` 完成。

### 4.5 按需 `hoopa-ring` 伴生插件、安全管控与旧版迁移
- **按需分发、信任校验与私有 IPC**：
  - `hoopa-ring` 仅通过显式 `hoopa deps install|check|upgrade|prune hoopa-ring` 管理（只读命令绝不触发下载），启动前校验属主、非组/全局可写普通文件权限、目标 OS/架构与受信任发布 SHA-256 摘要。
  - 守护进程与插件间仅使用位于短路径 `0700` 运行目录（`<= 103` UTF-8 字节以兼容 macOS `sun_path`，零 TCP 回退）内的 `0600` 私有 UDS，经继承 FD 传递一次性引导密钥、双向 HMAC 与单调防重放序号、内核对端身份/PID 校验、独占 `state/ring/node/` 身份锁以及父进程死亡管道 + 短周期续租心跳，保证守护进程崩溃或卡死后插件在 `<= 15s` 内自主 Fail-Closed 退出。
- **三开关安全管控、持久化锁定与五级优先级**：
  - `outbound`、`inbound`、`relay` 均默认关闭（`stopped`、插件退出）；`hoopa ring login` 仅做身份认证（保持 `stopped` 与 `template_armed=false`），无参数 `hoopa ring up` 仅激活非零已提交模板（全零返回 `template_empty`、窗外返回 `outside_window`），所有非零手动覆盖（`--mode`、`--outbound/--inbound/--relay`、`enable`、`relay on`）均必须显式传入 `--for`（省略返回 `invalid_request`），并贯彻先撤权语义（立即阻断新入站/出站并在 `<= 2s` 内关闭受影响活跃流）。
  - `outbound.allowed_peers` 严格区分三态：省略/`null`（当前可见 Peer）、显式空数组 `[]`（全拒）、非空稳定 Peer ID 列表；别名（`outbound.aliases`）绝不扩大白名单或回退宿主机 DNS。
  - `inbound` Gate 限定字面回环 TCP 目标（`127.0.0.1:<p>` / `[::1]:<p>`）、强制有界 TTL（`1m..12h`，默认 `2h`）、三层 `WhoIs` 来源白名单交集（层内 OR、层间 AND，三层全省略或任一层显式空则全拒）、修订号 CAS 校验以及保留端口禁区（排除 Hoopa/Mihomo/插件/Relay 端口）。
  - v2 配置通过 `inbound.services` 增加具名声明。`hoopa ring apply` 按摘要与修订号提交符合条件的变更，不启动插件或授予访问。服务同意摘要采用 `DigestVersion: 2`（不含 `schedule.max_session`，而完整配置提交摘要仍包含该字段且旧版 v1 批准按 v1 摘要校验）。涉及受管路由的变更需整体应用。发布前统一按 Gate 策略核对当前声明、身份、来源过滤、保留端口、目标监听实例与批准记录。
  - 长期批准只允许连续签发有限授权，每轮受 `inbound.max_ttl`（`<= 12h`）、`schedule.max_session`（默认 `12h`，支持 `1m..72h`，并与提前 15 分钟内部轮换的 `<= 12h` 线缆切片解耦）、时间窗及密钥有效期限制。只有连续续期才能保留连接。显式暂停须持久化。重启后，`when-authorized` 仅可在同一监听实例通过核验且批准未变时恢复。即使地址相同，更换监听实例也需重新批准。回滚不得恢复已撤销的同意。
  - `relay` 要求显式 UDP 端口（`1024-65535`）与 `tailscale.com/cap/relay` Grant，遇到磁盘残留未授权 Relay 偏好直接阻塞启动，关闭时强制三证撤权（零会话、`RelayServerPort == nil` 回读、OS UDP 端口释放），并强制要求已证实的操作系统预睡眠三证撤权（无法证实则以 `relay_suspend_guard_unavailable` 拒绝启用）。
  - **五级生命周期优先级**：(1) 持久化 `lockdown` > (2) 手动停机 / 单能力停机掩码 / 会话到期 > (3) 当前定时窗静默自动停机抑制（`idle_timeout`）> (4) 有界临时覆盖（`--for`，受 `max_session` 约束且不改写 `ring.yaml`）> (5) 周期性 IANA 时区/夏令时定时窗（`schedule.windows`）。休眠/唤醒保护在 UTC、单调钟与包含休眠的连续时钟（Linux `CLOCK_BOOTTIME`、macOS `mach_continuous_time`）间执行 250ms 三分支故障分型策略，在 `hoopa ring status` 中暴露 `clock_diagnostics` 并在 IPC v2 握手协商 `"clock_policy_v2"`。自启动起无内核唤醒计数的非 Relay 已提交策略，可在确认旧插件退出、3×500ms 稳定采样及持久约束复核后执行有界 `1s/2s/4s` 自动恢复；临时手动会话与临时 Gate 绝不自动重建，Relay 严格保留休眠前三证撤权与人工重新授权。
- **v0.3 安全迁移互锁与彻底退役**：
  - `hoopa ring migrate --dry-run`（只读）与离线 `hoopa ring migrate --apply` 实施强制旧版 Serve 清理互锁，**严禁 `--force` 绕过**。
  - 从 v0.3 升级时，需先在过渡版 v0.3 运行 `hoopa gate close --all --seal-migration` 封存新开 Gate、关闭 Hoopa 拥有的 Serve 映射、复核清空并生成一次性 `cleanup_receipt`，停机（`hoopa daemon stop --with-core`）后再显式携带 `--coexistence-route ROUTE=auto|off` 与 `--magic-dns-suffix` 完成离线迁移。
  - 已退役的 `hoopa tailscale`、`hoopa gate` 与 `hoopa doctor --tailscale` 返回退出码 3（`migration_required`），旧版鉴权 HTTP 接口返回 `410 Gone`（`migration_required`）；绝不直接复制旧 `tailscaled.state`；历史 `gate` 事件通过 `hoopa events list --scope-kind gate` 只读保留。

### 4.6 事件总线与可扩展通知
- **可插拔通知体系**：
  - 按**路由、订阅、出口池、核心、`ring`、`ring_peer`**、事件类型与严重级别订阅事件（保留历史 `gate` 作用域只读查询与旧规则读取兼容）；
  - **异步投递与合并去重**：持续故障合并发送，附带受影响范围及建议的 `doctor` / `ring doctor` 排查命令，恢复正常后补发单次**恢复通知**；
  - **严格 Webhook 脱敏**：Ring 通知正文严格限制在固定脱敏字段白名单内（`schema,event_id,occurred_at,transition,severity,scope_kind,scope_alias,code,region,previous_path,path,rtt_ms,delta_ms,duration_ms,coverage,action`），在日志、落盘、投递与补发前彻底剥离密钥、认证 URL、令牌、原始端点/端口、私密标识、Tag 与本机路径；
  - **通知渠道**：终端/日志、**钉钉 Webhook**、通用 Webhook（适配飞书 / Slack / Telegram / 自建服务）及可选本机桌面通知；
  - **核心事件**：订阅更新失败、配置自动回滚、到期/余量预警、路由/出口池/订阅全灭、可选流量风控与 Fail-Closed 熔断通知，以及 10 类 `ring_*` 告警（`ring_control_disconnected`、`ring_peer_unreachable`、`ring_path_degraded`、`ring_path_flapping`、`ring_latency_high`、`ring_key_expiring`、`ring_observation_gap`、`ring_plugin_failed`、`ring_relay_unavailable`、`ring_gate_expiring`）。

### 4.7 Linux 与 macOS 首次使用、分发与迁移

- **双平台安装边界**：支持普通用户在 Linux（`amd64`、`arm64`）与 macOS（`arm64`、`amd64`）上零提权使用。仅在显式请求时校验并安装官方原生 Mihomo（`v1.19.36`，Linux `debug/elf` / macOS thin `debug/macho`）与按需匹配的 `hoopa-ring`。纯外部路由与纯 Ring 入站/Relay 场景可省略 Mihomo。
- **可观测性与用户控制**：分别呈现发布状态、监听归属（Linux `procfs`/`pidfd`；macOS 零 CGO `libproc`/`kqueue`）、依赖、认证与本机出站能力。初始化（`setup --dry-run`）与标量设置（`config set --dry-run`）支持预览；Linux 与 macOS 均支持前台 `hoopa daemon run`，Linux 另支持 opt-in `systemd --user`（Hoopa 绝不提权、不修改 `linger`，也不在 macOS 自动安装 LaunchAgent）。
- **恢复与受控重启**：激活失败自动回滚 LKG，另保留最多 10 份已验证快照用于 `rollback diff` / `rollback previous`。macOS 上普通核心拓扑变更采用已验证的受控重启 + LKG 回滚（同 PID 热重载延后），而 Ring 能力切换在双平台均经守护进程本地 TLS 桥接实现零重启。离线计量校验/备份/恢复完整保留熔断账本、缺口记录与 v1→v2 升级前备份。

参见[安装与迁移指南](LINUX-SSH.zh-CN.md)、[故障恢复指南](RECOVERY.zh-CN.md)以及 [v1.0 Ring 配置契约](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md)。

---

## 五、技术栈、目录蓝图与跨平台策略

### 技术栈决策：双模块 Go 1.27.4（`github.com/poryatlas/hoopa`）
- **为何选择 Go `1.27.4`**：按平台编译单个静态二进制、短命令冷启动耗时极低（~5–15ms，满足 Shell 与高频包装调用）、天生适合守护进程流式统计与并发探测、纯 Go SQLite（`modernc.org/sqlite`）免 CGO 交叉编译痛点、与 Mihomo 生态天然一致。
- **为何采用严格双模块隔离（`GOWORK=off`、禁用 `go.work`）**：既将 Mihomo 保持为外部官方原版，又把 `tailscale.com/tsnet` 与 `feature/relayserver` 严格封装于可选独立模块 `plugins/hoopa-ring/` 中，确保核心 `hoopa` 主程序零 `tailscale.com` 依赖（裁剪后体积增长 `<= 10%`），未安装插件时零额外内存与进程开销，安装后又能获得单身份 netstack 隔离、毫秒级撤权与深度诊断能力。
- **仓库与 Go 模块全小写约定**：统一使用全小写 `github.com/poryatlas/hoopa`，避免大写路径在 Go Module Proxy 转义及 macOS/Windows 大小写不敏感文件系统上的兼容性隐患。

### 目标仓库与 Go 目录结构蓝图（`v1.0`）
遵循 Go 官方模块组织规范，所有内部领域包均置于 `internal/` 下（Hoopa 对外只承诺 CLI、配置架构与本地 Control API 契约，不设顶层 `pkg/`）：

```text
hoopa/
├── cmd/hoopa/              # 极薄二进制主入口（CLI 与守护进程分发；零 Tailscale 依赖）
├── internal/
│   ├── buildinfo/          # 可复现版本、提交与工具链元数据
│   ├── cli/                # 子命令、--json 输出、pick/watch、env/run/doctor/ring 交互
│   ├── daemon/             # 用户级守护进程、/v1/* 与 /v2/ring/* Control API 及 Ring 协调器
│   ├── compiler/           # 分层配置编译、订阅命名空间隔离与 Ring 保护前缀
│   ├── core/               # 官方 Mihomo 进程管控、热重载/受控重启与快照回滚
│   ├── deps/               # 校验和核验的官方 Mihomo 与 hoopa-ring 依赖管理器
│   ├── envfmt/             # Shell 集成、参数片段与可扩展环境 Profile
│   ├── route/              # 三类路由领域模型
│   ├── sub/                # 多订阅缓存、解析与刷新日志
│   ├── policy/             # 持久化本地白/拒/黑名单、GFWList 与受控规则集
│   ├── readiness/          # 路由与出口池就绪度聚合
│   ├── ring/               # Ring v2 配置、定时窗、IPC 客户端、桥接、诊断与迁移互锁
│   ├── store/              # 原子配置/状态读写、文件锁与权限边界
│   ├── meter/              # 内核累计字节差值计量、SQLite v2 存储与配额估算
│   ├── health/             # 订阅/出口池健康与防误报全灭探测
│   ├── doctor/             # 分层诊断、TCP 路径归因与防泄露自检
│   ├── notify/             # 异步去重事件总线、脱敏白名单与钉钉/Webhook 通道
│   └── platform/           # Linux（pidfd/procfs）与 macOS（libproc/kqueue/APFS）适配层
├── plugins/hoopa-ring/     # 独立 Go 1.27.4 模块（GOWORK=off）：按需 tsnet + Peer Relay 插件
├── contracts/ring/v2/      # 跨模块共享 IPC 金标夹具
├── clients/                # 可选薄 API 前端（如 hoopa.nvim，按需补充）
├── docs/                   # PRD、ROADMAP、安装迁移与故障恢复文档
├── testdata/               # 脱敏的确定性离线测试夹具
└── go.mod
```

### 跨平台分级支持矩阵

**Linux（`amd64`、`arm64`）**与 **macOS（`darwin/arm64`、`darwin/amd64`）**均为 Hoopa `v1.0` 的一等目标平台（稳定支持仅针对在 Tier 3 完成真机验证的 OS/架构声明）。Windows 原生支持保持为[未来可选规划](ROADMAP.zh-CN.md#future--按需扩展)，暂未排期。

| 能力维度 | Linux（`amd64`、`arm64`）— `v1.0` | macOS（`arm64`、`amd64`）— `v1.0` | Windows（未来可选） |
| --- | --- | --- | --- |
| 核心路由、出口池、编译与回滚、CLI/API、SQLite v2 计量、`doctor`、告警 | 一等交付（`v0.1`–`v1.0`） | 一等交付（`v1.0`） | 未排期 |
| 按需 `hoopa-ring`（Peer TCP、Gate、Peer Relay、诊断、锁定） | 一等交付（`v1.0`） | 一等交付（`v1.0`，与 macOS Tailscale 桌面端共存） | 未排期 |
| 官方 Mihomo 校验与拓扑更新 | `debug/elf` + FD 启动 + 热重载/回滚 | Thin `debug/macho` + FD 启动 + 受控重启/LKG 回滚（Ring 切换零重启） | 未排期 |
| 进程启动语义（`run` / 标准流 / 取消 / 退出码） | `exec` 原地替换 | `exec` 原地替换 | 子进程启动 + 信号与退出码透传 |
| 配置、SQLite 与凭据目录权限 | XDG 目录（`0700`/`0600`） | macOS 用户目录 + APFS no-follow（`0700`/`0600`） | AppData + Windows ACL |
| 控制 API 与插件 IPC 通道 | 回环鉴权 HTTP + 短路径 `0600` UDS（`SO_PEERCRED`） | 回环鉴权 HTTP + 短路径 `0600` UDS（`LOCAL_PEERCRED` / `<= 103B`） | 回环鉴权 HTTP + 命名管道 |
| 监听归属、守护托管与休眠护栏 | `procfs` / `pidfd`，前台或可选 `systemd --user`，`CLOCK_BOOTTIME` | 零 CGO `libproc` / `kqueue`，前台 `hoopa daemon run`（不自动装 LaunchAgent），`mach_continuous_time` | Windows 服务 / 计划任务（分级） |

---

## 六、与周边工具链的职责边界

- **Hoopa**：代理核心生命周期、订阅源、本地分流策略、逻辑路由表、用量计量、健康告警、按需 `hoopa-ring` 私有 Tailnet Peer 出站 / 临时 Gate 与已批准服务 / 可选 Peer Relay 与通用客户端代理注入的**唯一数据源**。
- **薄前端（`hoopa.nvim`、TUI、Web）与外部编排器**：负责各自界面呈现、应用运行时、插件、技能与业务凭证；通过 `hoopa env resolve`、`hoopa run <route> [--target <profile>] -- <cmd>`、用户自定义的 `env.profiles` 或带鉴权的本地 Control API（`/v1/*` 与 `/v2/ring/*`）消费 Hoopa，无需重复维护端口映射、在 UI 层复制业务逻辑或接触私有插件 Socket。
