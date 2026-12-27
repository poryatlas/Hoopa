# Hoopa 顶层产品需求文档（PRD）

[English](PRD.md) · 简体中文 · [返回 README](../README.zh-CN.md) · [产品路线图](ROADMAP.zh-CN.md)

---

## 一、产品定位与形态

**Hoopa** 是一款干净、通用的开源**开发者 SSH 原生多出口代理控制面**。它以单个 Go 可执行文件交付，用来替代零散脆弱的单端口代理脚本，同时补足桌面 GUI 代理客户端（如 Clash Verge Rev）在无头 Linux SSH 开发机与并发多出口场景下的能力空白。

多终端并行、自动化脚本、容器以及多 AI Agent 并发多出口都是 Hoopa 的一等使用场景；但 Hoopa 本身严格聚焦于**网络与代理控制面**，不耦合任何特定应用、AI 接口协议或私人工具链。

### 产品形态
- **控制面单二进制**：按平台发布单个 **Go** 可执行文件，统一提供三部分能力：
  1. **独立完整的 CLI**：极低启动延迟，脱离任何图形/全屏前端即可顺手完成日常全部操作——终端代理开关、脚本自动化（`--json`）、不接管全屏的单步节点选择器（`pick`）、便于复制的实时表格查看（`watch`）以及分层诊断（`doctor`）。
  2. **用户级守护进程**：独占配置编译与原子发布、运行态回滚、官方 Mihomo 生命周期管理、流量计量、订阅/节点健康探测、异步通知投递以及可选的用户态 Tailscale 临时入口租约托管。
  3. **带鉴权的本地 Control API**：CLI、外部自动化与所有可选交互前端共享的唯一本地控制契约。
- **官方数据面分离**：Hoopa **绝不魔改、补丁或内嵌重型转发内核**，而是编排官方未修改的外部数据面：
  - **官方原生 Mihomo**（独立安装、独立升级）：承担多订阅路由、本地分流策略与可选的原生 `type: tailscale` 出站；
  - **已有外部代理**（如本地或内网 HTTP/SOCKS 代理）；
  - **官方原生 `tailscaled`**（支持宿主机 `--operator` 复用及非 root 用户态 `--tun=userspace-networking`）：承担可选的单身份出站与按需限时 Tailnet 入站。
- **可插拔的可选前端**：
  - 核心体验不依赖全屏 UI，独立 CLI 始终保持克制、稳定、支持终端选区复制；
  - 薄交互前端（如 Neovim 控制插件 `hoopa-ring.nvim`、轻量独立 Go TUI 或轻量 Web 控制台）均按需复用同一套本地 Control API 接入，绝不在 UI 层复制业务逻辑。

---

## 二、核心设计目标与明确边界

### 顶层目标
1. **SSH 下的 Clash Verge 级顺手体验**：非破坏性的分层配置增强（更新订阅绝不丢本地规则）、快捷选节点、可取消测速，以及清晰的路由、连接与流量视图。
2. **真正的多出口并发**：多个终端、脚本或编排会话可以同时走不同出口；路由 A 切换节点或刷新订阅时，路由 B 上正在进行的长连接不受影响。
3. **默认 Fail-Closed 且可验证**：锁定出口的目标节点消失或失效时必须明确报错，绝不静默回退到 `DIRECT` 或其他地区；排障时清晰标注每一层实际拿到的证据。
4. **断订不盲、全灭先知**：即使订阅链接失效导致远端用量不可见，也能通过精准的本地累计增量推算余量，并在订阅临期、更新失败或节点全灭时主动告警，而不是等到所有节点超时才被动发现。
5. **用户态 Tailscale 出入站能力**：让无头 SSH 开发机免 root 访问 Tailnet / Exit Node，并可按需开启限时、自动回收的用户态 Tailnet 本地服务入口，避免把网络隧道挂在无关业务工具里或干扰系统级 `tailscaled`。
6. **平滑共存与无损迁移**：支持使用独立端口与既有代理环境并行运行，并支持导入现有原生 Mihomo 配置实现平滑切换。

### 明确不做（Non-Goals）
- **不魔改或自研转发内核**——代理与隧道转发留在官方 Mihomo、外部代理与官方用户态 `tailscaled`。
- **不做重型桌面 GUI**——不采用 Electron / Tauri 桌面外壳。
- **不绑定特定工具、不内置 AI 应用层协议、不接管应用凭证**——不硬编码私人或特定厂商的客户端 profile，不实现 LLM API 客户端或跨路由模型 `diff`，不接管任何 Agent 运行时、技能、Prompt 或账号凭证。
- **不做跨出口静默回退**——宁可显式失败，绝不静默漂移出口 IP 或地区。
- **不做应用层护栏或重复造系统定时排程**——空闲 Agent 识别与阻断归上层编排器；定时启停交给系统原生调度器（`systemd timer` / `cron` / `launchd`）。
- **临时验证原型不纳入正式产品**——探索性验证脚本仅作本地临时产物，不进入正式 ROADMAP、发布包或主干提交。

---

## 三、核心抽象：逻辑路由与可选临时入口

### 逻辑路由（`Routes` — 出站）
所有消费端（终端会话、包装命令、容器、控制前端、诊断命令）统一通过**逻辑路由名**选路，屏蔽底层端口、订阅节点名变更与内核拓扑。

由于 Mihomo 的 listener 直绑 `proxy:` 会跳过普通分流规则，Hoopa 在顶层模型中明确区分**三类路由语义**：

| 路由类型 | 示意示例 | 行为与语义保障 |
| --- | --- | --- |
| **外部代理路由** | `domestic` → `http://127.0.0.1:10802` | 纳管已有外部代理；负责路由映射、客户端环境变量注入与基础连通/出口探测，不接管其上游进程。 |
| **规则分流路由** | `overseas` → Mihomo `10808` | 支持 `custom`（本地白名单直连、本地 `reject` 拒绝、黑名单走代理组及含保守域级 `@@` 直连例外的可选 GFWList）、`hybrid`（本地白/拒/黑名单优先于清洗后的订阅内联规则）、`subscription` 以及有序多目标 `rules` 模式（按规则分发至 `DIRECT`、`REJECT`、`PROXY` 或无端口命名出口池，严禁指向独立 `pinned` 路由），覆盖日常单端口分流场景。 |
| **锁定出口路由** | `overseas-us`、`sub-backup` → 独立 Mihomo `listener` | 该端口所有非回环流量强制走绑定的订阅/节点组或独立内联跨订阅主备 `tiers:`；严格 **Fail-Closed**——若订阅更新导致绑定组为空或触发可选熔断，编译阶段直接阻断或显式绑定到 `REJECT`。 |

无端口**命名出口池（Named Outbound Pools，`config/pools.yaml`）**作为内部策略组补充逻辑路由（支持叶子池或最大 3 层有界无环组合池 DAG，支持 `select`、`url-test` 与 `fallback`），供多目标 `rule-routed` 分流策略引用，不占用额外本地端口，也不与 `pinned` 专口共享选择器。

### 按需用户态 / 宿主机 Tailscale 入口（`Gates` — 入站）
与逻辑路由对称、严格可选的**限时入站访问抽象**，用于将无头开发机上的本地回环服务临时安全地暴露给自己的 Tailnet 设备：
- 由 Hoopa 用户级守护进程编排官方未修改的 `tailscaled` 与 `tailscale serve`，支持 `mode: userspace`（独立 `0700` 状态目录与私有 Unix Socket，可与出站共享单身份）及 `mode: host`（通过 `--operator` 在宿主机 `tailscaled` 上进行非破坏式逐映射管理）。
- 采用**单入口节点、多端口/路径转发**模型，仅允许通过私有 Tailnet 访问本机回环地址（`127.0.0.1` / `[::1]`）或 Hoopa 逻辑路由。Hoopa 始终禁止启用公网 Funnel，也不支持 Funnel，并拒绝宿主机上已启用 Funnel 的端口。
- Gate 租约必须设置 TTL。守护进程正常关闭时（`hoopa daemon stop`、`SIGTERM` 或 `SIGINT`）立即撤销全部 Gate 映射。若进程因 `SIGKILL` 等原因异常退出，重启时立即清理已到期的租约，并恢复未到期租约的 TTL 计时。在用户态出站与 Gate 共用节点时，关闭最后一个 Gate 会重置 Serve，并保留受管 `tailscaled` 继续处理出站流量。

---

## 四、核心功能范畴

### 4.1 多源分层配置编译与内核管控
- **多订阅并存**：离线缓存并校验多份订阅，通过订阅级命名空间隔离节点名，导入时安全跳过内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`）并清洗解析支持的订阅内联 `rules:`，编译进同一份官方 Mihomo 运行配置，使不同路由可同时使用不同订阅。
- **四层配置编译管线**（借鉴 Clash Verge Rev 分层增强）：
  1. 原始订阅缓存 + 外部代理声明 + 可选的本地 Tailscale 出站声明；
  2. 本地分流策略（白名单直连、拒绝规则、黑名单代理、支持保守域级 `@@` 直连例外的可选 GFWList、由控制面受控拉取清洗的内联文本/YAML 或本地固化 `.mrs` `type: file` 开源规则集，以及有序多目标 `rules:`），跨订阅刷新持久保留并支持 `policy test` 纯离线模拟；
  3. 命名出口池（无端口叶子池与有界无环组合池）与逻辑路由定义（支持 `custom`/`hybrid`/`subscription`/`rules` 规则模式的规则分流端口、支持独立内联主备 `tiers:` 的锁定出口 Fail-Closed listeners，以及支持手动覆盖与 `auto` 切回的路由/池级 `select`/`url-test`/`fallback` 故障转移策略）；
  4. 本机运行参数（监听地址、控制 API、DNS、支持可选定时刷新的 GeoData 路径）+ 可选校验级覆盖出口。
- **安全发布与运行态回滚**：所有配置变更先经 `mihomo -t` 及语义检查（空组/缺必需目标拦截），由守护进程独占原子发布；激活失败自动回滚到上一份运行验证通过的快照。
- **内核日常管控**：官方 Mihomo 启停、重启、热重载、日志查看、GeoData 检查与下载、节点组切换（含 `best` 最快节点一键切换与 `select <route> auto`）、可取消测速以及活跃连接查看与断开。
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
Hoopa 严格将**「套餐用量」「订阅更新状态」「节点实际可用性」**三件事分开呈现，避免混为一谈：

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
- **保证本地计量准确性的架构要求**
  - **绝不只靠低频轮询 `/connections` 活跃列表**（会遗漏大量短连接）。
  - 总量以**内核累计字节计数差值**持久化至 SQLite 为准，跨核心重启自动分段，采集中断产生的盲区显式标记；实时速率积分仅作辅助估算。
  - 在遥测可用范围内按入口路由（`by-route`）、出口策略组/池（`by-pool`）、订阅、应用/进程、域名和节点聚合；混合分流路由中的直连与未归属流量单列；缺少遥测的外部代理明确标“未知”。
  - 支持可选双向异常流量风控（`metering.guardrails`，默认关闭 / `action: alert`），覆盖本地月预算、滚动窗口总流量/上行突增告警、单连接大流量审计及显式 opt-in Fail-Closed 熔断（`action: reject`，绝不回退 `DIRECT`）。
- **订阅有效性检查与防误报全灭检测**
  - **订阅更新健康**：检查链接 HTTP 状态、YAML 可解析且节点非空、到期倒计时与余量阈值。刷新失败时**强制沿用有效缓存**，并分别报告“订阅更新失败”与“缓存节点当前仍可用”。
  - **全节点失效（全灭）告警**：先排除**本机断网**与**单一探测目标故障**，再限速分批复测；清晰区分**路由全灭**、**出口池全灭**与**订阅全灭**。

### 4.4 分层诊断（`doctor`）
- **证据分层的 `doctor`**：
  - **入口层**：路由可用性、本机监听归属与端口连通性、当前生效订阅快照与年龄、三信号健康状态、脱敏核心日志中近期 `DIRECT` 拨号失败域名聚合摘要，以及显式请求的探针出口 IP/地区。
  - **客户端层**：在有界观测窗口内将前台子进程的实时 TCP 连接关联到目标托管监听与代理记录；证据不足时明确显示“客户端路径未知”。
  - **防泄露自检**：使用可重复、非交互的挑战应答适配器，分别经目标路由与故意保留的关闭本地代理端口测试；若关闭端口下仍收到新响应，明确提示排查 `NO_PROXY`、环境变量覆盖或常驻进程复用。
- 应用层 API 验证（例如跨路由对比 AI 服务商的模型列表与流式响应）不属于代理控制面职责，有需要时由外层脚本或上层工具直接调用 `hoopa run <route> -- <command>` 完成。

### 4.5 统一用户态与宿主机 Tailscale 出入站管理
- **统一单身份模型（`config/tailscale.yaml`，默认关闭）**：
  - **`mode: host`**：复用宿主机已运行的系统级 `tailscaled`，通过 `DIRECT` 共存规则（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net`）保障直连，并在 `--operator` 授权下以非破坏式逐映射方式管理 `tailscale serve`（绝不执行 `serve reset` 或停止宿主机 `tailscaled`）。
  - **`mode: userspace`**：在独立 `0700` 状态目录与私有 Unix Socket 下编排单一免 root 官方 `tailscaled --tun=userspace-networking`（与系统 `/var/run/tailscale` 零冲突），可由同一节点同时提供限时 Gate 与经 Hoopa 回环 SOCKS5 守卫提供可选 Mihomo 出站（`hoopa-ts-default`）。守卫要求节点已运行且配置的出口在线，仅 Tailnet 模式只允许访问已知 Tailnet 地址、已知对等节点名称和已接受的非默认子网路由。停止 Hoopa 守护进程时 Fail-Closed 回收全部 Gate 并停止受管 `userspace` `tailscaled`。
  - **`extra_mihomo_outbounds`（可选）**：将次级 Tailnet / 自建 Headscale 编译为官方 Mihomo 原生 `type: tailscale` 代理（`hoopa-ts-<name>`），使用只读 `mihomo-home` 之外的独立 `0700` `state-dir`（经受控 `SAFE_PATHS` 授权）、在 `mihomo -t` 校验阶段替换为临时 `TmpDir` 沙箱目录，并支持无端口内部 `ts://` MagicDNS（`enhanced-mode: redir-host`）。不受信任的外部订阅绝不允许控制本机 Tailscale 状态目录。
- **按需单入口多端口 Gate 与 NAT/DERP 稳定化**：
  - 通过私有 Tailnet 的 `tailscale serve` 在单一节点上按端口和路径暴露本机回环 HTTP/TCP 目标（`127.0.0.1:<port>` / `[::1]:<port>`）或已发布的 Hoopa 路由（`--proto tcp`，暴露端口可配）。Hoopa 始终禁止启用公网 Funnel，也不支持 Funnel，并拒绝宿主机上已启用 Funnel 的端口。禁止静态目录托管及使用 Hoopa 保留端口。
  - 管理有界 TTL 租约（`open` / `list` / `extend` / `close` / `login` / `logout` / `logs`），并在租约到期、暴露路由下线、端口变更、熔断或守护进程正常关闭时撤销映射。异常退出后，守护进程重启时通过 `pidfd` 验证受管进程身份，立即清理到期租约，并恢复未到期租约的 TTL 计时。用户态出站与 Gate 共用节点时，关闭最后一个 Gate 会重置 Serve，`tailscaled` 会继续处理出站流量。租约生命周期还包括临时节点清理（`--state=mem:` + `logout`）、凭证严格脱敏（`auth-key` 绝不入日志）及 `scope_kind: gate` 事件告警接入。
  - 启动子进程默认严格剥离终端代理环境变量（`control_proxy.mode: direct`），防止破坏 UDP 打洞；支持固定 `--udp-port` 与显式防回环的 `control_proxy.mode: route`（仅代理控制面 HTTPS 与 TCP DERP 中继，不代理 UDP WireGuard 报文），并在 `gate status` 与 `doctor --tailscale` 中提供 `direct` vs `DERP` / `netcheck` 结构化诊断。

### 4.6 事件总线与可扩展通知
- **可插拔通知体系**：
  - 按**路由/订阅、事件类型、严重级别**订阅事件；
  - **异步投递与合并去重**：持续故障合并发送，通知内容附带受影响范围及建议的 `doctor` 排查入口，恢复正常后再补发一次**恢复通知**；
  - **通知渠道**：终端/日志、**钉钉 Webhook**、通用 Webhook（适配飞书 / Slack / Telegram / 自建服务）及可选本机桌面通知；
  - **核心事件**：订阅更新失败、配置自动回滚、到期/余量预警、路由/出口池/订阅全灭、可选流量风控与 Fail-Closed 熔断通知（本地月预算、滚动突增、大连接审计、熔断触发/重置/到期）以及 Tailscale Gate 生命周期通知（开启 / 临近到期 / 关闭）。

---

## 五、技术栈、目录蓝图与跨平台策略

### 技术栈决策：Go（`github.com/poryatlas/hoopa`）
- **选择 Go 的核心理由**：按平台编译单个静态二进制；短命令启动耗时极低（~5–15ms，满足 Shell 与高频包装调用）；天生适合常驻守护进程、流式统计采集与并发探测；纯 Go SQLite（`modernc.org/sqlite`）免 CGO 交叉编译痛点；与 Mihomo（Go）生态一致；未来若增补轻量 Web UI 可通过 `go:embed` 零额外依赖打包。
- **为何编排官方外部二进制而不内嵌内核**：将 Mihomo 与 `tailscaled` 保持为独立官方二进制，既让 `hoopa` 保持轻量与毫秒级启动，避免引入庞大的依赖树（如内嵌 `tailscale.com/tsnet`），又允许用户第一时间获取上游安全补丁。
- **仓库与 Go 模块全小写约定**：统一使用全小写 `github.com/poryatlas/hoopa`，避免大写路径在 Go Module Proxy 转义及 macOS/Windows 大小写不敏感文件系统上的兼容性隐患。

### 目标仓库与 Go 目录结构蓝图（`v0.1+`）
遵循 Go 官方模块组织规范，所有内部领域包均置于 `internal/` 下（Hoopa 对外只承诺 CLI 与本地 Control API 契约，不设顶层 `pkg/`，便于内部自由演进）：

```text
hoopa/
├── cmd/hoopa/          # 极薄二进制主入口（CLI 与守护进程分发）
├── internal/
│   ├── cli/            # 子命令、--json 输出、pick/watch、env/run/doctor 交互
│   ├── daemon/         # 用户级守护进程与带鉴权本地 Control API 服务端
│   ├── compiler/       # 四层配置编译、订阅命名空间隔离与校验
│   ├── core/           # 官方 Mihomo 进程管控、热重载与快照回滚
│   ├── envfmt/         # Shell 集成、参数片段与可扩展环境 Profile
│   ├── route/          # 三类路由领域模型
│   ├── sub/            # 多订阅缓存、解析与刷新日志
│   ├── policy/         # 持久化本地白名单、黑名单与 GFWList 策略
│   ├── store/          # 原子配置/状态读写、文件锁与权限边界
│   ├── meter/          # 内核累计字节差值计量、SQLite 存储与配额估算
│   ├── health/         # 订阅健康与防误报全灭探测
│   ├── doctor/         # 分层诊断、TCP 路径归因与防泄露自检
│   ├── notify/         # 异步去重事件总线与钉钉/Webhook 通道
│   ├── tailscale/      # 官方用户态/宿主机 tailscaled 与 Tailscale 出入站管控
│   └── platform/       # 平台相关的进程、路径、权限与套接字适配层
├── clients/            # 可选薄 API 前端（如 Neovim 插件，按需补充）
├── docs/               # PRD、ROADMAP 与架构文档
├── testdata/           # 脱敏的确定性离线测试夹具
└── go.mod
```

### 跨平台分级支持矩阵

从当前版本到 `v1.0`，Hoopa 以 Linux SSH 为唯一验收平台。macOS 和 Windows 原生支持列为[未来可选规划](ROADMAP.zh-CN.md#future--按需扩展)，暂未排期。表中后两列说明未来移植时的设计要求。

| 能力维度 | Linux（SSH 优先） | macOS（可选） | Windows（可选） |
| --- | --- | --- | --- |
| 路由模型、配置编译与回滚、CLI/API、计量、诊断、通知 | 首批交付（`v0.1`–`v0.3`） | 待评估 | 待评估 |
| 用户态 Tailscale 出站与限时 Gate | 首批交付（`v0.3`） | 待评估 | 待评估 |
| 进程启动语义（`run` / 标准流 / 取消 / 退出码） | `exec` 原地替换 | `exec` 原地替换 | 子进程启动 + 信号与退出码透传 |
| 配置与凭据目录权限 | XDG 目录（`0700`/`0600`） | macOS 用户目录（`0700`/`0600`） | AppData + Windows ACL |
| 控制 API 通道 | 带鉴权回环 HTTP + Unix Socket | 带鉴权回环 HTTP + Unix Socket | 带鉴权回环 HTTP + 命名管道 |
| 系统自启与进程归因 | systemd 用户服务 + `/proc` | launchd（分级） | Windows 服务 / 计划任务（分级） |

---

## 六、与周边工具链的职责边界

- **Hoopa**：代理核心生命周期、订阅源、本地分流策略、逻辑路由表、用量计量、健康告警、用户态 Tailscale 出入站与通用客户端代理注入的**唯一数据源**。
- **外部启动器、编排器与环境管理器**：负责各自的应用运行时、插件、技能与业务凭证；通过 `hoopa env resolve`、`hoopa run <route> [--target <profile>] -- <cmd>`、用户自定义的 `env.profiles` 或带鉴权的本地 Control API 消费 Hoopa，无需重复维护端口映射或自行承载网络隧道生命周期。
