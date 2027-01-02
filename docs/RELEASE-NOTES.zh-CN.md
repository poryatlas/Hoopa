# Hoopa v1.0 发行说明 · 功能 006–008（尚未发布）

[English](RELEASE-NOTES.md) · 简体中文 · [README](../README.zh-CN.md) · [安装与迁移](LINUX-SSH.zh-CN.md) · [故障恢复](RECOVERY.zh-CN.md)

尚未发布的 **Hoopa v1.0** 分支中，`hoopa` 与 `hoopa-ring` 的配套版本均为 **0.2.3**。请用 `hoopa version --verbose --offline` 比较修订。核心配置架构（`config.yaml`、`routes.yaml`、`routing.yaml`、`pools.yaml`、`notify.yaml`）、策略编译器与现有 `/v1/*` 控制 API 保持 `v1` 兼容；Ring 声明式策略（`config/ring.yaml`）与 `/v2/ring/*` 控制 API 采用 `schema_version: v2`，SQLite 计量库在带校验备份的事务中由 schema `1` 升级至 `2`。

## Ring 入站与升级兼容性

临时 Gate 默认使用 TCP，最长 12 小时。临时 Gate 和明确批准的服务都可通过 HTTPS 访问单个回环目标。只有在授权仍有效时，服务才会续期有限授权。申请公开证书前必须确认绑定节点的完整域名。该名称会永久出现在公开的证书透明度记录中。访问范围仍限于 Tailnet。发布构建保留 ACME，裁剪 Tailscale Serve。

私有 IPC 协议 2 要求插件配套，并具备新增的 `bounded_heartbeat`、`https_gate`、`services` 与 `clock_policy_v2` 能力。协议不兼容时拒绝启动这组程序。按[离线配套恢复手册](RECOVERY.zh-CN.md#ring-配套程序离线升级与回退)在 0.2.2 与 0.2.3 之间切换。请保留已验证的旧 CLI 和插件。回退前先禁用服务，切勿恢复旧授权数据库。

## 运维侧核心变更

- **会话人机工学、72h 有界会话与无计数非 Relay 唤醒恢复（Feature 008）**：
  - `hoopa ring login` 仅做身份认证（保持 `stopped` 与 `template_armed=false`）；无参数 `hoopa ring up` 仅激活非零已提交模板（全零返回 `template_empty`、窗外返回 `outside_window`）；所有非零手动覆盖（`--mode`、`--outbound/--inbound/--relay`、`enable`、`relay on`）均必须显式传入 `--for`。
  - `schedule.max_session` 默认为 `12h`、支持 `1m..72h` 整秒配置，与提前 15 分钟轮换的 `<= 12h` 线缆切片解耦（`inbound.max_ttl` 严格保持 `<= 12h`），采用 `DigestVersion: 2` 服务同意摘要，并在 `hoopa ring status` 完整暴露 `hard_end`、`wire_end`、`rotate_at`、`stop_trigger_reason` 与 `clock_diagnostics`。
  - 插件 `ipc` 在 `gate` 与 `certificate` 统一执行无锁 `AdmissionState` 与 250ms 三分支故障分型时钟策略；自启动起无内核唤醒计数的非 Relay 已提交策略支持确认旧插件退出及稳定采样后的有界 `1s/2s/4s` 自动恢复，而临时会话与临时 Gate 绝不自动重建，Relay 严格保留休眠前三证撤权与人工重新授权。

- **可选按需 `hoopa-ring` 伴生插件（双模块隔离）**：核心主程序 `hoopa`（Go `1.27.4`、`-mod=vendor`）保持轻量化与**零 `tailscale.com` 依赖**，未启用 Ring 时 Mihomo `v1.19.36` 与外部代理工作流不受影响。可选私有 Tailnet 能力收敛在独立伴生插件 `hoopa-ring`（`plugins/hoopa-ring/`，以 13 个 `ts_omit_*` 发布裁剪标签链接 `tailscale.com@v1.106.8`），仅在用户显式运行 `hoopa deps install hoopa-ring` 时按需安装（严格校验和锁定，绝不回退到 `PATH` 上未校验的可执行文件），并可通过 `hoopa deps check hoopa-ring --strict` 校验。
- **统一 `hoopa ring` 命令树与动态路由**：通过 `config/ring.yaml`（`schema_version: v2`）与统一 `hoopa ring` 命令树（`apply`、`service`、`operation`、`up`、`down`、`mode`、`outbound`、`inbound`、`relay`、`login`、`logout`、`status`、`peers`、`ping`、`netcheck`、`doctor`、`watch`、`history`、`logs`、`open`、`list`、`extend`、`close`、`audit`、`lockdown`、`unlock`、`migrate`）管理全部私有 Tailnet 能力。支持在规则分流路由中通过 `ring: auto` + `ring_domains` / MagicDNS / 别名动态接入、交互选择 `ring` 目标，或声明 Fail-Closed 锁定路由（`target: ring`）。三个默认关闭的独立能力开关（`outbound`、`inbound`、`relay`）通过 `/v2/ring/*` 动态切换，**零 Mihomo 重载**且不中断普通代理连接。
- **有界入站 TCP Gate 与按需私有 Peer Relay**：通过 `hoopa ring open|list|extend|close|audit` 开放带明确 TTL、比较并交换（`CAS`）续期与三层 `WhoIs` Peer 授权（全局白名单、预设/临时白名单、单次开放白名单）的本机回环 TCP Gate。按需私有 Peer Relay（`hoopa ring relay on|status|off`，显式指定 `1024-65535` 内 UDP 端口）强制执行三方撤销证明（零活跃会话、`RelayServerPort == nil`、操作系统 UDP 端口释放核验）与休眠前阻滞守卫（无法证明原生休眠前阻滞器时以 `relay_suspend_guard_unavailable` 失败关闭）。
- **五级安全优先级、持久 `lockdown` 与休眠/唤醒保护**：能力状态严格遵循五级优先级：持久 `lockdown` > 手动停用 / 分能力停用掩码 / 会话到期 > 当前窗口空闲自动停用抑制（`schedule.idle_timeout`） > 有界临时覆盖（`--for <dur>`） > 周期 IANA 时区/夏令时日程窗口（`schedule.windows`）。`hoopa ring lockdown` 立即撤销全部能力、确认拆链与 Relay 释放、回收 `hoopa-ring` 进程，并持久化覆盖守护进程重启、`hoopa apply` 与日程窗口，直至显式执行 `hoopa ring unlock`（解除锁定后进入持久停用保护，不自动拉起 Ring）。双时钟休眠/唤醒保护在休眠跨过到期/窗口边界或时钟异常跳变时立即拒绝转发（`clock_untrusted`），且处于 `stopped` 状态的普通代理流量绝不触发意外自动唤醒。
- **L0–L6 + Relay 分层诊断、隔离计数与脱敏 `ring_*` 告警**：六态路径分类器（`direct`、`peer_relay`、`derp`、`derp_likely`、`idle`、`unknown`）与覆盖 L0–L6 + Relay 的 15 条根因规则（`hoopa ring doctor`、`ping`、`netcheck`、`watch`、`history`、`logs`）受 Ring 安全状态门控，在 `stopped`/`lockdown` 下绝不冷启动 `hoopa-ring` 或发出主动探测。Ring Peer、Gate 与 Relay 计数与 Mihomo 订阅流量严格隔离（零重复计费），按需开启的 `diagnostics.alerts` 通过 `config/notify.yaml` 投递防抖、字段白名单脱敏的 `ring_*` 告警。
- **Linux 与 macOS 双平台对等支持（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`）**：双平台全无特权运行（零 root、零宿主机 TUN/VPN 驱动），通过四目标 `scripts/package-release.sh` 统一产出 8 个归档包与 `SHA256SUMS`。macOS 采用前台 `hoopa daemon run`（不自动安装 LaunchAgent）、受控 Mihomo 重启 + 已验证 LKG 回滚及零重启 Ring 开关；Linux 继续提供按需 `systemd --user` 集成且不修改 `linger`。

## 破坏性变更与从 v0.3 升级

Hoopa v1.0 **正式退役** v0.3 外部 `tailscaled` 编排（`config/tailscale.yaml`）、宿主机 `tailscale serve`（含 HTTP/HTTPS/路径 Serve）、Tailnet Exit Node、子网路由（`accept_routes`）、公网 Funnel 以及额外的 Mihomo `type: tailscale` 出站，并强制启用清理互锁（零 `--force` 绕过）以防遗留隐蔽的旧 Serve 暴露：

- 已退役 CLI 命令（`hoopa tailscale ...`、`hoopa gate ...`、`hoopa doctor --tailscale`）默认失败关闭，返回**退出码 `3`（`migration_required`）**并给出安全的 `hoopa ring` 替代提示。
- 原有需认证的 Gate/Tailscale HTTP 接口返回 **HTTP `410 Gone`（`migration_required`）**。
- SQLite 事务升级 schema `1 -> 2` 后，历史 `gate` 事件仍可通过 `hoopa events list --scope-kind gate` 与 `GET /v1/events?scope_kind=gate` 只读查询（不再产生新的 `gate` 域写入）。

请按**四步安全升级路径**完成迁移（详见[安装与迁移](LINUX-SSH.zh-CN.md)与[故障恢复](RECOVERY.zh-CN.md)）：

1. **在 v0.3 过渡版上封存并关闭旧暴露**：使用包含退役前 `hoopa gate close --all --seal-migration` 命令的 v0.3 过渡版执行 `hoopa gate close --all --seal-migration`，封存新 Gate 开放、移除 Hoopa 管理的 Serve 映射、独立核验 Serve 干净并写入一次性 `cleanup_receipt`；随后关闭旧自启并执行 `hoopa daemon stop --with-core`。
2. **安装 v1.0 二进制**：保留旧二进制、私有配置与计量数据库备份。安装 v1.0 `hoopa`，运行 `hoopa deps install hoopa-ring` 安装伴生插件；若使用托管代理路由，核验官方 Mihomo `v1.19.36`（`hoopa deps check --scenario managed --strict`）。
3. **离线预览并应用迁移**：在确认新旧守护进程均已停止后，先运行 `hoopa ring migrate --dry-run` 再运行 `hoopa ring migrate --apply`（对每个检测到的旧宿主机共存路由传入 `--coexistence-route ROUTE=auto|off`，凡转换到 `auto` 必须提供 `--magic-dns-suffix <tailnet>.ts.net`，缺失时以 `ring_suffix_required` 退出码 `3` 阻断）。v1.0 绝不直接复制旧 `tailscaled.state`，而是在 `state/ring/node/` 创建全新持久节点身份。
4. **启动、发布并干净入网**：启动 v1.0 守护进程（`hoopa daemon run`，或 Linux 下 `hoopa service start`），执行 `hoopa apply`，再执行 `hoopa ring up` 请求 Ring 访问。若返回 `needs_login`，运行 `hoopa ring login`，在浏览器完成登录后确认 Tailnet。[Ring 首次登录](../README.zh-CN.md#ring-首次登录)

## 验证边界与正式发布前仍需验收

以下结果仅适用于 [006 基线](../specs/006-hoopa-ring-cross-platform/verification-status.md)。HTTPS、服务及配套迁移的独立验证请看 [007 验收记录](../specs/007-ring-https-services/evidence.md)。

- **已在 Linux `amd64` 实测通过**：Tier 1 双模块离线/隔离门禁与 SC-001 体积/冷启动/RSS 预算（除下文最小容器缺失 `zsh` 的子测试外）、Tier 2 隔离多进程集成（`--mode tier2` 与 `--mode tier2-ring`，官方 Mihomo `v1.19.36` + 回环实验室控制面）以及 Tier 3 `linux/amd64` 原生主机验证（`netns-lo-only`、`--mode tier3-linux`）。
- **正式发布 / 晋级 GA 前仍需完成（当前标记为 `unverified`）**：
  1. **Linux Tier 1 `zsh` 子测试**（`TestCompletionNative/zsh`、`TestUS3EnvAndRunNative/zsh/*`、`TestSessionProfiles/zsh`）：在安装有 `/bin/zsh` 的 Linux 主机或 CI Runner 上执行通过。
  2. **原生 `linux/arm64` 真机验收**：在真实 `linux/arm64` 硬件上运行 `scripts/offline-gate.sh`、`netns-lo-only` 下的 `--mode tier3-linux` 与原生归档安装验证（交叉编译绝不等同于原生执行）。
  3. **原生 macOS（`darwin/arm64`、`darwin/amd64`）真机验收与官方 Darwin Mihomo 校验和锁定**：核验官方 `mihomo-darwin-{arm64,amd64}-v1.19.36.gz` 的 SHA-256 摘要（`DARWIN_MIHOMO_*_SHA256`），在真实 Apple Silicon 与 Intel Mac 上运行 `scripts/offline-gate.sh`、`scripts/bench-footprint.sh` 与 `--mode tier3-darwin`（`loopback-control+socket-audit`），并在完成原生 macOS 休眠前阻滞器实测前保持 macOS Peer Relay 以 `relay_suspend_guard_unavailable` 失败关闭。
  4. **Tier 4 按需授权实网与真实 Tailnet 验收**（参见[验收清单](LINUX-SSH.zh-CN.md#停用旧方案前的验收)与 [v1.0 验证指南](../specs/006-hoopa-ring-cross-platform/quickstart.md)）：真实订阅、真实 Tailnet 入网/密钥到期/ACL Grant、真实 `direct -> DERP -> direct` 诊断切换、真实三节点私有 Peer Relay（`tailscale.com/cap/relay`）与完整清理，以及真实 Webhook 告警投递。

交叉编译、离线夹具与隔离回环实验室均无法替代原生 arm64/macOS 或 Tier 4 真实 Tailnet 验收。本待发行说明不代表已推送标签或正式发布 GA 版本。
