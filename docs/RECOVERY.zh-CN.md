# Linux SSH 与 macOS 故障恢复

[English](RECOVERY.md) · 简体中文 · [返回 README](../README.zh-CN.md) · [安装与迁移](LINUX-SSH.zh-CN.md)

全程使用同一 Unix 账号和 Hoopa 工作目录。平时传入 `--home` 或 `HOOPA_HOME` 时，恢复过程中保持完全一致的路径。保留独立的 SSH 会话（Linux）和原代理方案，直到受影响的路由恢复可用。

| 现象 | 优先处置 |
| --- | --- |
| 需要立即切断 Ring 或撤销活跃 Gate/Relay | 优先执行 `hoopa ring lockdown`，再检查 `hoopa ring status --json` 与 `hoopa ring audit --json`。 |
| 休眠唤醒或时钟跳变后 Ring 拒绝转发（`clock_untrusted`） | 核对系统时钟同步，查看 `hoopa ring status --json`，随后显式重新授权。 |
| 撤权或关闭能力返回 `revocation_unconfirmed` | 确认强制回收插件已退出且无残留监听/UDP 绑定后再继续。 |
| Ring 启动因磁盘残留未授权 Relay 偏好被阻塞 | 清理脏 Relay 偏好并重新入网，切勿手工篡改底层状态文件。 |
| `hoopa ring migrate --apply` 中断或受阻 | 保持新旧守护进程停机，用 `hoopa ring migrate --dry-run --json` 排查后安全恢复。 |
| 守护进程启动报数据库或 schema 错误 | 保持停机并执行 `hoopa telemetry check --json`（留意 SQLite v1→v2 兼容边界）。 |
| 守护进程正常但代理不可用或发布端口错误 | 对照 `hoopa core status`、`hoopa deps check` 与 `hoopa rollback list`（留意 macOS 受控重启）。 |
| 收不到告警 | 检查 `hoopa notify channels` 并预览 `hoopa notify replay --dry-run --json`。 |

守护进程离线时，先用只读本地命令排查（绝不启动 `hoopa-ring` 或发起网络探测）：

```sh
hoopa status --offline
hoopa deps check --offline
hoopa deps check hoopa-ring --offline
hoopa ring status --offline --json
hoopa breaker list --offline
```

离线查询会将无法实时验证的字段（如实时 `effective` 能力、`lockdown`、活跃 Gate 数）如实报为 `null`/`unknown`，绝不伪造“已停机”或“未锁定”。守护进程在线时，使用 `hoopa status --require-ready --route <name>` 与 `hoopa ring status --require-ready --json`（退出码 `6` 表示本地前提缺失或未验证）。

## Ring 配套程序离线升级与回退

本流程适用于在同一工作目录内从 **0.2.2 升到 0.2.3** 以及随后回退。首次安装时先验证 0.2.3 发行介质，再执行 `hoopa deps install hoopa-ring --file "$RING_ARCHIVE"` 和 `hoopa deps check hoopa-ring --offline --strict`。原有 `ring migrate` 命令处理的是已退役的外部 Gate 配置。

1. 保留独立管理通道，停止自动重启。用 `hoopa version --verbose --offline` 记录两个版本和修订，保留可信发行归档。用独立可信渠道提供的校验值逐个验证归档。将 `OLD_SHA` 设为从已验证介质中**解出的 0.2.2 主程序 hoopa** 的小写 SHA-256。不能从已安装收据或未经验证的本机程序推定信任。
2. 将 `CLI` 设为当前用户拥有的、名称为 `hoopa` 的已安装普通文件绝对路径。另备可信 0.2.3 主程序作为 `NEW`，将同平台的 0.2.3 本地插件归档设为 `RING_ARCHIVE`。使用无软链接、无硬链接的规范路径。CLI 权限须为 0700 或 0755，替换后的权限为 0700。文件和父目录均不得允许其他用户写入。该 CLI 应专用于一个工作目录。
3. 回退前执行 `hoopa ring service list`，对每个已批准服务先执行 `hoopa ring service pause NAME`，再执行 `hoopa ring service disable NAME`。用 `hoopa ring operation cancel ID` 取消准备中的任务。确认没有在途请求、握手、连接或监听。两种切换前都要关闭剩余 Gate，执行 `hoopa ring down`，检查状态和审计，再停稳 daemon 和插件。撤销未确认时先排除故障。离线状态不能证明进程已经停止。
4. 只运行所需方向的命令。全程使用相同账号和工作目录参数或环境变量。命令会替换已安装的 CLI 并选中配套插件，不会启动任何守护进程。

首次或再次升级时，保留可信旧版安装。

```sh
"$CLI" deps check hoopa-ring --offline --strict
"$NEW" deps migrate hoopa-ring --to 0.2.3 --cli "$CLI" \
  --old-cli-sha256 "$OLD_SHA" --file "$RING_ARCHIVE" --json
"$CLI" deps check hoopa-ring --offline --strict
```

回退时，先完成上面的停机检查，再使用同一份单独保留的 0.2.3 主程序。

```sh
"$NEW" deps migrate hoopa-ring --to 0.2.2 --cli "$CLI" \
  --old-cli-sha256 "$OLD_SHA" --json
"$CLI" deps check hoopa-ring --offline --strict
```

工具会保留两个插件版本目录，在 `state/deps/hoopa-ring/` 下私密保存旧版主程序、原选择记录、兼容的 Ring 声明和迁移进度。回退会恢复升级前的 `config/ring.yaml`，原来无此文件则恢复为不存在。重新应用后续配置改动前请先审查。不会从备份还原节点私钥、登录身份、授权或安全记录。已初始化的 Ring 回退后保持持久锁定。手动解锁前请复核最新停止、身份、注销和隔离状态。重新升级仍保留服务禁用记录。已经公示的证书透明度记录无法撤回。

**遇到中断**时保持停机，使用相同输入重新执行中断的迁移命令。已有可信恢复点时，也可用回退命令将中断的升级恢复为 0.2.2。在 `.ring-pair-migration` 硬链接启动屏障建立后，任何**新启动**的 0.2.2 与 0.2.3 daemon 均会因 `.daemon.lock` 链接数不为 1 被拒绝启动；0.2.3 还在取得 `flock` 后再次复验单链接。由于已发布的旧版 0.2.2 二进制本身不会在 `flock` 后重复检查链接数，若旧 0.2.2 daemon 在迁移开始**之前**已提前打开 `.daemon.lock` 并在迁移中途崩溃后继续执行，不能依赖旧二进制自我阻断——操作者**必须先确认旧守护进程已完全停止且不并发拉起**，再执行 `hoopa deps migrate hoopa-ring`。切勿手动修改锁、日志、选择记录或收据。证据缺失或不一致时应保持停机，取得可信恢复介质并排查原因。只有出现 `phase=reverified` 且离线严格检查成功，才手动重启。

## 紧急锁定 `hoopa ring lockdown` 与安全解锁 `unlock`

一旦怀疑存在非预期的 Tailnet 暴露、异常 Gate 活动或越权 Peer 访问，立即执行持久化锁定：

```sh
hoopa ring lockdown --json
hoopa ring status --json
hoopa ring audit --json
```

`hoopa ring lockdown` 会立即封堵新请求、撤回全部三项能力（`outbound`、`inbound`、`relay`）、在 `<= 2s` 内断开活跃出站流与 Gate 连接、验证 Relay 三证释放（零会话、`RelayServerPort == nil` 回读、OS 级 UDP 释放）、回收 `hoopa-ring` 进程，并将锁定状态持久化写入 `state/ring/`。持久化锁定优先于守护进程重启、`hoopa apply`、`hoopa rollback` 以及一切定时窗。

- **若锁定返回 `lockdown_not_durable`（退出码 `1`）**：Ring 仍已立即停机断流，但持久化锁写入失败（常见原因为磁盘满或 `state/ring/` 权限异常）。请先修复存储或 `0700`/`0600` 权限，再重新运行 `hoopa ring lockdown`，确保重启后锁定依然生效。
- **安全解锁**：确认 `hoopa ring audit --json` 正常并排除根因后再执行 `hoopa ring unlock`。`unlock` 会先落盘持久化停机保护，再解除锁定，**不会自动启动 `hoopa-ring`**；Ring 将保持 `stopped`，直到显式执行 `hoopa ring up ...` 或进入下一个有效定时窗。

## 处理 `clock_untrusted` 与休眠/唤醒保护

Hoopa 通过三时钟机制（Linux `CLOCK_BOOTTIME` / macOS `mach_continuous_time` 对照单调时钟与 UTC 墙钟）执行 250ms 三分支休眠差策略（`sleep_gap = dBoot - dMono`：`>= 250ms` 触发强制休眠隔离，`<= -10ms` 判为负向休眠差矛盾，`< 250ms` 的正向调度抖动不永久熔断 tracker）与墙钟偏移/回拨隔离（`utc_skew = dUTC - dBoot`：`|utc_skew| > 2s` 即 `ClockTolerance = 2s` 触发墙钟偏移隔离——该容差仅用于异常分类，绝非截止时间宽限——且任何 `dUTC < 0` 反向回拨立即隔离），同时所有截止时间继续独立校验三时钟。已过期 Gate 与临时手动会话绝不自动重建。

1. 核对系统时钟同步状态（Linux 用 `timedatectl status`，macOS 用 `sntp` 或系统时钟设置）。
2. 检查守护进程与 Ring 状态：
   ```sh
   hoopa ring status --json
   hoopa ring list --json
   hoopa ring audit --json
   ```
3. 在 `hoopa ring status --json` 中检查 `clock_diagnostics`（`clock_fault_kind`、`recovery_state`、`recovery_blocker`、`boot_minus_mono_ms`、`utc_minus_boot_ms`、`utc_delta_ms`、`kernel_wake_counter`、`kernel_wake_known`）以及 `phase`、`stop_reason` / `stop_trigger_reason`，并核实已过期 Gate 保持关闭：
   - 若 `clock_diagnostics.recovery_state` 为 `terminal_restart_required`（例如发生 `dUTC < 0` 时钟回拨、墙钟偏移 `|utc_skew| > 2s`〔`ClockTolerance = 2s`〕、负向休眠差 `<= -10ms`、曾观测到内核唤醒计数后又消失或回退触发 `wake_counter_contradiction`、在无内核唤醒计数时 Relay 跨越休眠/唤醒触发 `wake_unverified`、采样失败或唤醒隔离失败导致守护进程的 `ClockTracker` 被永久熔断为 `clock_untrusted`）：
     1. 请先恢复可信的宿主机时间（如适用），再**重启 Hoopa 守护进程**（先执行 `hoopa daemon stop`，再重新启动守护进程）以重建可信时钟基线——在重启守护进程前直接运行 `hoopa ring up` 仍会继续失败并返回 `clock_untrusted`。
     2. 确认 `hoopa ring status --json` 显示时钟诊断恢复健康且已过期 Gate 保持关闭，随后显式重新授权（非 Relay 已提交模板可执行 `hoopa ring up`，需要 Relay 或有界手动会话时请显式执行 `hoopa ring relay on --for <dur>` 或 `hoopa ring up --mode relay-only --for <dur>`）并按需以新的有界 TTL 重新开启 Gate。
   - 对于自启动起内核唤醒计数即不可用（`kernel_wake_known=false`）的**非 Relay** 已提交策略，仅在确认旧插件进程退出、完成 3×500ms 稳定性采样、重建全新 tracker/代次并复核持久约束（`limits.json`、`consumed_windows`、`lockdown`、`stop_protection`、`services.json`）后，才执行有限自动恢复（`auto_recovering` 与 `1s/2s/4s` 有界重试）；临时手动会话与临时 Gate 绝不自动重建。与之相对，**Relay 绝不自动恢复**：
     - **存在可信内核唤醒计数时**（具备可用唤醒计数的 macOS/Linux 主机）：Relay 严格保留休眠前三证撤权并进入 `recovery_state: "manual_reauth_required"`（`recovery_blocker: "relay_active"`），需要手动重新授权（`hoopa ring relay on --for <duration>` 或 `hoopa ring up --mode relay-only --for <duration>`）。
     - **无内核唤醒计数时**（如 WSL2/VM 或无计数器主机，或无法验证唤醒时）：时钟追踪器进入终态 `clock_untrusted`（`clock_fault_kind: "wake_unverified"`、`recovery_state: "terminal_restart_required"`、`recovery_blocker: "relay_active"`），必须按上述两步恢复：（1）重启 `hoopa daemon` 重建可信时钟基线，然后（2）手动执行 `hoopa ring relay on --for <duration>`（或 `hoopa ring up --mode relay-only --for <duration>`）重新授权 Relay。
   - 若 `clock_diagnostics.recovery_state` 为 `manual_reauth_required` 或 `healthy`（唤醒对账已替换 tracker 并确认旧插件退出）：请核实 `stop_reason` / `stop_trigger_reason` 与已过期 Gate 保持关闭，再显式使用 `hoopa ring up`（已提交模板）或 `--mode ... --for <dur>` / `hoopa ring up --for <duration>`（有界会话或 Relay）重新授权，并按需以新的有界 TTL 重新开启 Gate。

## 处理 `revocation_unconfirmed` 与强制回收插件

当关闭能力、关闭 Gate、`down` 或 `lockdown` 期间发生 IPC ACK 丢失或看门狗超时未能确认完整撤权时，Hoopa 返回 `revocation_unconfirmed`（退出码 `1`），强制回收 `hoopa-ring` 并关闭独占父进程死亡管道。`hoopa-ring` 在收到父进程死亡 EOF 后 `<= 2s` 内（或心跳失效 `<= 15s` 内）自主 Fail-Closed 退出。

1. 强制回收后复核实时状态：
   ```sh
   hoopa ring status --json
   hoopa ring audit --json
   hoopa ring relay status --json
   ```
2. 确认 `plugin.state` 为 `stopped`、活跃 Gate 数为 `0`，且（若启用过 Relay）`revocation.sessions_zero`、`revocation.prefs_cleared` 与 `revocation.udp_released` 均为 `true`。
3. 若仍无法确认，升级执行 `hoopa ring lockdown`（或在维护窗口执行 `hoopa daemon stop`），并用系统工具独立核实已无残留 `hoopa-ring` 进程或 Relay UDP 端口（Linux 用 `ss -lunp`，macOS 用 `lsof -nP -iUDP`）。

## 清理脏 Relay 偏好与处理 `relay_suspend_guard_unavailable`

- **磁盘残留未授权 Relay 偏好**：如果 `state/ring/node/` 中的持久化身份携带了 `config/ring.yaml` 未授权的 `RelayServerPort` 偏好（如异常崩溃或外部改动残留），Hoopa 启动时会 Fail-Closed 阻断，绝不静默打开宿主机 UDP 端口。
  1. 检查 `hoopa ring status --json`、`hoopa ring relay status --json` 与 `config/ring.yaml`。
  2. 切勿手工编辑 `state/ring/node/` 下的内部状态文件。请先对齐 `config/ring.yaml` 期望配置，执行 `hoopa ring lockdown` 后干净注销或重新入网（运行中可执行 `hoopa ring logout`，或先在 Tailnet 控制台确认远端节点已退役，再停机归档/清除受污染的 `state/ring/node/` 并重新入网）。
  3. 确认 `revocation.prefs_cleared: true` 且无残留 UDP 监听后再重新启用 Ring。
- **`relay_suspend_guard_unavailable`（退出码 `6`）**：在任何无法证实预睡眠三证撤权能力的 Linux 或 macOS 主机上，Hoopa 拒绝绑定 Relay UDP 端口。请在该主机保持 `relay.enabled: false`，`outbound` 与 `inbound` Gate 不受影响。

## 恢复中断的 v0.3 迁移

`hoopa ring migrate --apply` 严格以离线事务运行（新旧守护进程与受管核心均须停机），先写意图日志并备份私有文件，原子替换期望配置后最后写入完成标记。若中途中断，Hoopa 会保持安全阻塞直到事务完整提交。

1. 确认新旧守护进程均已停止（`hoopa daemon stop --with-core`；Linux 若存在旧用户单元，先执行 `hoopa service stop`）。
2. 以只读方式复查阻塞项（不改写磁盘）：
   ```sh
   hoopa ring migrate --dry-run [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX] --json
   ```
3. 逐项解除阻塞（**不存在 `--force` 绕过开关**）：
   - `legacy_serve_present` / `legacy_serve_unverified` / `legacy_cleanup_pending`：在维护窗口使用过渡版 v0.3 执行 `hoopa gate close --all --seal-migration`，确认仅 Hoopa 拥有的映射已全部清空（宿主机无关映射标记为 `externally_managed`），停止旧服务后再重跑 `--dry-run`。
   - `ring_suffix_required` 或缺少共存路由选择：对每条旧宿主机共存路由显式传入 `--coexistence-route ROUTE=auto|off`，只要任一路由选 `auto` 即须传入 `--magic-dns-suffix <tailnet>.ts.net`。
   - 不兼容旧配置项（Exit Node、子网路由、HTTP/HTTPS/路径 Serve、附加 Mihomo 原生 `type: tailscale` 出站）：先显式移除或改写后再重试。
4. 当 `--dry-run` 返回 `ready: true` 后，使用完全一致的 `--coexistence-route` 与 `--magic-dns-suffix` 参数再次运行 `hoopa ring migrate --apply`，即可从已校验备份安全续跑完成提交；生成的 `config/ring.yaml` 默认 `stopped`，绝不复制旧 `tailscaled.state`。
5. **降级退回 v0.3**（仅必要时）：先持久化 `hoopa ring lockdown`、确认插件退出与 Relay UDP 释放，运行 `hoopa daemon stop --with-core` 并隔离 v1.0 配置，仅恢复经过审计的已停用旧版配置备份与兼容的 schema-1 计量备份（绝不将已升级至 v2 的 `telemetry.db` 直接交给 v0.3 写入）。

## 停止守护进程后修复存储与 SQLite v1→v2 计量

停止守护进程前请安排维护窗口。正常关闭（Linux 用户服务执行 `hoopa service stop`，Linux/macOS 前台守护进程执行 `hoopa daemon stop`）会撤回活跃 Ring 会话/Gate/Relay 并回收 `hoopa-ring`。Mihomo 通常继续运行；如需一并停核，先执行 `hoopa core stop` 或使用 `hoopa daemon stop --with-core`。

**SQLite v1→v2 升级与降级兼容**：v1.0 首次打开既有 v0.x 计量库时，会先生成已校验的升级前备份，再事务式将 `telemetry.db` 从 `TelemetrySchemaVersion = 1` 升级至 `2`（扩展作用域 `CHECK` 约束以纳入 `ring` 和 `ring_peer`，完整保留原 ID、外键、触发器、索引、序号、熔断账本及历史 `gate` 只读查询）。旧版 v0.x schema-1 写入端会严格拒绝已升级的 v2 数据库（`unsupported telemetry schema_version 2 (want 1)`），因此如需隔离降级请务必保留升级前 v1 备份。

```sh
hoopa telemetry check --json
hoopa telemetry backup --dry-run
hoopa telemetry backup --json
```

逐项检查输出（`check` 返回完整报告时也可能以退出码 `1` 结束）。妥善记录 `data.backup` 中的私有备份目录名，切勿上传备份，也不要为消除报错而删除原数据库、WAL 配套文件或 `breakers.json`。

| 检查结果 | 处理方式 |
| --- | --- |
| `telemetry_snapshot_corrupt` 或 `telemetry_snapshot_unavailable`，且 `live=ok` | 重启守护进程重新发布 `telemetry-ro.db`，再用 `hoopa usage --offline --json` 核验。 |
| `telemetry_live_corrupt` 或 `telemetry_live_unavailable` | 执行 `hoopa telemetry restore --dry-run --json` 预览从已校验只读快照恢复。 |
| `journal_pending`、`unsafe`、`unsupported`、熔断状态不明或无有效恢复源 | 保持停机并保留全部文件，供后续排查日志、权限、schema 版本或熔断账本；Hoopa 拒绝不安全替换。 |

```sh
hoopa telemetry restore --dry-run --json
```

如需从更早备份恢复，将变量 `backup` 设为其目录名，在 `--dry-run` 与 `--apply` 两条命令后均加上 `--from "$backup"`。核对 `gap_start` 与 `gap_end`，确认可接受该潜在缺失窗口后再执行 `hoopa telemetry restore --apply --json`。恢复会再次备份原文件，用独立熔断账本校验兼容性（若恢复可能丢失投递证据或绕过活跃熔断则以退出码 `8` 拒绝），并将快照中未完成的通知投递标为未确认。

确认 `applied=true` 后按原方式重启守护进程，检查 `hoopa breaker list`、`hoopa usage --window month --json` 与 `hoopa events list --scope-kind ring`。

## SSH 退出、重启或 macOS 重启后恢复服务

- **Linux（`systemd --user` 或前台）**：用 `hoopa service status` 检查 `manager`、`active`、`enabled` 和 `linger`。若 `manager=unavailable`，在持久终端中运行 `hoopa daemon run`。用 `hoopa service start` 立即启动已有单元，仅在需要随用户管理器自动启动时执行 `hoopa service enable`（Hoopa 不修改 `linger`）。
- **macOS（前台守护进程）**：在持久终端会话中重新运行 `hoopa daemon run`。Hoopa 绝不自动安装或启动 LaunchAgent。

默认情况下，重启后的守护进程会接管仍在运行且通过校验的托管 Mihomo 核心。若核心已停止，查看 `hoopa core status` 后用 `hoopa core start` 启动已验证快照。若希望守护进程在后续启动时自动尝试一次冷恢复（同时尊重主动 `hoopa core stop`），可预览并开启：

```sh
hoopa config set core.startup restore --dry-run
hoopa config set core.startup restore
```

使用 `hoopa config set core.startup manual` 可恢复手动启动策略。持久化 `hoopa ring lockdown` 与当前定时窗静默抑制在每次守护进程重启与系统重启后均保持生效。

## 选择要撤销的变更（回滚、旧快照拦截与 macOS 受控重启）

**运行态 Mihomo 配置**：
- 发布失败时会自动回滚 LKG（已验证回滚返回退出码 `7`；若恢复失败则隔离未验证监听并返回退出码 `8`）。
- **macOS 受控 Mihomo 重启与 LKG 恢复**：v1.0 在 macOS 上延后同 PID Mihomo 热重载，普通核心拓扑变更采用已验证的受控重启；若后置校验（控制器 API + `libproc` 监听归属）失败则自动回滚 LKG。切换 Ring 能力开关**绝不重启 Mihomo**。
- **拒绝回滚到旧版 `DIRECT` 共存快照**：裸 `hoopa rollback`、`hoopa rollback previous`、`hoopa rollback --to <id>`、进程接管与冷恢复均**严格拒绝**旧版 v0.3 `DIRECT` 共存快照或已退役的原生 `type: tailscale` 出站，且绝不扩大 Ring 权限、复活已关闭/过期 Gate 或解除持久化 `lockdown`。

查看并撤销最近一次成功发布（最多保留 10 份已验证快照）：

```sh
hoopa rollback list
hoopa rollback diff previous
hoopa rollback previous
```

如需指定某一保留快照 ID，先用 `hoopa rollback diff "$snapshot"` 对比，再执行 `hoopa rollback --to "$snapshot"`。回滚不会改动磁盘声明；再次发布前请先核对 `config/` 声明并运行 `hoopa apply --dry-run`。

**依赖版本选择**：
若 Mihomo 或伴生插件升级引发异常，先对比磁盘与运行版本：

```sh
hoopa deps list
hoopa deps check --json
hoopa deps check hoopa-ring --strict --json
hoopa deps rollback mihomo --dry-run
```

确认无误后执行 `hoopa deps rollback mihomo`，并在维护窗口运行 `hoopa core restart`。对于 `hoopa-ring`，仅允许安装或升级与当前 `hoopa` 版本匹配并经校验和核验的归档（`hoopa deps install hoopa-ring --file ARCHIVE` / `hoopa deps upgrade hoopa-ring` / `hoopa deps prune hoopa-ring`）；CLI、守护进程与插件版本不一致时，将拒绝一切新 Ring 授权，但保留状态查询与撤权能力。恢复 `hoopa` 自身可执行文件见 [README](../README.zh-CN.md#安装预编译包)。

## 恢复通知

```sh
hoopa notify channels
hoopa events list --state open
hoopa events list --scope-kind ring --offline
hoopa notify replay --dry-run --json
```

通道检查与补发需要守护进程在线；离线时使用 `hoopa doctor --offline` 与 `hoopa events list --offline` 核查本地证据。若状态显示 `config_error`，请修复 `config/notify.yaml` 及引用的 `0600` 密钥文件（Ring Webhook 投递与补发均强制执行严格脱敏字段白名单）。

修复后重新执行 `hoopa notify replay --dry-run --json`，仅在获准联系列出的接收方后再运行 `hoopa notify replay --apply`。

自动化细节请参阅[恢复契约](../specs/005-linux-ssh-readiness/contracts/recovery.md)与 [Ring v6 配置与迁移契约](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md)。
