# Linux SSH 故障恢复

[English](RECOVERY.md) · 简体中文 · [返回 README](../README.zh-CN.md)

全程使用同一 Linux 账号和 Hoopa 工作目录。平时使用 `--home` 时，恢复时也带上相同参数。保留独立的 SSH 会话和原代理方案，直到受影响的路由恢复可用。

| 现象 | 优先检查 |
| --- | --- |
| Gate 可能仍在对外提供服务 | 更改守护进程或程序版本前，先核对 Serve 映射。 |
| 守护进程启动失败 | 查看错误码。遇到数据库错误时，保持停机并检查计量存储。 |
| 守护进程正常，但代理不可用 | 对照 `hoopa core status`、`hoopa deps check` 和 `hoopa status`。 |
| 成功发布后发现端口有误 | 先比较运行历史，再选择要恢复的快照。 |
| 收不到告警 | 检查通知健康状况，预览可补发的事件。 |

守护进程不可用时，先查看本地记录。

```sh
hoopa status --offline
hoopa deps check --offline
hoopa gate list --offline
hoopa breaker list --offline
```

离线记录无法证明服务目前可用。守护进程运行时，执行 `hoopa status --require-ready --route private-net`，将 `private-net` 换成自己的托管路由名。退出码 6 表示本地前提条件缺失或尚未验证。此前执行的 `apply --require-ready` 可能在**发布已生效后**返回 6。重试前先核对活动快照。本地监听正常也无法证明远端目标可达。

## 先确认 Gate 是否已撤销

Hoopa 按 TTL 调度后台 Serve 映射的撤销。如果 Hoopa 异常退出而 Tailscale 仍在提供服务，过期后访问可能持续。守护进程启动时会重试过期清理。有硬性截止要求时，请在开启 Gate 前安排独立的访问阻断措施。

```sh
hoopa gate list
hoopa gate audit --json
```

核对操作需要守护进程在线。它将已记录的租约与本地 Serve 状态逐项比较。检查 `verified`、`cleanup_pending` 和每条映射的 `due`、`state`。仅凭活动租约为零无法确认撤销。遇到 `verified=false`、`unknown` 或 `ambiguous`，应按尚未确认处理。核对所选节点、私有套接字或宿主机 operator 权限，保留租约记录和宿主机上无关的映射。

若需提前结束有效租约，请执行 `hoopa gate close preview`，把 `preview` 换成实际租约名。对于已过期、开启中断或清理失败的租约，重试撤销并核对结果。

```sh
hoopa gate reap
hoopa gate audit --json
```

若清理仍失败，请通过其他已授权措施阻断对相关服务的访问。避免全局重置 Serve。取得 Tailnet 授权后，从第二台设备确认旧入口不可达，其他映射仍正常。不要分享登录链接或未经处理的 Gate 输出。

## 停止守护进程后修复计量存储

正常关闭会尝试撤销全部 Gate，并停止托管的用户态 Tailscale，可能中断共用该节点的出站流量。请安排维护窗口。使用用户服务时运行 `hoopa service stop`，前台运行守护进程时在另一终端执行 `hoopa daemon stop`。通常 Mihomo 仍会运行。如需主动停核，请在停止服务前执行 `hoopa core stop`，或对前台守护进程执行 `hoopa daemon stop --with-core`。

```sh
hoopa telemetry check --json
hoopa telemetry backup --dry-run
hoopa telemetry backup --json
```

逐条查看结果。检查命令返回报告时也可能以 1 退出。记下 `data.backup` 中的备份目录名。私有备份可能含用量和投递信息。不要上传备份目录，也不要为消除报错而删除原库、SQLite 配套文件或 `breakers.json`。

| 检查结果 | 处理方式 |
| --- | --- |
| `telemetry_snapshot_corrupt` 或 `telemetry_snapshot_unavailable`，且 `live=ok` | 重新启动守护进程，生成新的 `telemetry-ro.db`。用 `hoopa usage --offline --json` 检查。 |
| `telemetry_live_corrupt` 或 `telemetry_live_unavailable` | 实时 `telemetry.db` 损坏或缺失时，预览从已验证的只读快照恢复。 |
| `journal_pending`、`unsafe`、`unsupported`、熔断状态不明或无有效恢复源 | 保持停机，保留文件供后续处理 SQLite 日志、权限、版本或熔断记录。Hoopa 会拒绝不安全的替换。 |

```sh
hoopa telemetry restore --dry-run --json
```

如需使用先前的备份，将变量 `backup` 设为其目录名，在预览和正式恢复命令后都加上 `--from "$backup"`。恢复使用该目录中已发布的只读快照。检查 `gap_start` 和 `gap_end`，确认可接受这个可能丢失记录的时间段后，再执行 `hoopa telemetry restore --apply --json`。命令会再次备份原文件，保留独立的熔断限制，并将快照中待投递或投递中的通知标记为未确认。若中途被打断，先重新检查。

Hoopa 会用独立熔断账本核对所选备份和当前可读的快照。账本必须仍能覆盖生效中的限制，或留有更晚的重置记录。恢复会关闭已过期或已重置的事件，不会发送通知。如果使用备份可能丢失投递记录并导致重复发送，预览和执行都会以 8 退出。请尝试当前快照或更新的已验证备份，并保留账本和原始数据库。

确认 `applied=true` 后，用原方式启动守护进程。通过 `hoopa breaker list` 和 `hoopa usage --window month --json` 检查限制和计量缺口。即使此前没有计量分段，也应保留备份中的恢复计划。

## SSH 退出或重启后恢复服务

用 `hoopa service status` 查看已安装的用户单元，检查 `manager`、`active`、`enabled` 和 `linger`。用户管理器不可用时，可在持久会话中执行 `hoopa daemon run`，并与管理员核对用户总线。每个工作目录只启动一个守护进程。启用用户单元可使其随用户管理器启动。退出 SSH 后保活、登录前启动还受主机策略和 linger 设置影响。Hoopa 不会修改 linger。

已有 Hoopa 管理的单元时，用 `hoopa service start` 立即启动。希望以后自动启动时才执行 `hoopa service enable`。服务运行后，通过 `hoopa deps check --json` 对比 CLI 与守护进程的 PATH 解析结果。

默认情况下，守护进程可以重新接管仍在运行的托管核心。若核心已停止，先查看 `hoopa core status`，再用 `hoopa core start` 启动已验证的快照。如希望守护进程下次启动时尝试冷恢复，先预览再设置策略。

```sh
hoopa config set core.startup restore --dry-run
hoopa config set core.startup restore
```

对此前健康且已验证的运行状态，守护进程最多尝试启动一次。主动停核后不会自动拉起。检查 `hoopa status --json` 中的启动结果、原因和尝试次数。手动恢复前先解决进程归属、端口、依赖或快照冲突。用 `hoopa config set core.startup manual` 恢复手动启动策略。

## 选择要撤销的变更

**运行配置。** 激活失败时已有自动恢复机制。不带参数的 `hoopa rollback` 会重新验证最近一次成功的快照，它可能就是当前版本。要撤销一次已成功的发布，在守护进程运行时检查最多十条历史记录。

```sh
hoopa rollback list
hoopa rollback diff previous
```

确认可接受核心重启的影响后，执行 `hoopa rollback previous`。如需指定某一版，把变量 `snapshot` 设为列表中的快照 ID，先用 `hoopa rollback diff "$snapshot"` 检查，再执行 `hoopa rollback --to "$snapshot"`。核对活动快照 ID 和端口。恢复操作保留磁盘声明，不会恢复 Gate 租约。再次发布前，先核对并修正声明，再查看 `hoopa apply --dry-run` 的结果。保留正在生效的熔断限制。端口与 Gate 冲突时，现有映射会保留。如果恢复前核心已停止，恢复失败后核心仍会保持停止。手动启动前先排查原因。切回旧版前，先让当前版本的守护进程处理完未完成的恢复事务。

**依赖选择。** 若升级引发故障，先核对已选版本和实际运行版本。

```sh
hoopa deps list
hoopa deps check --json
hoopa deps rollback mihomo --dry-run
```

若上次的选择合适，执行 `hoopa deps rollback mihomo`。上一次选择可能是 PATH。显式路径始终优先。在维护窗口用 `hoopa core restart` 重启正在运行的托管核心。回退用户态程序对时，把回退命令中的 `mihomo` 换成 `tailscale`，确认 Gate 清理情况，在维护窗口重启 Hoopa 守护进程。保留系统 Tailscale 服务和登录身份。重新核对依赖版本、路由就绪状态，并验证已获授权的目标。恢复 Hoopa 自身可执行文件请参阅 [README](../README.zh-CN.md) 的二进制恢复说明。

## 恢复通知

```sh
hoopa notify channels
hoopa events list --state open
hoopa notify replay --dry-run --json
```

检查通道和预览补发需要守护进程运行。离线时用 `hoopa doctor --offline` 和 `hoopa events list --offline` 查看本地证据。若状态为 `config_error`，请修复 `config/notify.yaml` 和通道引用的私有文件。另行检查已禁用的通道和规则。处于重试状态的投递可能已安排自动重试。

修复后再次预览。仅在获准联系列出的接收方后执行 `hoopa notify replay --apply`。它会重新匹配当前事件，跳过已确认、结果不明或正在排队的投递，并允许重试明确失败的投递。检查 `deferred`，再用 `hoopa events` 查看投递结果。入队不保证送达。`hoopa notify test` 也会发送真实消息。

自动化细节请参阅[恢复契约](../specs/005-linux-ssh-readiness/contracts/recovery.md)与[依赖契约](../specs/005-linux-ssh-readiness/contracts/deps.md)。
