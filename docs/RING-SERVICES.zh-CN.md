# Ring 服务与已有 T3 路由

[English](RING-SERVICES.md) · [概览](../README.zh-CN.md) · [配置与命令](LINUX-SSH.zh-CN.md#批准-ring-长期服务或预览临时-https-gate) · [升级与回退](RECOVERY.zh-CN.md)

007 尚在开发中。Hoopa 与可选伴生插件须配套使用。激活前先运行 `hoopa deps check hoopa-ring --offline --strict`。保留独立管理通道。以下示例使用虚构服务名 `t3`。离线检查配置无需真实签发证书或配对应用。

## 分别选择协议与期限

| 入口 | TCP | HTTPS |
| --- | --- | --- |
| 临时 Gate | 沿用 `hoopa ring open` 和预设。透传字节，支持应用自行提供 TLS。 | 用 `hoopa ring open … --protocol https --dry-run --json` 预览，开启时确认完整域名。 |
| 长期服务 | 在 `inbound.services` 声明 `protocol: tcp`，用 `--confirm-long-lived` 批准。 | 声明 `protocol: https`，同时用 `--confirm-long-lived` 和 `--confirm-fqdn` 批准。 |

临时 Gate 默认两小时，准备与延期均计入从首次开启起算的十二小时上限（`inbound.max_ttl <= 12h`）。零 TTL 无效。长期服务每轮授权均受 `inbound.max_ttl` 及 Ring 授权限制（`schedule.max_session` 默认 `12h`，支持 `1m..72h` 整秒配置，并与提前 15 分钟内部轮换的 `<= 12h` 线缆切片解耦）。服务同意摘要采用 `DigestVersion: 2`（不含 `schedule.max_session`，而完整配置提交摘要仍包含该字段，且旧版 v1 批准按 v1 摘要校验，因此调高 `max_session` 需显式重新批准）。声明中没有 TTL 字段。每个服务必须指定协议、监听端口和单个字面回环目标。名称、监听端口均需避开冲突。严禁暴露管理端口或保留端口。

HTTPS 使用已绑定的 Ring tsnet 身份和公开可信证书。**签发会将完整域名永久写入公开证书透明度日志。** 须先核对真实域名与获准来源。Ring 不使用私有 CA，不自动配置 Serve，不启用公网 Funnel。每个监听只接入一个可信 HTTP 应用。Ring 核验 SNI 与 HTTP 主机信息，转发 HTTP/1.1 和 WebSocket 升级。应用须接受外部主机名与来源，并自行完成用户认证。同一主机名的 Cookie 可能跨端口共享，互不信任的应用不宜共用域名。

## 开启前审阅

1. 保留现有 Ring 绑定、时间窗和无关能力。新建独立纯入站主机时用 `schema_version: v2` 与 `mode: inbound-only`。核对真实来源设备的 StableID、目标 TCP 端口的 Tailnet 权限和 `WhoIs` 过滤条件。每层内部满足任一条件即可，已配置的各层必须同时满足。全部省略或任一层显式留空均拒绝。出站路由不授予入站权限。
2. 先用 `hoopa ring apply --dry-run --offline --json` 在本地检查。守护进程运行后，审阅 `hoopa ring apply --dry-run --json`，重点看 `gates_to_close`、`gates_to_shorten` 和 `requires_revocation`。要提交已审阅版本，将同次响应的 `desired_digest` 和 `committed_revision` 分别用于 `hoopa ring apply --desired-digest "$DIGEST" --expected-revision "$REVISION"`。遇到 `global_apply_required`，先审阅 `hoopa apply --dry-run` 再整体应用。修改策略可能在提交前就撤销访问。还原文件不能恢复已撤销的批准。
3. 检查 `hoopa ring status --json` 和 `hoopa ring service plan t3 --json`。复用已有授权会话。未绑定时参阅[首次登录](../README.zh-CN.md#ring-首次登录)：`hoopa ring login` 仅做身份认证（保持 `stopped` 与 `template_armed=false`），显式非零手动覆盖必须传入 `--for`。查看 `template_armed`、`stop_protection`、`stop_trigger_reason`、`authorization_kind`、`session_deadline`、`hard_end`、`wire_end`、`rotate_at`、`auto_renew`、`ticket_rotation`、`limited_by`、`capability_details` 与 `clock_diagnostics`。仅在明确需要启用非零已提交策略并解除相应停止保护时，才执行不带参数的 `hoopa ring up`（全零模板返回 `template_empty`，时间窗外返回 `outside_window`）。批准和恢复服务都不会启动 Ring。
4. 核对 `source_filters`、`target`、`target_scope`、`target_proof`、`resume`。HTTPS 另须核对 `fqdn` 和 `public_certificate_transparency`。没有 `plan_digest` 时先处理 `reason`。在线计划最多有效五分钟。按[批准命令](LINUX-SSH.zh-CN.md#声明和批准长期服务)填入同次响应的摘要、有效期、授权代次和服务修订号，零修订号也要传。计划过期或条件变化后须重新审阅。自动重试不得擅自批准新计划。

## 分别检查操作、监听和证书

操作受理后，用 `hoopa ring operation status "$OPERATION_ID" --json` 查询进度。取消未完成操作用 `hoopa ring operation cancel "$OPERATION_ID"`。完成后查看 `hoopa ring service status t3 --json`，临时 Gate 则查看 `hoopa ring list`。用 `hoopa ring audit` 核查近期操作。

| 观察结果 | 处理方式 |
| --- | --- |
| `config_uncommitted` 或 `core_unverified` | 核对配置摘要和核心运行状态。已有提交记录后，未提交的 `ring.yaml` 改动会阻止 `ring up`、模式变更与服务授权（HTTP `409`、退出码 `6`，`ring status` 显示 `config_uncommitted: true`），请先运行 `hoopa ring apply`（若同时改了路由或核心配置，请运行 `hoopa apply`）。 |
| `budget_exhausted` | 当前插件实例达到每实例不同 LeaseID 上限（65,536；HTTP `429`、退出码 `6`）。既有监听继续正常轮换且所有撤销不受影响；执行 `hoopa ring down` 再 `hoopa ring up` 获取新实例即可重置预算。 |
| `authorization_denied`、`clock_untrusted` 或 `identity_unverified` | 检查停止保护、会话和时间窗、时钟连续性、密钥有效期及绑定节点。唤醒后重新核验再连接。 |
| `port_conflict` | 核查保留端口、已有 Gate 与服务。保留可用路由。改用其他端口须单独获准。 |
| `waiting_target` 或 `target_reconfirm_required` | 核查本地应用、账号、监听与环境 ID。更换监听实例后须重新执行 `service enable` 批准，即使可执行文件和端口不变。 |
| `domain_unavailable`、`cert_pending` 或 `cert_rate_limited` | 核查节点资格、MagicDNS 名称与管理员的 HTTPS 策略。遵守 `retry_at`，避免反复申请。 |
| `renewal_degraded` | 查看 `certificate_expiry` 和 `retry_at`。旧证书仍在有效期内时可能继续可用。证书过期或缓存不安全会阻止 HTTPS。严禁跨身份复制密钥。 |
| `persistence_unconfirmed` | 保持入口阻断，重启前核实持久化状态，保留私有状态供恢复。 |

`committed`、`approved` 和 `paused` 表示不同决策。核实 `observed_at` 足够新、`listener: ready`，HTTPS 另须确认证书有效。用 `grant_seq`、`deadline` 和 `rotate_at` 检查有限授权续期。应用可用性须另行验证。

## 停止与恢复

- `hoopa ring service pause t3` 持久暂停服务。`hoopa ring service disable t3` 撤销批准。`hoopa ring close --all` 关闭临时 Gate 并暂停所有服务。停止 Ring、禁用入站和锁定同样持久化停止。解锁和回滚均不会解除服务暂停。
- 批准仍有效时，重新获取计划并[带前置条件恢复](LINUX-SSH.zh-CN.md#查看进度停止和恢复)。默认 `resume: manual` 要求显式恢复。`resume: when-authorized` 允许在 Ring 重启后自动复核，要求身份、策略、批准及原监听实例均匹配。目标范围为 `current_listener`。目标应用重启后，Ring 无法证明仍是原应用环境。通过核验后可复用同一绑定下仍有效的缓存证书。
- 连续续期可保留活跃 TCP 与 WSS 连接。休眠、撤销或授权中断后应准备重新连接。macOS 上须保持 `hoopa daemon run` 在前台运行。Hoopa 不安装 LaunchAgent，不更改电源设置。

## 按需为 T3 增加路由

1. 保留可用客户端路由、设备授权和机器间链接。核对原 T3 环境 ID、版本、启动方式、回环 HTTP 监听及支持的远程配对方法。浏览器访问还要确认有 Web UI。若应用只允许桌面本机引导登录，到此停止。不要另起空环境或开放局域网监听。
2. 如果客户端支持添加直连路由，选择原环境并使用已审阅的 Ring HTTPS 主机名和获准端口。需要时在原环境生成新的一次性配对信息，只在支持该流程的 T3 客户端中输入。含回环地址的二维码在手机上会指向手机自身。不要将凭据交给 Ring、日志或工单。跳过会管理系统 Serve 的 `t3 pair --tailscale`。
3. 使用新路由前核验环境 ID。检查实际 Ring 路径、已有会话、获准的测试消息、刷新及 WSS 重连。分别测试原生客户端、Ring 同源浏览器页面和托管网页。仅 Connect 成功无法证明直连可用。机器间链接不会同步更新手机客户端。若身份不符，停止操作并保留原路由。
4. 关闭 Ring 监听、删除客户端路由和在 T3 撤销设备是三项独立操作。换证无需改动配对。

## 证据边界

实际运行结果与缺口见 [007 验收记录](../specs/007-ring-https-services/evidence.md)。Tier 1 为离线检查，包含模拟时间。Tier 2 使用隔离进程、合成身份与测试证书。Tier 3 要求在声明的操作系统及 CPU 架构上原生运行，Linux 使用 `netns-lo-only`，macOS 使用 `loopback-control+socket-audit`。交叉编译和 Rosetta 均不能替代原生运行。Tier 4 的实际域名、来源、真实签发及客户端试点须另行授权。
