# 在 Linux SSH 与 macOS 上安装与迁移

[English](LINUX-SSH.md) · 简体中文 · [README](../README.zh-CN.md) · [故障恢复](RECOVERY.zh-CN.md)

先保留旧代理、原配置和第二个 SSH 会话，直到验证可以干净切回旧方案。全程使用普通无特权账号（零 root、零 TUN、零 VPN 驱动要求），选用空闲端口和全新工作目录，按你的实际场景选择对应章节。

已有部署请先备份私有声明，并用 `hoopa version --verbose` 核对 CLI 与守护进程版本。切勿将运行态文件（包括旧版 `tailscaled.state`）复制到无关工作目录，也不要让两个守护进程共用同一工作目录。

## 选择工作目录与工具

按照[二进制安装与备份说明](../README.zh-CN.md#安装预编译包)操作，或使用 Go `1.27.4`（`GOWORK=off`）本地构建。保留压缩包、校验文件与旧版可执行文件。在**目标主机**上运行 `uname -sm` 确认系统与架构。

| 目标主机 | Hoopa 压缩包 | 可选官方 Mihomo | 可选 `hoopa-ring` 伴生插件 |
| --- | --- | --- | --- |
| Linux `x86_64`（`amd64`） | `hoopa-linux-amd64.tar.gz` | `mihomo-linux-amd64-v1.19.36.gz` | `hoopa-ring-linux-amd64.tar.gz` |
| Linux `aarch64`（`arm64`） | `hoopa-linux-arm64.tar.gz` | `mihomo-linux-arm64-v1.19.36.gz` | `hoopa-ring-linux-arm64.tar.gz` |
| macOS Apple Silicon（`darwin/arm64`） | `hoopa-darwin-arm64.tar.gz` | `mihomo-darwin-arm64-v1.19.36.gz` | `hoopa-ring-darwin-arm64.tar.gz` |
| macOS Intel（`darwin/amd64`） | `hoopa-darwin-amd64.tar.gz` | `mihomo-darwin-amd64-v1.19.36.gz` | `hoopa-ring-darwin-amd64.tar.gz` |

确认 `PATH` 上的 `hoopa` 是目标版本。在各个试用终端中导出同一个新私有工作目录的绝对路径（若使用 Linux 标准 XDG 目录或 macOS 私有用户目录，可省略 `HOOPA_HOME`）。独立工作目录会隔离 Hoopa 文件，但 Shell 启动文件、Linux 用户服务名和网络端口仍在主机内共享。

```sh
export HOOPA_HOME="$HOME/.local/share/hoopa-trial"
hoopa version --verbose --offline
hoopa setup --scenario external --dry-run
hoopa setup --scenario external
hoopa config show
hoopa deps check --offline
```

`setup` 保留已有配置。可用 `hoopa setup --interactive --dry-run` 预演交互提示，或在脚本中直接传入参数。

| 使用场景 | 所需准备 |
| --- | --- |
| `external` | 已有本地或内网代理。仅为终端注入环境变量无需托管 Mihomo 或守护进程。 |
| `managed` | 官方未修改 Mihomo `v1.19.36`（`hoopa deps install mihomo`）。规则依赖 GeoData 时运行 `hoopa core geodata check`。 |
| `hoopa ring`（可选私有 Tailnet） | 通过 `hoopa deps install hoopa-ring` 按需安装同版本伴生插件。纯入站 Gate、获批的纯入站服务及独立 Peer Relay 无需 Mihomo。使用代理出站路由时还需要 Mihomo。 |

先用 `hoopa deps check --scenario managed --strict` 检查官方 Mihomo；若使用 Ring，另行用 `hoopa deps check hoopa-ring --strict` 检查伴生插件。退出码 `3` 表示必需程序未通过完整性、架构或版本校验，或无法验证。按需安装即可。

离线环境传输时，在联网机器获取对应的 [Mihomo `v1.19.36` 归档](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36)与同版本 [Hoopa Release](https://github.com/poryatlas/Hoopa/releases) 下的 `hoopa-ring` 归档，原样复制到目标主机。按实际平台设置 `os`（`linux` 或 `darwin`）和 `arch`（`amd64` 或 `arm64`）：

```sh
os=linux
arch=amd64
hoopa deps list
hoopa deps install mihomo --file "mihomo-${os}-${arch}-v1.19.36.gz" --dry-run
hoopa deps install mihomo --file "mihomo-${os}-${arch}-v1.19.36.gz"
hoopa deps install hoopa-ring --file "hoopa-ring-${os}-${arch}.tar.gz" --dry-run
hoopa deps install hoopa-ring --file "hoopa-ring-${os}-${arch}.tar.gz"
hoopa deps check --scenario managed --offline --strict
hoopa deps check hoopa-ring --offline --strict
```

Mihomo 解析顺序为显式路径、托管选择、PATH，支持 `hoopa deps update mihomo --no-select`、`hoopa deps use mihomo --release 1.19.36` 与 `hoopa deps rollback mihomo --dry-run`。对于 `hoopa-ring`，Hoopa 严格要求校验和与版本匹配的受管副本（`hoopa deps install|check|upgrade|prune hoopa-ring`），绝不回退到 `PATH` 上未校验的可执行文件。详见[依赖契约](../specs/005-linux-ssh-readiness/contracts/deps.md)与 [Ring CLI 契约](../specs/006-hoopa-ring-cross-platform/contracts/cli-and-exit-codes-v6.md#migration-dependencies-and-route-edits)。

## 与旧方案并行运行

若已有本机 HTTP 代理，可直接使用（将示例端口替换为实际端口）。

```sh
hoopa route add previous --type external --url http://127.0.0.1:28080
hoopa env resolve previous --json
hoopa run previous -- /bin/true
```

最后一条仅验证进程启动。Bash 临时试用可先执行 `eval "$(hoopa env init bash)"`，再执行 `hoopa-env on previous` 和 `hoopa-env off`。希望持久化集成时，先备份启动文件，用 `hoopa setup --shell bash --dry-run` 预览后再正式写入（同样支持 Zsh 与 Fish）。

启用托管路由或 Ring 前，查看 `hoopa config show` 并检查本机已监听端口（Linux 用 `ss -ltn`，macOS 用 `lsof -nP -iTCP -sTCP:LISTEN`）。守护进程和 Mihomo 控制器默认监听回环端口 `17890` 与 `19090`。请为路由预留独立端口（启用 Peer Relay 时另行预留 `1024-65535` 内的独立 UDP 端口）。如需更改监听地址，请在**启动守护进程前**修改磁盘声明：

```sh
hoopa config set daemon.listen 127.0.0.1:27890 --dry-run
hoopa config set daemon.listen 127.0.0.1:27890
hoopa config set core.controller_listen 127.0.0.1:29090
hoopa config set --help
```

同一工作目录仅运行一个守护进程。试用及 macOS 标准用法均在持久终端（SSH 下的 `tmux`/`screen` 或 macOS 独立终端标签页）中前台运行 `hoopa daemon run`。在 Linux 上，若希望使用 `systemd --user` 且账号无冲突单元，先在本地查看 `hoopa service render systemd` 再安装：

```sh
hoopa service install --dry-run
hoopa service install
hoopa service status
hoopa service start
hoopa deps check --json
```

`setup --service` 只安装 Linux 用户单元，不启用也不启动。若 `manager=unavailable`，请改用前台 `hoopa daemon run` 并与管理员核对用户总线。由于单元拥有独立 `PATH`，请核对 CLI 与守护进程的路径标识。仅在需要随用户管理器自动启动时执行 `hoopa service enable`。依赖 SSH 退出后保活或登录前自启前，请确认 `linger` 与主机策略；Hoopa 不修改 `linger`。

### macOS 客户端与宿主机注意事项

- **前台守护进程托管**：在持久终端会话中运行 `hoopa daemon run`。Hoopa 不会自动安装或修改 macOS `LaunchAgent` 配置。
- **原生二进制校验与零 CGO 安全原语**：Hoopa 校验官方 thin Mach-O 格式的 Mihomo（`mihomo-darwin-arm64-v1.19.36.gz` / `mihomo-darwin-amd64-v1.19.36.gz`），执行 APFS no-follow `0700`/`0600` 权限检查、短路径 `<= 103` 字节 UDS（`LOCAL_PEERCRED` / `LOCAL_PEERPID`），并通过零 CGO `libproc` 与 `kqueue` 校验 TCP/UDP 监听归属。
- **普通核心受控重启 vs Ring 零重启切换**：v1.0 在 macOS 上延后同 PID Mihomo 热重载——普通核心拓扑修改执行已验证的受控重启并在失败时自动回滚 LKG；而切换 `hoopa ring` 能力（`outbound`、`inbound`、`relay`、`stopped`、`lockdown`）或重启 `hoopa-ring` **绝不重启 Mihomo**，因为 Mihomo 始终绑定在守护进程稳定的本地 TLS 桥接上。
- **与 macOS Tailscale 桌面端和平共存**：`hoopa-ring` 完全运行于用户态并使用隔离的 `state/ring/node/` 身份，不干预系统 Tailscale 桌面应用或网络扩展。
- **Peer Relay 预睡眠护栏**：启用 `hoopa ring relay` 要求操作系统具备经证实的预睡眠三证撤权能力。凡无法证明预睡眠护栏的 macOS 或 Linux 主机，启用时都会直接返回 `relay_suspend_guard_unavailable`（退出码 `6`）并拒绝绑定 UDP 端口，避免休眠期间残留转发。

## 无订阅演练发布与撤销

在隔离试用环境中准备好 Mihomo 和守护进程，选用两个空闲端口演练只拒绝流量的监听。每次发布前先检查**全部**待生效变更。

```sh
hoopa route add rehearsal --type rule-routed --port 28191 --rule-mode rules --default-target REJECT
hoopa apply --dry-run
hoopa apply
hoopa route update rehearsal --port 28192
hoopa apply --dry-run
hoopa apply
hoopa rollback list
hoopa rollback diff previous
hoopa rollback previous
hoopa env resolve rehearsal --json
hoopa apply --dry-run
```

预期运行端口回到 `28191`，最后一次预览再次提议 `28192`。再次发布前同步磁盘声明，或用 `hoopa route remove rehearsal` 移除演练路由。裸 `hoopa rollback` 重新验证最近可用快照。所有回滚都会遵守当前安全边界：绝不复活已过期的 Ring Gate、绝不解除持久化 `lockdown`，也绝不加载旧版 v0.3 `DIRECT` 共存快照。

## 使用 `hoopa ring` 接入私有 Tailnet

仅在获准使用的 Tailnet 上继续。先用 `hoopa deps check hoopa-ring --strict` 验证伴生插件。新工作区请使用新的 Ring 身份。向已有工作区添加服务时保留已核实的绑定。纯入站用户可跳过出站路由设置，直接参阅[长期服务与临时 HTTPS 教程](#批准-ring-长期服务或预览临时-https-gate)。

创建权限为 `0600` 的最小 `$HOOPA_HOME/config/ring.yaml`（`schema_version: v2`，默认三开关全关处于 `stopped`；完整字段见 [Ring v2 配置契约](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md#ring-yaml-v2)）：

```yaml
schema_version: v2
node:
  hostname: hoopa-trial
  identity_mode: persistent
  magic_dns_suffix: lab-example.ts.net
outbound:
  enabled: false
  aliases:
    db.corp.internal: n-db
inbound:
  enabled: false
  default_ttl: 2h
  max_ttl: 12h
  allow_peers: [n-admin]
  presets:
    ssh:
      target: "127.0.0.1:22"
      port: 2222
      ttl: 1h
relay:
  enabled: false
schedule:
  timezone: UTC
  max_session: 12h
```

**1. 声明 Ring 路由并发布一次**（此后切换任何 Ring 能力开关均零重载 Mihomo）：

```sh
# 方式 A：在已有规则分流日常端口上启用自动分流
hoopa route set daily --ring auto --ring-domain db.corp.internal

# 方式 B：创建专属 Fail-Closed 锁定路由（无需任何代理订阅）
hoopa route add private-net --type pinned --port 28181 --target ring

hoopa apply --dry-run
hoopa apply
```

**2. 首次入网并开启出站（`Reach`）**：

```sh
hoopa ring up --mode outbound-only --for 1h
# 若 up 返回 needs_login（退出码 6），执行交互式登录
hoopa ring login
hoopa ring status --require-ready --json
hoopa ring peers --json
```

打开终端显示的一次性链接，在浏览器完成登录后，核对终端显示的 Tailnet StableID 和 MagicDNS 后缀，再确认绑定工作区并提交请求的出站策略。直接登录或无 TTY 登录的步骤请参见 [Ring 首次登录](../README.zh-CN.md#ring-首次登录)。

通过 `daily`（`ring: auto` 或 `hoopa select daily ring`）或 `private-net`（`pinned`）验证已授权 Peer 访问，再执行零载荷 L6 TCP 端到端诊断（对同一 Peer 的重复主动探测需遵守 `>= 30s` 预算间隔）：

```sh
hoopa ring ping db --method disco --samples 5 --json
hoopa ring doctor --peer db.corp.internal --port 22 --route daily --json
```

**3. 开放限时本地回环 TCP Gate（`Expose`）**：
入站 Gate 仅接受字面回环目标（`127.0.0.1:<port>` 或 `[::1]:<port>`）、强制有界 TTL（`1m..12h`）及至少一层非空 `WhoIs` 来源白名单（全局、预设、命令行三层严格求交），且严禁暴露 Hoopa Control API、受管 Mihomo 代理/控制器/DNS 或 Relay 端口。

```sh
hoopa ring inbound enable --for 1h
hoopa ring open ssh --ttl 30m --json
# 或临时指定字面回环目标：
hoopa ring open demo --target 127.0.0.1:8080 --port 18080 --allow-peer n-admin --ttl 15m --json
hoopa ring list --json
hoopa ring extend demo --ttl 30m
hoopa ring audit --json
hoopa ring close demo
```

租约到期、手动关闭或守护进程异常退出时，`hoopa-ring` 会在 `<= 2s` 内关闭监听并断开活跃入站流（守护进程心跳失联时插件在 `<= 15s` 内自主 Fail-Closed 退出）。

**4. 按需启用私有 Peer Relay（`Relay`）—— 适用于具备可达 UDP 端口的服务器**：
在 `config/ring.yaml` 中声明显式 `relay.port`（`1024-65535`）并在 Tailnet 授予 `tailscale.com/cap/relay` Grant 后，可独立启停 Relay（即使在无 Mihomo 的 `relay-only` 模式下）：

```sh
hoopa ring relay on --for 30m
hoopa ring relay status --json
hoopa ring relay off
```

Hoopa 明确**不支持 Exit Node**；公网出口由代理订阅承担。

**5. 紧急锁定与安全恢复**：

```sh
hoopa ring lockdown   # 立即撤回全部三项能力、断开流/Gate/Relay、回收插件并持久化锁定
hoopa ring status --json
hoopa ring unlock     # 解除锁定并进入持久化停机保护；Ring 保持 stopped，直到显式 up
```

## 批准 Ring 长期服务或预览临时 HTTPS Gate

请配套使用同版的 [007 开发构建](../specs/007-ring-https-services/spec.md)。示例 ID 均为合成值。保留独立管理通道和现有可用的应用路由。按所需时长选择以下一种方式，两种方式均支持 TCP 和 HTTPS。

**批准 HTTPS 前**，请核实已绑定的 Ring 节点、可签发的完整 MagicDNS 域名、管理员的 HTTPS 设置、实际来源 Peer StableID，以及该来源到所选 TCP 端口的 Tailnet 授权。用 `hoopa ring list`、`hoopa ring service list` 和 `hoopa ring audit` 检查冲突。示例端口不代表已有授权。每个 HTTPS 监听只转发到一个 HTTP 回环目标。**证书签发会将完整主机名永久公开在证书透明度日志中。** 访问仍限于 Tailnet。不愿公开时请勿确认。即使使用 443 端口也默认走 TCP，可透传应用自身的 TLS。

### 声明和批准长期服务

下例适用于无日程的纯入站新主机，请将 `config/ring.yaml` 权限设为 `0600`。混合主机只将服务合入原有的 inbound 配置块，保留能力开关、日程和来源限制。请替换示例 Peer ID，核对实际本机应用、端口和环境。各层已配置的来源条件都必须满足。

```yaml
schema_version: v2
mode: inbound-only
inbound:
  services:
    t3:
      protocol: https
      port: 443
      target: "127.0.0.1:3773"
      allow_peers: [n-example-iphone]
      resume: when-authorized
```

1. 先用 `hoopa ring apply --dry-run --offline` 在本地检查。只读预览不会拉起守护进程或插件、拨号到目标或申请证书。离线结果不能用于批准开放。按需运行 `hoopa daemon run`，macOS 上保持前台运行。
2. 在线审阅 `hoopa ring apply --dry-run --json`，尤其注意受影响的服务和撤销项。执行 `hoopa ring apply` 会读取最新计划并提交。若要锁定已审阅的计划，请将其中的 `data.desired_digest`、`data.committed_revision` 分别传入 `--desired-digest`、`--expected-revision`。纯入站无需 Mihomo。影响核心的变更若提示 `global_apply_required`，请审阅后执行全局 `hoopa apply`。提交声明本身不会批准开放服务。
3. 仅在未绑定时按[首次登录](../README.zh-CN.md#ring-首次登录)操作。审阅 `hoopa ring service plan t3 --json`，检查来源、目标证明、身份、停止保护、授权截止、轮换和恢复策略。直接登录或手动授权可能有时限。只有确实需要配置中的连续策略，并已了解会解除哪些保护时，才执行不带覆盖参数的 `hoopa ring up`。定时策略应等待授权窗口。
4. 变更后**重新**执行 `hoopa ring service plan t3 --json`。若缺少 `plan_digest`，先处理报告的原因。将同一份计划 `data` 中的 `plan_digest`、`expires_at`、`expected_auth_generation`、`expected_service_revision`（包括零值）和 `fqdn` 分别填入下列对应的 shell 变量。长期授权与域名公开需要分别同意。TCP 服务使用 `protocol: tcp`，省略 `--confirm-fqdn`。

```sh
hoopa ring service enable t3 --plan-digest "$PLAN_DIGEST" --expires-at "$EXPIRES_AT" \
  --expected-auth-generation "$EXPECTED_AUTH_GENERATION" \
  --expected-service-revision "$EXPECTED_SERVICE_REVISION" \
  --confirm-long-lived --confirm-fqdn "$FQDN"
```

### 按需选择临时 HTTPS Gate

请使用已获授权的空闲端口和已经提交的入站策略。先审阅第一条命令的结果，复制该临时计划自己的字段。仅在同意公开域名时执行第二条命令，保持所有 Gate 参数一致。准备时间计入 TTL，默认两小时，自首次开启起最长十二小时，零值无效。

```sh
hoopa ring open preview --protocol https --port 8443 --target 127.0.0.1:3000 \
  --ttl 30m --allow-peer n-example-iphone --dry-run --json
```

```sh
hoopa ring open preview --protocol https --port 8443 --target 127.0.0.1:3000 \
  --ttl 30m --allow-peer n-example-iphone --plan-digest "$GATE_PLAN_DIGEST" \
  --expires-at "$GATE_EXPIRES_AT" --expected-auth-generation "$GATE_AUTH_GENERATION" \
  --confirm-fqdn "$GATE_FQDN"
```

### 查看进度、停止和恢复

- `pending` 或 `provisioning` 表示请求已受理。用返回的 `data.operation_id` 执行 `hoopa ring operation status "$OPERATION_ID"`。可用 `hoopa ring operation cancel "$OPERATION_ID"` 取消未完成操作。取消准备中的长期服务后会保留暂停。已完成操作请查看实际结果。若响应丢失，先核对现状再重试。只有输入完全相同时才能复用请求 ID。
- 用 `hoopa ring service status t3` 或 `hoopa ring list` 分别核实监听和证书。处于 `renewal_degraded` 时，有效的旧证可能仍能使用。对 T3 请确认原服务提供 Web UI 并支持远程配对。保留原配对，按需新增直连路由，再逐个客户端核对环境 ID、实际路径、会话和重连。仅托管网页或 Connect 可用无法证明流量经过 Ring。切勿把配对凭据交给 Ring。
- `hoopa ring close preview` 只关闭一个临时 Gate。**`hoopa ring close --all`、`down`、禁用入站、切到无入站模式和 `lockdown` 都会持久暂停服务。** 单独暂停请执行 `hoopa ring service pause t3`。退役批准请执行 `hoopa ring service disable t3`。若持久停止未确认，请保持阻断并在重启前核实状态。
- 默认的 `resume: manual` 需要手动恢复。`when-authorized` 仅在主机唤醒且授权、身份、目标和证书检查均通过时允许续期，无法越过暂停或授权截止。服务暂停且原批准仍有效时，请重新审阅 `hoopa ring service plan t3 --json`，将**新计划**字段填入下列命令。禁用后须重新批准。启用和恢复都不会调用 `ring up`。

```sh
hoopa ring service resume t3 --plan-digest "$NEW_PLAN_DIGEST" --expires-at "$NEW_EXPIRES_AT" \
  --expected-auth-generation "$NEW_AUTH_GENERATION" --expected-service-revision "$NEW_SERVICE_REVISION"
```

## 从 v0.3 升级（`tailscale` / `gate` 已退役）

Hoopa v1.0 正式退役 v0.3 外部 `tailscaled` 编排（`hoopa tailscale`、`hoopa gate`、`hoopa doctor --tailscale`、`config/tailscale.yaml`、宿主机 `tailscale serve`、Exit Node、子网路由及附加 Mihomo 原生 `type: tailscale` 出站）。在 v1.0 中，上述 CLI 命令均 Fail-Closed 返回退出码 `3`（`migration_required`），旧版鉴权 HTTP 接口返回 `410 Gone`。

请在维护窗口按以下 4 步升级：

1. **在过渡版 v0.3 封存并清理旧暴露**：
   在原 v0.3 工作区执行 `hoopa gate close --all --seal-migration`，封存新开 Gate、关闭 Hoopa 拥有的 Serve 映射、复核 Serve 清空状态并写入一次性 `cleanup_receipt`。停用旧版自启（若已装 Linux 单元，先 `hoopa service stop && hoopa service disable`），再执行 `hoopa daemon stop --with-core`。
2. **安装 v1.0 `hoopa` 与 `hoopa-ring`**：
   将 `hoopa` 升级至 v1.0（保留 `hoopa.previous` 备回退），并通过 `hoopa deps install hoopa-ring` 安装伴生插件。
3. **离线预览并应用迁移**：
   确认新旧守护进程均已停止后运行：
   ```sh
   hoopa ring migrate --dry-run --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
   hoopa ring migrate --apply   --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
   ```
   对每一条旧宿主机共存路由显式提供 `--coexistence-route ROUTE=auto|off`，只要有任一路由转为 `auto` 即需显式提供 `--magic-dns-suffix <tailnet>.ts.net`（缺失时退出码 `3` 返回 `ring_suffix_required`）。任何活跃或未验证的旧 Serve 暴露均会阻断迁移，且无 `--force` 绕过参数。
4. **发布配置并完成新身份入网**：
   启动 v1.0 守护进程（`hoopa daemon run` 或 Linux 上的 `hoopa service start`），执行 `hoopa apply --dry-run` 与 `hoopa apply`，随后运行 `hoopa ring up`。若返回 `needs_login`，参见 [Ring 首次登录](../README.zh-CN.md#ring-首次登录)。历史 `gate` 事件仍可通过 `hoopa events list --scope-kind gate` 只读查看。

若迁移中断或受阻，请参阅[故障恢复](RECOVERY.zh-CN.md#恢复中断的-v03-迁移)。

## 停用旧方案前的验收

源码检出环境下，先运行完整双模块 Tier 1 离线门禁（`RING_GOMODCACHE="$RING_GOMODCACHE" scripts/offline-gate.sh`）与 SC-001 体积/启动基准（`BASELINE_HOOPA="$BASELINE_HOOPA" scripts/bench-footprint.sh`），再按 [specs/006-hoopa-ring-cross-platform/quickstart.md](../specs/006-hoopa-ring-cross-platform/quickstart.md) 完成 Tier 2 隔离集成与 Tier 3 Linux/macOS 真机验证。

以下 Tier 4 实网步骤需要单独授权、测试账号与获准目标；仅在实际执行后记录结果，原始数据留在本地：

1. **订阅与 Fail-Closed 隔离。** 将获准订阅 URL 写入权限 `0600` 的私有文件（`url_file`），执行 `hoopa sub add trial --url-file "$url_file"` 与 `hoopa route add isolated --type pinned --sub trial --port 28182`。核对 `hoopa apply --dry-run` 后发布，并用 `hoopa status --require-ready --route isolated` 确认。可控刷新失败时应保留旧缓存；测试上游不可用时必须拒绝且不回退 `DIRECT` 或其他路由。
2. **真实流量与 Ring 零重载切换。** 在 `previous` 或 `isolated` 上保持长连接的同时，将 `hoopa ring` 在 `outbound-only`、`bidirectional`、`stopped` 与 `lockdown` 间反复切换，确认长连接零丢帧且 Mihomo PID/重载次数不变。在 `daily`（`ring: auto`）与 `private-net`（`pinned`）上验证授权 Peer 可达、未授权或撤权目标严格拒绝且零宿主机回退。
3. **Ring Gate 到期与紧急锁定。** 在第二台获授权 Tailnet 设备上测试活跃 Gate 在 TTL 内、过期后、`hoopa ring close` 以及 `hoopa ring lockdown` 下的表现，确认未授权设备被 `WhoIs` 白名单拒绝且禁止暴露 Hoopa/Mihomo 保留端口。
4. **通知与 SQLite v2 计量。** 检查 `hoopa notify channels`、`hoopa events list --scope-kind ring` 与 `hoopa usage --window month`，确认 Ring 字节未混入 Mihomo 订阅用量。获收件人同意后执行 `hoopa notify test "$channel"` 并核验脱敏字段。停机后演练 `hoopa telemetry check` 与 `hoopa telemetry backup`，仅在一次性损坏副本上按[故障恢复](RECOVERY.zh-CN.md)演练恢复。
5. **退出与重启（Linux 用户单元）。** 在获准测试的 Linux 主机上先预览 `hoopa config set core.startup restore --dry-run` 再启用，测试 SSH 退出与真实重启，核对 `hoopa service status`、`hoopa core status` 与 `hoopa ring status`，并确认持久化 `hoopa ring lockdown` 与主动 `hoopa core stop` 在重启后均得到严格遵守。
6. **切换与退回。** 先切换单个终端会话，验证 `hoopa-env off` 并确认旧方案可独立重启后再停用旧脚本。撤出 Hoopa 时，若启用过 Ring 先执行 `hoopa ring lockdown`，再执行 `hoopa daemon stop --with-core`（Linux 用户单元则先 `hoopa core stop`，再依次 `hoopa service stop`、`hoopa service disable`、`hoopa service uninstall`）。

分享证据前先在本地预览 `hoopa diagnostics --json`。只记录版本、系统/架构、验证层级、预期与实际表现及脱敏错误，严禁包含登录链接、认证密钥、订阅 URL、真实身份、环境变量转储、原始日志和数据库。参见[故障恢复](RECOVERY.zh-CN.md)与 [v1.0 验证指南](../specs/006-hoopa-ring-cross-platform/quickstart.md)。
