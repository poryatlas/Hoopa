# 通过 SSH 在 Linux 上安装与迁移

[English](LINUX-SSH.md) · 简体中文 · [README](../README.zh-CN.md) · [故障恢复](RECOVERY.zh-CN.md)

先保留旧代理、原配置和第二个 SSH 会话，直到验证可以切回旧方案。使用普通账号、空闲端口和全新工作目录。请按场景选择下方步骤，避免从头到尾连续执行所有示例。

已有 v1 部署请先备份私有声明。运行 `hoopa version --verbose` 比较 CLI 和 daemon 的构建版本。旧 daemon 可能缺少新增字段，缺失证据按未知处理。不要把运行状态复制到无关工作目录，也不要让两个 daemon 共用同一份状态。

## 选择工作目录与工具

按照[二进制安装与备份说明](../README.zh-CN.md)操作，或在本地构建当前分支。保留安装包、配套校验文件和原来的可执行文件。在**目标主机**上运行 `uname -m`。

| 主机 | Hoopa 安装包 | 按需准备的上游离线安装包 |
| --- | --- | --- |
| x86_64 | `hoopa-linux-amd64.tar.gz` | `mihomo-linux-amd64-v1.19.36.gz`、`tailscale_1.106.6_amd64.tgz` |
| aarch64 | `hoopa-linux-arm64.tar.gz` | `mihomo-linux-arm64-v1.19.36.gz`、`tailscale_1.106.6_arm64.tgz` |

确认 PATH 上的 `hoopa` 是准备试用的版本。各试用终端使用同一个新的私有工作目录，路径须为绝对路径。若使用标准 XDG 目录，省略 export 这行。独立工作目录可以隔离 Hoopa 文件。Shell 启动文件、用户服务名和网络端口仍然共享。

```sh
export HOOPA_HOME="$HOME/.local/share/hoopa-trial"
hoopa version --verbose --offline
hoopa setup --scenario external --dry-run
hoopa setup --scenario external
hoopa config show
hoopa deps check --offline
```

`setup` 保留已有配置。可用 `hoopa setup --interactive --dry-run` 预演交互步骤，脚本中则直接指定参数。场景决定检查哪些依赖。路由声明、Tailscale 模式和登录授权仍需单独操作。

| 场景 | 所需条件 |
| --- | --- |
| `auto`（默认） | 根据已声明路由和 Tailscale 模式推断。空工作目录没有必需工具。 |
| `external` | 已有代理。为终端设置代理无需托管核心或 daemon。 |
| `managed` | 官方 Mihomo。规则依赖 GeoData 时运行 `hoopa core geodata check`。 |
| `gate` | 同版本官方 Tailscale CLI 与 daemon，用于用户态入口。 |
| `outbound` | 上述两个程序和 Mihomo，用于用户态出站，可与 Gate 共用。 |
| `host` | Tailscale CLI 和运行中的宿主机 daemon。管理 Serve 前确认 operator 权限。 |

先运行 `hoopa deps check --scenario outbound --strict`，将场景换成你的选择。退出码 3 表示必要程序未通过检查，或无法验证运行中 daemon 的报告。按需安装即可。例如先用 `hoopa setup --scenario outbound --install-deps --dry-run` 预览。去掉 `--dry-run` 后允许下载官方程序并在当前工作目录选用。

离线安装时，在联网机器上获取对应的 [Mihomo 版本](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36)和 [Tailscale 稳定版](https://pkgs.tailscale.com/stable/)，原样复制归档。目标为 aarch64 时把 `arch` 改为 `arm64`。

```sh
arch=amd64
hoopa deps list
hoopa deps install mihomo --file "mihomo-linux-${arch}-v1.19.36.gz" --dry-run
hoopa deps install mihomo --file "mihomo-linux-${arch}-v1.19.36.gz"
hoopa deps install tailscale --file "tailscale_1.106.6_${arch}.tgz"
hoopa deps check --scenario outbound --offline --strict
```

解析顺序为显式路径、托管选择、PATH。升级可用 `hoopa deps update mihomo --no-select` 先安装，检查 `hoopa deps list` 后再用 `hoopa deps use mihomo --release 1.19.36` 选版。可用版本由 Hoopa 固定。选版在下次启动时生效，重启前核对磁盘和运行版本。用 `hoopa deps rollback mihomo --dry-run` 预览回退，或用 `hoopa deps use mihomo --release path` 回到 PATH。这些命令也支持 `tailscale`。验收前保留旧版。校验、清理和中断处理详见[依赖契约](../specs/005-linux-ssh-readiness/contracts/deps.md)。

## 与旧方案并行运行

若已有本机 HTTP 代理，可直接使用。将示例端口换成实际端口。

```sh
hoopa route add previous --type external --url http://127.0.0.1:28080
hoopa env resolve previous --json
hoopa run previous -- /bin/true
```

最后一条仅检查进程启动。Bash 临时试用可先执行 `eval "$(hoopa env init bash)"`，再执行 `hoopa-env on previous` 和 `hoopa-env off`。希望长期集成时，先备份启动文件，用 `hoopa setup --shell bash --dry-run` 预览，再去掉预览参数重复执行。也支持 Zsh 和 Fish。若命令拒绝修改，先检查已有的 Hoopa 标记区块。

托管路由或 Gate 场景先查看 `hoopa config show` 和 `ss -ltn`。daemon 和 Mihomo 控制器默认使用回环端口 17890 和 19090。路由和用户态出站保护端口也要独立预留，后者默认 10855。需要改端口时，在**启动前**修改磁盘声明。

```sh
hoopa config set daemon.listen 127.0.0.1:27890 --dry-run
hoopa config set daemon.listen 127.0.0.1:27890
hoopa config set core.controller_listen 127.0.0.1:29090
hoopa config set --help
```

同一工作目录只运行一个 daemon。试用时可在持久终端中运行 `hoopa daemon run`。若该账号没有冲突单元且希望使用用户服务，先在本地查看 `hoopa service render systemd`，再执行以下命令。

```sh
hoopa service install --dry-run
hoopa service install
hoopa service status
hoopa service start
hoopa deps check --json
```

`setup --service` 也可以安装单元，安装不会启用或启动服务。若 `manager=unavailable`，采用前台方式并请管理员核对用户总线。比较 CLI 和 daemon 的路径标识，单元有独立的 PATH。建议使用托管程序，也可用 `hoopa config set core.binary "$mihomo_path"` 配置绝对路径。两个 Tailscale 程序的路径参数见 `hoopa tailscale userspace set --help`。需要随用户管理器启动时再执行 `hoopa service enable`。依赖 SSH 退出后保活或登录前启动时，先确认 `linger` 和主机策略。Hoopa 不修改 linger。

## 无订阅演练发布与撤销

在隔离试用环境中准备好 Mihomo 和 daemon，选择两个空闲端口，依次发布只拒绝流量的监听。每次发布前检查**全部**待生效变更。本演练不会产生可用出口。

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

预期运行端口恢复为 28191，最后一次预览再次提出 28192。下次发布前同步磁盘声明。若不再需要演练路由，用 `hoopa route remove rehearsal` 删除声明，检查下一次预览。单独执行 `rollback` 会重新验证最近好版本，它可能正是当前版本。激活失败仍有独立的恢复流程。将 `snapshot` 设为保留的快照 ID，先看 `hoopa rollback diff "$snapshot"`，再运行 `hoopa rollback --to "$snapshot"`。恢复会核对当前限制和引用，不会恢复过期 Gate 租约或清除熔断。

## 接入私网

仅在获准使用的测试 Tailnet 上继续。使用新的用户态身份。已有部署先在本地查看 `hoopa tailscale show` 和 `hoopa gate list`，租约存在时避免切换模式。

```sh
hoopa tailscale userspace set --hostname hoopa-trial
hoopa tailscale mode set userspace
```

**仅 Gate。** 执行 `hoopa tailscale login`（也可用 `hoopa gate login`），按私密提示授权并检查 `hoopa gate status`。登录不会开放 Gate。获准共享正在运行的回环服务后，检查 Tailnet 访问策略、目标、端口和到期时间，再开放一条映射。

```sh
hoopa gate open demo --target 127.0.0.1:8080 --proto tcp --port 18080 --ttl 5m
hoopa gate audit --json
```

在另一台授权设备上验证，再用 `hoopa gate close demo` 关闭并重新核对。Hoopa 负责按时回收后台 Serve 映射。若 Hoopa 异常退出而 Serve 继续运行，过期后仍可能可达。即使活动租约为零，也要检查 `verified` 和 `cleanup_pending`。用 `hoopa gate reap` 重试到期清理。需要硬性截止时，另行安排独立的访问切断措施。

**仅出站。** 选择用户态模式后，启用出站、声明实际监听并发布。单独创建池没有端口。按需登录。未配置 Exit Node 时，用允许访问的私网目标验证。

```sh
hoopa tailscale userspace set --outbound true
hoopa route add private-net --type pinned --port 28181 --tailscale default
hoopa apply --dry-run
hoopa apply --json
hoopa tailscale login
hoopa tailscale status
hoopa status --require-ready --route private-net --json
hoopa doctor --route private-net
```

**共用。** 先完成出站配置，再用同一身份开放 Gate。关闭 Gate 后验证出站仍可用。不要执行系统级 Tailscale 登录或全局 Serve 重置。

发布时查看 `data.readiness`，查询状态时查看 `data.routes[].readiness`。分别检查监听归属、依赖、认证、出站和可用候选数。混合选择可能为 `partial`，使用前检查 `hoopa groups`。程序缺失或未登录时，本地监听可能可用而出口被阻断。成功发布的结果也可能带有 `gate_reconcile_error`。

`hoopa apply --require-ready --route private-net` 仍会发布**全部**待生效变更。发布后可能同时出现退出码 6 和 `ok=true`。重试前先查状态。严格检查要求选中范围为 `ready`。离线和未知证据无法确认当前就绪。即使本地就绪，也需要另行验证目标可达性与客户端实际路径。除非同时指定 `--offline`，`doctor --tailscale` 会请求联网检查。

## 停用旧方案前的验收

使用源码时，可执行 `go test -mod=vendor -race -run '^TestDeps' ./internal/deps/... ./internal/cli ./internal/daemon` 进行定向离线测试。完整 Tier 1 夹具测试和 Tier 2 隔离官方 Mihomo 检查见[验证指南](../README.zh-CN.md)。

以下手工验收步骤需要单独授权，使用测试账号和获准目标。Tier 3 结果仅在实际执行后记录，原始数据仅保存在本地。

1. **订阅与隔离。** 将获准订阅的 URL 放入权限为 0600 的私有文件，把路径赋给 `url_file`。运行 `hoopa sub add trial --url-file "$url_file"`，再运行 `hoopa route add isolated --type pinned --sub trial --port 28182`。检查 `hoopa apply --dry-run` 后发布，用 `hoopa status --require-ready --route isolated` 检查。执行 `hoopa sub update trial` 并重新预览。在可控的刷新故障下确认保留旧缓存。让测试上游不可用，验证请求失败且未改走 DIRECT 或其他出口。
2. **真实流量。** 将 `target` 设为获准访问且结果已知的 HTTPS 地址。运行 `hoopa run isolated -- curl -qfsS --noproxy '' --max-time 15 "$target"`，核对出口或服务端路径。在另一终端经 `previous` 保持长连接，只切换 `isolated`，确认长连接不中断。改用 `private-net` 和私网目标重复验证。
3. **Gate 到期。** 在第二台设备上分别于租约内、到期后访问授权节点的 18080 端口。再验证正常停机。另在一次性实验环境中仅异常中断试用 daemon，跨过 TTL 再启动并核对映射。远端确认入口已撤销，且宿主机其他映射不受影响。核对结果未知时，继续按未解决处理。
4. **通知与计量。** 查看 `hoopa notify channels`、`hoopa events list --state open` 和 `hoopa usage --window month`。将 `channel` 设为已配置的测试通道。获收件人同意后执行 `hoopa notify test "$channel"`，触发并解除一次测试故障，核实收到通知。修复后用 `hoopa notify replay --dry-run` 预览，仅对获准且符合条件的投递使用 `--apply`，再检查事件记录。停止 daemon 后演练 `hoopa telemetry check` 和 `hoopa telemetry backup`。仅用一次性损坏副本进行[恢复演练](RECOVERY.zh-CN.md)，确认已标注缺口且熔断限制未变。
5. **退出与重启。** 在获准测试的主机上先用 `hoopa config set core.startup restore --dry-run` 预览，再执行 `hoopa config set core.startup restore`。确认发布健康，退出 SSH 后重连，再进行真实重启。检查 `hoopa service status`、`hoopa core status` 和 `hoopa status --json`。曾验证健康的核心进程丢失后，启动时至多尝试恢复一次。执行 `hoopa core stop` 后重复测试，确认核心保持停止。降级前用新版 CLI 执行 `hoopa config set core.startup manual`，移除旧版无法识别的可选字段。
6. **切换与退回。** 先迁移一个会话。停用旧脚本前测试 `hoopa-env off`，并验证旧方案能独立重启。撤出 Hoopa 时，关闭并核对 Gate，执行 `hoopa core stop` 主动停核，再用 `hoopa daemon stop` 停止前台 daemon。若使用试用用户单元，依次执行 `hoopa service stop`、`hoopa service disable` 和 `hoopa service uninstall`。计量、刷新、告警和恢复均验收通过前保留备份。

分享证据前先在本地预览 `hoopa diagnostics --json`。只记录版本、场景、预期与实际表现及脱敏错误。省略登录链接、URL、身份、环境变量转储、原始日志和数据库。参见[故障恢复](RECOVERY.zh-CN.md)和[验收矩阵](../specs/005-linux-ssh-readiness/design.md)。
