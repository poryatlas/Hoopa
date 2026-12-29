<h1 align="center" id="hoopa"><img src="assets/banner.webp" width="100%" alt="Hoopa — 夜色中的沙丘上，金环映出阳光下的山谷"></h1>

<p align="center">开发者可以用 Hoopa 为每个 SSH 会话单独选择代理。</p>

<p align="center">
  <strong><a href="#安装-linux-预编译包">安装</a></strong> ·
  <a href="README.md">English</a> · 简体中文
</p>

## 安装 Linux 预编译包

正式版本发布后，在同一个 [GitHub Release](https://github.com/poryatlas/Hoopa/releases) 下下载 `SHA256SUMS` 和对应架构的压缩包。x86-64 选 `hoopa-linux-amd64.tar.gz`，64 位 ARM 选 `hoopa-linux-arm64.tar.gz`。要试用未发布的版本，登录 GitHub，在 [Linux binaries](https://github.com/poryatlas/Hoopa/actions/workflows/linux-binaries.yml) 中选择一次成功的 `main` 构建，下载并解压构建产物。预览包保留 14 天。

请准备 GNU tar、coreutils 和 `cmp`。在新建的私有目录中放入下载的文件并执行以下命令。解压和备份分别使用 `hoopa` 和 `hoopa.previous`，请确保这两个文件名都未被占用。

**安装会覆盖 `~/.local/bin/hoopa`。** 如果该路径已存在，目标必须是普通可执行文件。遇到符号链接时安装会中止。备份会保留原有权限，命令会在覆盖前核对备份。请保留下载目录以便恢复。

```sh
(
  set -eu
  case "$(uname -m)" in
    x86_64)  arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) exit 1 ;;
  esac
  archive="hoopa-linux-$arch.tar.gz"
  grep -F "  $archive" SHA256SUMS | sha256sum --check --strict
  tar -xzkf "$archive" hoopa
  bin="${HOME:?}/.local/bin/hoopa"
  [ ! -L "$bin" ] && [ ! -e hoopa.previous ] && [ ! -L hoopa.previous ] || exit 1
  if [ -e "$bin" ]; then
    [ -f "$bin" ] && [ -x "$bin" ] || exit 1
    cp -pT -- "$bin" hoopa.previous
    cmp "$bin" hoopa.previous
    test -x hoopa.previous
  fi
  install -DTm755 hoopa "$bin"
  "$bin" --version
)
```

校验应显示 `OK`，随后输出所下载的 CLI 版本。使用完整路径可避免误运行 `PATH` 中的其他副本。

**恢复旧版可执行文件**时，请在同一下载目录执行以下命令。`cmp` 应无输出，`--version` 应显示旧版本。此操作不改动配置或运行中的服务。裸命令 `hoopa rollback` 重新验证最近一次可用的运行快照。要撤销成功发布的变更，先执行 `hoopa rollback diff previous`，确认后再执行 `hoopa rollback previous`。两种恢复方式均保留磁盘声明。

```sh
(
  set -eu
  bin="${HOME:?}/.local/bin/hoopa"
  [ ! -L "$bin" ] && [ ! -L hoopa.previous ] || exit 1
  [ ! -e "$bin" ] || [ -f "$bin" ] || exit 1
  [ -f hoopa.previous ] && [ -x hoopa.previous ] || exit 1
  cp -pT --remove-destination hoopa.previous "$bin"
  cmp hoopa.previous "$bin"
  "$bin" --version
)
```

首次安装没有备份。要撤销安装，先确认 `~/.local/bin/hoopa` 仍是普通文件，并用 `cmp hoopa "$HOME/.local/bin/hoopa"` 核对它与解压所得的文件一致。只删除安装的这份文件，再用 `test ! -e "$HOME/.local/bin/hoopa"` 确认已移除。

预编译包无需 Go，`BUILD-INFO` 记录了源代码提交和工具链。以下命令适用于包含本轮改动的构建。可以继续使用系统工具。私有安装仅在显式请求时下载官方包。

### 首次通过 SSH 使用

```sh
hoopa version --verbose --offline
hoopa setup --scenario managed --dry-run
hoopa deps check --scenario managed --offline
hoopa setup --scenario managed
hoopa deps install mihomo --dry-run
hoopa service install --dry-run
```

`setup` 保留现有配置。`--interactive` 可交互选择，`--shell bash`、`--install-deps` 和 `--service` 分别授权写入 Shell 集成、安装依赖和安装用户单元。预览不下载或写入。首次使用可先在持久终端中运行 `hoopa daemon run`。用户单元需要单独启动和启用，SSH 退出后能否保活取决于用户管理器、linger 和主机策略。

按需选择 `external`、`managed`、`gate`、`outbound` 或 `host`。仅外部代理或仅 Gate 均无需 Mihomo。参考[安装、迁移和验收](docs/LINUX-SSH.zh-CN.md)、[故障恢复](docs/RECOVERY.zh-CN.md)和[待发行说明](docs/RELEASE-NOTES.zh-CN.md)。分享诊断信息前先在本机预览 `hoopa diagnostics --json`。

**安装后**

- [配置 Shell](#首次配置与-shell-补全)，然后[在 SSH 会话中切换路由](#路由与终端会话管理)。
- [诊断路由](#可扩展启动配置与分层诊断)或[查看用量和告警](#v02-用量计量订阅健康与告警)。
- [配置 Tailscale 出站或限时入站访问](#统一-tailscale-出站与限时入站-gatev03)。

## 在 Linux 上构建与测试

安装 Go 1.24 或更高版本。托管路由使用未经修改的官方 Mihomo。
外部路由和 Tier 1 测试不依赖 Mihomo。

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

CLI 版本为 `0.2.2`。配置格式、编译器和 Control API 均沿用 `v1`。

[v0.1 快速入门](specs/001-core-control-plane/quickstart.md)介绍核心功能的配置和测试。[v0.2 快速入门](specs/002-metering-health-alerts/quickstart.md)介绍计量和告警。分层诊断的测试命令和证据检查见 [v0.3 M1 验证指南](specs/003-nvim-agents-diagnostics/quickstart.md)，统一用户态/宿主机 Tailscale 指南见 [v0.3 Tailscale 快速入门](specs/004-userspace-tailscale/quickstart.md)。

Tier 1 需要 `/bin/bash` 和 `/bin/zsh` 运行原生 Shell 测试。如果在 `PATH` 中找到 `fish` 或 PowerShell（`pwsh`），也会运行对应的原生测试。CI 会安装 Fish 以验证补全与会话切换。竞态检测需要启用 CGO 并安装 C 编译器，测试结果校验脚本需要 Python 3。

| 层级 | 验证范围 |
| --- | --- |
| **Tier 1 — 离线单元与契约测试** | 无需 Mihomo 二进制文件。使用 `scripts/check-test-evidence.py --mode tier1` 校验 Go 测试结果。 |
| **Tier 2 — 本地集成测试** | 在隔离环境中使用未经修改的官方 `/bin/mihomo`（`v1.19.9+`，CI 固定使用 `v1.19.36`）和本地测试夹具。使用 `scripts/check-test-evidence.py --mode full` 校验 Tier 1 和 Tier 2 的完整结果。 |
| **Tier 3 — 外部实网验证** | 在离线 CI 之外按需手动验证，使用真实客户端、外部服务、真实订阅 URL、真实 Tailnet/Headscale 控制面或真实的钉钉、飞书 Webhook。当前仓库没有由 `HOOPA_LIVE_TESTS=1` 启用的自动化 Go 测试目标。[`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) 会明确将 Tier 3 报告为未执行。 |

## 首次配置与 Shell 补全

将 `hoopa` 加入 PATH。若未执行 `setup`，首次运行 `hoopa config init` 会在权限为 `0700` 的私有目录中创建权限为 `0600` 的默认 `config.yaml`，并打印路径。已有文件不会被覆盖（退出码 3）。初始化保留空的 `default_route`，不启动服务。使用默认 XDG 设置时，路径为 `~/.config/hoopa/config/config.yaml`。指定 `--home <dir>` 或 `HOOPA_HOME` 后，路径为 `<dir>/config/config.yaml`。

`hoopa config show` 以只读方式输出 YAML 摘要，加 `--json` 可获取 v1 格式的响应。摘要包含默认路由、回环监听地址、Profile 名称和功能开关，省略文件路径、URL、绕过代理的地址以及 `extra_env` 键名和取值。文件缺失时显示 `source: defaults`，不会创建文件。

在当前交互式 Shell 中加载对应命令。Zsh 若尚未初始化补全系统，请先依次运行 `autoload -Uz compinit` 和 `compinit`。

| Shell | Tab 补全 | 会话函数 |
| --- | --- | --- |
| Bash | `source <(hoopa completion bash)` | `eval "$(hoopa env init bash)"` |
| Zsh | `source <(hoopa completion zsh)` | `eval "$(hoopa env init zsh)"` |
| Fish | `hoopa completion fish \| source` | `hoopa env init fish \| source` |

`hoopa` 和 `hoopa-env` 可补全命令、选项以及本地路由、出口池、订阅和 Profile 名称。按 Tab 时只读取私有声明，不读取订阅源文件及缓存，不连接守护进程或网络。配置锁繁忙或输入无效时，可能省略动态候选。脚本会固定生成时的二进制路径和重定向目录。补全优先使用命令行显式指定的 `--home`。

## 路由与终端会话管理

若已有 HTTP 代理监听 28080 端口，加载上表中的会话函数后即可试用。

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa route default set domestic
hoopa env resolve domestic --json
hoopa env show domestic --target node
hoopa-env on --target node
hoopa-env status
hoopa-env switch domestic --target generic
hoopa-env off
hoopa run domestic -- /bin/true
```

`hoopa-env on [route] [--target <profile>]` 与 `hoopa-env switch [route] [--target <profile>]` 均支持 `generic`、`node` 或受信任的 `env.profiles` 名称。初始化后也可用同样的参数调用 `hoopa env on` 和 `hoopa env switch`。每次省略路由时使用 `default_route`，省略 Profile 时使用 `generic`。切换时会恢复新 Profile 不再使用的变量，切换失败时保留原会话。`off` 恢复原值，并区分空值和未设置状态。子 Shell 仍无法关闭父 Shell 的会话。会话 Profile 拒绝 `PROMPT_COMMAND` 等 Shell 控制变量。PowerShell 需要 7.5 或更高版本才能处理空值。

PowerShell 用户升级后请重新加载 Shell 集成。需要向子命令传递 `-v` 等选项的脚本请使用 `hoopa -- run`。第一个 `--` 结束 PowerShell 的参数绑定。如果旧写法 `hoopa run domestic '--' …` 中的子命令选项被 PowerShell 截获，包装函数会拒绝执行，避免丢失参数。

```powershell
Invoke-Expression ((hoopa env init pwsh) -join [Environment]::NewLine)
hoopa -- run domestic -- /bin/true
```

使用 `hoopa sub add primary --file ./primary.yaml` 注册本地订阅，或通过
`--url-file` 读取保存 URL 的 `0600` 私有文件。导入时会自动安全跳过 Mihomo
内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`，未知代理类型仍拒绝），
并清洗解析支持的内联 `rules:` 供规则分流路由按需复用。`hoopa sub update --all`
更新缓存，期间 Mihomo 持续运行。远程更新默认直连，可通过 `--route <name>`
指定代理路由。使用 `hoopa policy whitelist add ...`、`hoopa policy reject add --type domain_suffix telemetry.example`、
`hoopa policy blacklist add --type domain_suffix example.org` 等命令独立管理持久化本地规则；通过
`hoopa policy gfwlist update [--file | --url | --url-file]` 更新 GFWList（支持保守域级 `@@` 直连例外），
并可按需使用 `hoopa policy gfwlist refresh` 配置 opt-in 定时刷新。对于第三方开源规则集，使用
`hoopa policy ruleset <add|update|remove|list|show|refresh>` 托管：文本/YAML 格式（`domain`/`ipcidr`/`classical`）
由控制面按显式 `--direct` 或 `--route <name>` 策略拉取、白名单清洗并按 SHA256 缓存，编译时内联进 `sub-rules`
以支持零断流热重载；`.mrs` 二进制规则集经校验后固化至只读 `mihomo-home/rulesets/` 并仅通过本地 `type: file`
`rule-providers` 挂载（绝不向 Mihomo 透传不受控的远端 HTTP `rule-providers`）。可使用
`hoopa policy test <host-or-ip> [--route <name>] [--json]` 纯离线模拟任意域名或 IP 在编译规则栈中的命中结果。

使用 `hoopa pool <add|update|remove|list|show>` 在 `config/pools.yaml` 中定义无端口命名出口池——
既可创建叶子节点池（`--sub` + 过滤条件 + `--strategy select|url-test|fallback`），也可创建有界无环组合池
（`--pool`，最多 3 层，例如跨订阅 `fallback` 串联 `url-test` 池，或顶层 `select` 切换各地区池），并与路由共享防重命名空间。
使用 `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US` 添加托管路由
（`pinned` 路由还支持重复指定 `--tier` 实现独立跨订阅分层主备，不与 Pool 共享选点状态）。托管路由支持通过
`--strategy select|url-test|fallback`（配合 `--strategy-url`、`--strategy-interval`、`--strategy-tolerance`、
`--strategy-timeout`、`--strategy-lazy`）启用自动故障转移；`rule-routed` 路由支持
`--rule-mode custom|hybrid|subscription|rules`（配合 `--rule-source <sub-name>` 或
`--default-target <DIRECT|REJECT|PROXY|pool>`）。在 `rule_mode: rules` 下，可通过 `hoopa policy rule <add|remove|list|move>`
维护全局有序多目标规则，将单端口流量按规则分发至 `DIRECT`、`REJECT`、`PROXY` 或命名出口池（纯分发入口可省略自身
`subscriptions`），同时严格禁止分流规则指向独立隔离的 `pinned` 路由。通过 `hoopa apply --dry-run` 预览变更；
在另一个终端启动 `hoopa daemon run`（或用 `hoopa service render systemd` 渲染 `systemd --user` 单元文件）后运行
`hoopa apply` 发布。使用 `hoopa daemon status`、`hoopa status` 或 `hoopa status --offline` 查看状态，
用 `hoopa rollback` 恢复最近一次验证成功的快照。`hoopa daemon stop` 默认保留 Mihomo 运行，传入 `--with-core` 可一并停核。

使用 `hoopa groups` 查看路由与命名出口池的当前选中项、策略及递归穿透解析后的真实叶子节点与缓存延迟
（如 `auto -> primary::US-01 (42ms)`）。为已发布的托管路由设置默认值后，下面五个命令都可省略路由名。显式指定的路由或出口池优先。这些操作忽略当前终端的 `HOOPA_ROUTE`。默认路由未设置或已删除时，命令以退出码 6 失败。

```sh
hoopa route default set overseas-us
hoopa nodes --q US
hoopa delay --node 2
hoopa best --dry-run
hoopa pick --delay
hoopa select 2
```

`delay` 默认探测全部候选节点，可按 Ctrl+C 取消。单个位置参数始终代表路由或池名，`delay 2` 也不例外。探测默认路由的第 2 个节点用 `delay --node 2`，显式指定路由则用 `delay overseas-us 2`。同时用位置参数和 `--node` 指定节点会报错。`select` 接受节点名、序号或 `auto`。`best` 默认应用选点结果，使用 `--dry-run` 可仅预览，零可达节点时保持原选择。

使用 `hoopa conns list [--route <name>] [--pool <name>]` 查看活跃连接及其归因的目标出口池，
或用 `hoopa conns close-all --route overseas-us` 关闭指定路由连接。`hoopa watch --route overseas-us --json` 以 NDJSON 持续输出带版本号的快照。

通过守护进程使用 `hoopa core start`、`hoopa core status`、`hoopa core restart`
和 `hoopa core stop` 管理 Mihomo。启动时优先使用已保留的最近一次验证成功的快照。
`hoopa core logs --lines 100 [--level debug|info|warning|error] [--match <substr>] [--follow]`
持续输出过滤后的脱敏日志，`--direct-errors [--top N]` 可聚合近期 `DIRECT` 拨号超时/重置/EOF 域名
（`hoopa doctor` 同样展示该摘要），辅助快速发现漏网海外域名。守护进程离线时仍可运行 `hoopa core geodata check`；
在 `core.geodata_sources` 配置来源 URL 后，可用 `hoopa core geodata download` 手动更新缓存，
或用 `hoopa core geodata refresh` 开启 opt-in 定时刷新。

## 可扩展启动配置与分层诊断

为逻辑路由保存一次启动命令即可。每次启动时 Hoopa 会重新解析当前入口，端口变更或回滚后仍可沿用原命令。新的代理环境仅对本次子进程生效。

```sh
hoopa run domestic --target generic -- /bin/true
hoopa run domestic --target node -- node -e "console.log(process.env.HTTPS_PROXY)"
hoopa env show domestic --target exec --json
hoopa env show domestic --target node --launch --json
hoopa doctor
hoopa doctor --route domestic --target node --offline --json
```

内置启动 Profile 为 `generic`（默认，标准 8 个代理环境变量）和 `node`（额外注入 `NODE_USE_ENV_PROXY=1` 与 `GLOBAL_AGENT_*`）。在静态片段导出（`hoopa env show`）中，还内置了 `bash`、`zsh`、`fish`、`pwsh`、`docker`、`dotenv`、`ide` 与 `exec`（可复用 JSON `{"command","args"}` 启动模板，调用方将最后一个 `<command>` 占位符替换为实际可执行文件和参数）。

如需为特定外部工具补充自定义环境变量，无需在 Hoopa 源码中硬编码工具名，直接在 `config.yaml` 的 `env.profiles` 下声明即可：

```yaml
env:
  default_no_proxy:
    - localhost
    - 127.0.0.1
    - "::1"
  profiles:
    my-cli:
      extends: node          # 可选：generic（默认）或 node
      resident_warning: true # 可选：提醒用户可能存在常驻后台进程复用
      extra_env:
        MY_CLI_PROXY: "{{proxy_url}}"
        MY_CLI_NO_PROXY: "{{no_proxy}}"
        MY_CLI_ROUTE: "{{route}}"
```

导出可复用启动片段时会固定显式指定的 `--home` 或 `HOOPA_HOME`。使用 XDG 时，重放命令需沿用相同的 XDG 目录，并保持 `HOOPA_HOME` 未设置。普通静态环境片段记录导出时的即时设置。若目标工具可能复用常驻后台进程，建议开启新会话。

直接运行 `doctor` 会检查路由是否可用、本机入口是否可达以及订阅健康状态，即使已配置 Tailscale 也不会发起外部探测。守护进程可用时读取实时数据。`doctor --tailscale` 会请求实时 Tailscale `netcheck`，加上 `--offline` 时跳过该探测。`--offline` 只读取本地证据，不联网、不写入，历史信号会标注观测时间。仅确认入口可达时，报告仍显示 **client path unknown**（客户端路径未知）。

| 单条 `--route` 上的显式操作 | 结果含义 |
| --- | --- |
| `--probe <echo-url>` | 经指定路由发送一次 GET，报告这次请求的出口 IP 和可选地区。需自行提供 HTTPS 服务或本机回环 HTTP 夹具。 |
| `--observe <host:port> -- <command> [args...]` | 配合在线守护进程和托管路由，可验证前台子进程的一条 TCP 连接。请求过短或证据不足时仍可能显示未知。 |
| `--self-check -- <adapter> [args...]` | 受信任的适配器最多执行**两次**。第二次使用保留但不监听的代理端口，若仍获得新响应则提示绕过风险。测试可能产生上游费用，也可能经预期路由之外的路径发出请求。 |

自检仅适用于可重复、非交互并[实现挑战应答协议的适配器](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter)。命令总时限默认为 10 秒，`--timeout` 可设为 `1s` 至 `60s`。Ctrl+C 取消诊断时退出码为 130。处理 JSON 时请同时读取[退出码](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits)和报告。完整报告即使是 `ok:true`，也可能因发现问题退出 1，或因指定路由不可用退出 6。

## 统一 Tailscale 出站与限时入站 Gate（`v0.3`）

Tailscale 集成**默认关闭，按需启用**。`config/tailscale.yaml` 不存在，或 `mode: disabled` 且 `coexistence.direct_tailnet_cidrs` 和 `coexistence.direct_ts_net_suffix` 均为 false、`extra_mihomo_outbounds` 列表为空时，编译后的 Mihomo 配置与期望输入摘要均逐字节一致。在此基线下，且无已记录的 Gate 提供方时，常规 `doctor` 和 `status` 省略 Tailscale 字段。

共存开关和附加的原生出站各自独立，也独立于主节点模式。关闭主 Gate 提供方后，显式配置的直连规则和附加出站仍然生效。托管节点处于 `NeedsLogin` 时，无关的 Hoopa 路由仍可编译、应用和转发流量。此节点上的 Gate 开启请求和经其 Tailscale 出站的连接保持 Fail-Closed，直至完成认证。

为避免同一台机器重复注册多个重叠的 Tailnet 节点身份，Hoopa 在 `config/tailscale.yaml` 中采用**单主身份模型**，并按需提供次级 Mihomo 原生多 Tailnet 出站：

- **`mode: host`（复用宿主机原生 `tailscaled`）**：出站通过 `DIRECT` 共存规则（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net`）直连宿主机 Tailnet；入站 Gate 在 `sudo tailscale set --operator=$USER` 授权下采用非破坏式逐映射管理，保护宿主机既有 `:443` 等规则且绝不停止系统级 `tailscaled`。
- **`mode: userspace`（免 root 用户态单节点）**：由 Hoopa 守护进程在独立 `0700` 状态目录和私有 Unix Socket 下编排官方 `tailscaled --tun=userspace-networking`，同一节点可同时承担限时多端口入站 Gate 与经 Hoopa 回环 SOCKS5 守卫提供可选出站代理（`hoopa-ts-default`）。守卫要求节点处于运行状态。配置出口节点时，实际出口节点必须在线，且与配置的 IP 或名称一致。Hoopa 无法绑定配置的守卫端口或失去监听时，Mihomo 对该出站执行 Fail-Closed，其他路由仍可用。状态过期且无法刷新时，守卫拒绝新连接。仅 Tailnet 模式只允许访问已知 Tailnet 地址、已知对等节点名称和已接受的非默认子网路由。执行 `hoopa daemon stop` 时，先 Fail-Closed 回收所有入站映射，并完整停止 Hoopa 托管的 `userspace` `tailscaled` 进程。
- **`extra_mihomo_outbounds`（可选多 Tailnet 出站）**：将次级 Tailnet / 自建 Headscale 声明编译为官方 Mihomo 原生 `type: tailscale` 节点（`hoopa-ts-<name>`），使用只读 `mihomo-home` 之外的独立 `0700` `state-dir`（通过受控 `SAFE_PATHS` 授权）及可选无端口内部 `ts://` MagicDNS（`enhanced-mode: redir-host`）。严禁不受信任的外部订阅注入 `type: tailscale` 或任意 `*-dir` 路径字段。

**准备一个用户态节点。** 在新工作区中安装或提供同版本的 `tailscale` 和 `tailscaled`，运行以下配置命令，再在另一个持久终端运行 `hoopa daemon run`。只有需要出站时才需要 Mihomo。登录会联系控制服务器，请在获得授权后操作。

```sh
hoopa deps check --scenario gate --offline
hoopa tailscale userspace set --hostname devbox-hoopa
hoopa tailscale mode set userspace
```

**仅 Gate。** 先确认私有 Tailnet 的访问策略，并确认本地 8080 服务可以共享。

```sh
hoopa tailscale login
hoopa gate open demo --target 127.0.0.1:8080 --proto tcp --port 18080 --ttl 10m
hoopa gate audit
hoopa gate close demo
```

**仅出站。** 出口池本身没有监听端口。创建实际的 pinned 路由入口，检查全部待发布变更，按需登录。

```sh
hoopa deps check --scenario outbound
hoopa tailscale userspace set --outbound true
hoopa route add private-net --type pinned --port 28181 --tailscale default
hoopa apply --dry-run
hoopa apply --json
hoopa tailscale login
hoopa status --require-ready --route private-net
hoopa doctor --route private-net
```

**两者共用。** 在已登录的出站节点上执行上面的 `gate open`、`audit` 和 `close`，关闭入口后再次核对出站。未配置 Exit Node 时，仅测试获准访问的私网目标。Hoopa 负责定时撤销后台 Serve 映射。异常停机期间，映射可能在到期后继续生效。重启后检查 `hoopa gate audit`，用 `hoopa gate reap` 重试待清理项。

`apply` 的 `ok=true` 表示发布成功，`available` 保留原路由语义。检查 `data.readiness` 或状态中的 `data.routes[].readiness`，区分监听、依赖、认证和出站。混合池可能为 `partial`。只有直连或拒绝规则时，没有可验证的代理出口。选择器写入尚未确认，或私有用户态桥接缺失时，受影响的路由无法通过严格检查。本机 `ready` 仍需要真实目标验证。给 `apply`、`status` 或 `doctor` 加上 `--require-ready`，未就绪或无法确认时返回 6。发布后的检查失败会保留已提交的快照和成功响应。`apply --route` 只限定检查范围，仍然发布全部变更。

`hoopa gate login` 会先显示认证 URL，再等待登录。按 Ctrl+C 或登录超时会清理当前登录尝试中尚未认证的仅 Gate 进程。`hoopa gate status --netcheck --json` 会省略未测量的字段，并通过 `netcheck_error` 报告探测失败。对等节点路径区分直连、对等中继、DERP、空闲和未知。

Gate 清理失败时，即使活动租约数为零，入口仍可能处于开放状态。`hoopa status` 和 `hoopa gate list` 会提示仍有待清理的入口，`hoopa doctor --tailscale` 会报告失败。可用 `hoopa gate status` 查看提供方状态，并用 `hoopa gate close <name>` 重试清理对应的租约。

**安全红线与网络加速边界**：
- Gate 仅限**私有 Tailnet `serve`**（无条件拒绝公网 `funnel`），仅允许转发本机回环地址或已发布的 Hoopa 路由（禁止静态文件/目录托管、Unix Socket 及 Hoopa 保留控制/出站端口），`auth-key` 凭证严格脱敏绝不进入日志/JSON/事件，并强制执行有界 TTL 与崩溃重启 `pidfd` 补偿回收。
- 托管 `userspace` `tailscaled` 默认剥离终端环境中的 `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY`（`control_proxy.mode: direct`），确保 UDP 直连打洞不被代理互殴破坏；显式配置 `control_proxy.mode: route` 时，仅通过非 Tailscale 路由（含防回环校验）代理控制面 HTTPS 与 TCP DERP 中继，**不代理 UDP WireGuard 报文**。

## v0.2 用量计量、订阅健康与告警

从 `v0.1` 升级时，可直接沿用原有配置启动新版守护进程。它默认在本机记录用量和事件。以下命令可按路由查看本周用量，并查询配额、健康状态和事件，不会触发订阅刷新。

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

用 `hoopa events show <event-id> --json` 查看告警详情。仍可用 `diagnostic_command` 缩小排查范围。本分支也支持在同一个 Hoopa 工作目录运行原有 `doctor_command` 字段指向的 `hoopa doctor`。

### CLI

[v0.2 CLI 契约](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md)定义了以下命令。

```text
hoopa usage [summary | by-route | by-pool | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--tz utc|local] [--top <n>]
  [--trend hourly|daily] [--raw-bytes] [--export-csv] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--pool <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa breaker [list [--offline] | reset <target>] [--json]
hoopa events [list | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

用量窗口默认按 UTC 自然日、周一开始的自然周和自然月划分；`--tz local` 借助小时桶聚合本地时区边界（`metering.retention_hourly_days` 支持放宽至 `93` 天，超出小时桶覆盖的历史区间诚实说明回退至 UTC 日桶）。`--compare` 对比所选类型中最近两个已结束的周期。`--from` 和 `--to` 自定义范围不在 v0.2 CLI 契约内。

使用 `--offline` 时，用量、配额、健康状态和事件查询仅读取已发布的 `state/telemetry-ro.db` 快照，读取端零文件系统写入。`health check`、`notify channels` 和 `notify test` 要求守护进程正在运行。

### 默认设置与出站请求

- **外部定时监控与流量风控默认关闭，需主动启用。** 沿用原有 `v0.1` 工作目录时，Hoopa 会启动本地计量和事件记录，不会自行发起任何外部网络请求。定时订阅刷新、全灭检测、GFWList 刷新、GeoData 刷新、Rule-Set 刷新与双向异常流量风控默认均为关闭状态（`health.refresh.enabled: false`、`health.outage.enabled: false`、`gfwlist.refresh.enabled: false`、`core.geodata_sources.refresh.enabled: false`、规则集 `refresh.enabled: false`、`auto_apply: false` 以及 `metering.guardrails.enabled: false` 且默认 `action: alert`）。显式开启 `action: reject` 自动熔断后，多目标分流路由仅将超限 Pool 或代理目标切为 `REJECT`（保留 `DIRECT` 直连），`pinned` 专口整口切为 `REJECT` 并断开活跃连接、留存 Top 域名/进程证据快照，绝不静默回退 `DIRECT`，支持 TTL 到期恢复与 `hoopa breaker reset <target>` 手动解除。
- **全灭检测至少需要两个独立探测目标。** 定时检测和手动 `health check --outage` 都要求至少两个独立目标直连返回 HTTP `200` 或 `204`，之后才探测路由候选节点。直连检查不跟随任何重定向。`health.outage.allow_loopback_targets: false` 为默认值，Hoopa 会拒绝回环目标，并在建立连接时拒绝实际对端 IP 为回环地址或未指定地址的连接。使用本地测试夹具时可显式启用回环目标。
- **外部 Webhook 渠道需主动启用。** 权限为 `0600` 的 `config/notify.yaml` 只保存 Webhook URL、签名密钥和请求头的引用。按渠道需要使用 `url_file`、`secret_file` 和 `headers_file` 指向各自独立的 `0600` 私有文件。告警投递和测试发送均不跟随重定向，且标准输出、标准错误、日志和事件历史均不会泄露密钥。详见[配置架构](specs/002-metering-health-alerts/contracts/config-schemas-v2.md)。

### 报告的计量范围

- **用量**总计来自 Mihomo 累计字节计数器，并分别展示代理、`DIRECT` 和未归因的流量。`by-route` 保持入口路由口径，`by-pool` 按目标出口策略组（`hoopa-pool::*` / `hoopa-route::*` / `DIRECT`）归因。终端文本默认以可读单位（`KiB`/`MiB`/`GiB`）展示 `UP / DOWN / TOTAL / CONNS`（`observed_conns` 为采样观测连接数；传 `--raw-bytes` 查看精确字节，`--json` 保持 `v1` 原始字节契约不变）。外部路由显示 `unknown`，原因为 `external_route`。内核替换和守护进程停机均记录明确的采集缺口，例如 `core_replaced_tail` 和 `daemon_downtime`。查询窗口仅覆盖部分缺口时，报告会显示实测小计并标记覆盖不完整，缺口流量不会按 UTC 午夜或其他窗口边界分摊。
- **配额**估算分别展示服务商报告的用量和 `raw_local_delta_bytes`。共享状态未知（默认）或显式使用 `hoopa sub add --shared true` 声明多设备共享时，均报告 `local_delta_is_lower_bound: true`。使用 `--shared false` 声明仅单设备使用。当缺少远端 `Subscription-Userinfo` 时，可通过 `metering.guardrails.local_monthly_budgets` 配置本地月预算作为预警基线。
- **健康**报告分别展示套餐配额、订阅刷新健康和实时节点可用性，并同时覆盖订阅、路由与命名出口池（`pool_outage`）。缺少有效探测证据时，节点可用性显示 `unknown`，原因为 `no_probe_evidence`。刷新失败时保留最近一次有效的订阅缓存。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机上同时运行多个终端会话、容器、自动化任务或并发编程工作流时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生数据面**：绝不魔改或锁死定制内核；独立编排官方 Mihomo、已有外部代理，以及官方未修改的 `tailscaled` / `tailscale`（支持宿主机复用与免 root 用户态）。
- **逻辑路由（Route）为一等公民**：把已有外部代理（如本地或内网 HTTP 代理）与多份 Mihomo 订阅、多监听端口纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：借鉴 Clash Verge 的分层配置编译思想，叠加变更前校验与运行态回滚；锁定出口失效时明确报错，绝不静默回退到 `DIRECT` 或其他地区。
- **终端优先、零工具链绑定**：支持当前终端会话一键启停与切换代理（关闭时精确恢复原环境变量），一键输出 Shell、Node、Docker、dotenv/IDE 与可复用 `exec` 包装片段，并通过配置化的 `env.profiles` 干净适配任意外部工具。

## 架构总览

```text
  [上游代理源]     多份 Mihomo 订阅缓存  +  已有外部本地代理  +  本地 Tailscale 出站声明
        │
        ▼
  [分层策略编译]   本地白/拒/黑名单 + GFWList + 受控开源规则集 + 命名出口池 DAG
                   (Tailscale 共存直连 / 单端口多目标 / 锁定出口 · mihomo -t · Fail-Closed · 回滚)
        │
        ▼
  [数据面转发]     官方原生 Mihomo (规则分流 / 锁定出口 Listeners · 原生 type: tailscale)
                   + 外部代理直通
                   + 官方 tailscaled (用户态共享节点 / 宿主机非破坏式 Gate)
        │
        ▼
  [Hoopa 控制面]   Go 单二进制：CLI · 用户级守护进程 · 本地 Control API
                   SQLite 计量 · 健康检查 · 分层诊断 · Gate 租约 · 告警通知
        │
        ▼
  [客户端]         终端 Shell env · 可扩展启动 Profile · JSON / NDJSON · 可选 UI
```

## 计划中的版本

> **项目状态** — 本分支在 `v0.2.1` 基础上包含 Linux `v0.2.2` 单端口多目标分流、命名出口池（DAG）、受控托管规则集与双向异常流量风控增强，以及尚未发布的 `v0.3` 通用可扩展启动配置、分层 `doctor` 诊断与统一用户态/宿主机 Tailscale 出入站（Gate）编排能力。单个 Go 可执行文件 `hoopa` 提供独立可用的 CLI、用户级守护进程和带鉴权的回环 Control API。除了管理多出口路由与出口池，还可以统计用量、估算订阅配额、检查健康状态、分层排障、管理 Tailscale 限时入口并接收告警。

| 版本 | 阶段重点 |
| --- | --- |
| **[v0.3](docs/ROADMAP.zh-CN.md#v03--通用扩展配置分层诊断与用户态-tailscale)** | 通用启动 Profile 与 `env.profiles`、分层 `doctor`，以及基于官方 `tailscaled` 的免 root 用户态 Tailscale 出站与限时 Gate。 |
| **[v1.0](docs/ROADMAP.zh-CN.md#v10--linux-ssh-稳定性与-mihomo-迁移)** | Linux SSH 稳定性，以及从现有 Mihomo 配置平滑迁移与回退。 |
| **[Future](docs/ROADMAP.zh-CN.md#future--按需扩展)** | 按需评估 macOS 和 Windows 原生支持、`hoopa-ring.nvim`、独立 Go TUI 和轻量 Web 控制台。 |

详细交付项与验收标准见 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)。

## 明确不做（Non-Goals）

- 不魔改或自研 Mihomo 或 Tailscale 数据面内核。
- 不做重型桌面 GUI 客户端（Electron / Tauri）。
- 不硬编码私人/特定厂商工具适配、不内置 AI 接口协议、不接管应用凭证。
- 锁定出口失效时绝不静默回退到 `DIRECT` 或其他路由。

## 相关文档与开发规范

- [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md) · [Product Requirements Document (English)](docs/PRD.md)
- [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md) · [Product Roadmap (English)](docs/ROADMAP.md)
- [贡献与开发规范（简体中文）](CONTRIBUTING.zh-CN.md) · [Contributing Guide (English)](CONTRIBUTING.md)
- [安全上报策略](SECURITY.md) · [AI Agent 仓库协作规范](AGENTS.md)
- [English README](README.md)

本地开发前，建议执行一次命令启用仓库自带的防呆钩子（拦截误提交 `main`、非法身份、临时/敏感文件与不规范提交信息）：

```sh
git config core.hooksPath .githooks
```

## 开源协议

Hoopa 的代码采用 [MIT 许可证](LICENSE)。

<img src="assets/icon.png" width="48" height="48" align="left" alt="胡帕圆章，带有弯角、额环和红色火焰">

[图标](assets/icon.png)和[横幅](assets/banner.webp)均为 [Pory Atlas 创作的宝可梦非官方同人作品](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/docs/ARTWORK.zh-CN.md#hoopa)。两幅作品均未注明复用许可，MIT 许可证不涵盖宝可梦角色。

横幅由 [PNG 原图](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/assets/banners/hoopa.png)压缩为 WebP，保留完整画面和 2172 × 724 分辨率。图标选用 [SVG 标准稿](https://github.com/poryatlas/poryatlas/blob/faef3e520bc75c57fa13937e981eac817a015389/assets/hoopa.svg)，在 48 px 下仍能看清弯角和额环。我们用 `rsvg-convert` 原样导出，保留[原图标](https://github.com/poryatlas/Hoopa/blob/ffc4ce7d9648ac224d2ecdc50ca864a04036df3b/assets/icon.png)的 512 × 512 分辨率。
