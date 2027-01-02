<h1 align="center" id="hoopa"><img src="assets/banner.webp" width="100%" alt="Hoopa — 夜色中的沙丘上，金环映出阳光下的山谷"></h1>

<p align="center">开发者可以用 Hoopa 为每个 Linux SSH 或 macOS 终端会话单独选择代理路由，并按需通过 <code>hoopa-ring</code> 接入私有 Tailnet。</p>

<p align="center">
  <strong><a href="#安装预编译包">安装</a></strong> ·
  <a href="README.md">English</a> · 简体中文
</p>

**007 · v1.0 入站扩展（开发中）**　默认关闭。临时 Gate 仍默认 TCP，最长 12 小时。显式登记并批准的服务使用可撤销的有限授权。两种入口均可选择单目标 HTTPS。取证须确认绑定节点的完整域名，该名称会写入公开证书透明度日志。仅限 Tailnet，保留已有配对。 [范围与验收](specs/007-ring-https-services/spec.md) · [Ring 服务与 T3 路由](docs/RING-SERVICES.zh-CN.md)

## 安装预编译包

Hoopa v1.0 将 **Linux（`amd64`、`arm64`）** 与 **macOS（`darwin/arm64`、`darwin/amd64`）** 同步作为一等目标平台，全程零宿主机 TUN、零 VPN 驱动、零管理员权限要求。macOS 采用前台守护进程托管（`hoopa daemon run`，不自动安装 LaunchAgent）；Linux 同时支持前台运行与可选 `systemd --user` 用户服务。

正式版本发布后，在同一个 [GitHub Release](https://github.com/poryatlas/Hoopa/releases) 下下载 `SHA256SUMS` 和对应架构的压缩包（`hoopa-linux-amd64.tar.gz`、`hoopa-linux-arm64.tar.gz`、`hoopa-darwin-arm64.tar.gz` 或 `hoopa-darwin-amd64.tar.gz`）。要试用未发布的 Linux 预览构建，登录 GitHub，在 [Linux binaries](https://github.com/poryatlas/Hoopa/actions/workflows/linux-binaries.yml) 中选择一次成功的 `main` 构建，下载并解压构建产物（预览包保留 14 天）。macOS 用户也可使用 Go `1.27.4` 从源码本地原生构建（见[在 Linux 与 macOS 上构建与测试](#在-linux-与-macos-上构建与测试)）。

下方 Linux 二进制替换命令需要 GNU tar、coreutils 和 `cmp`。请在新建的私有目录中放入下载文件并执行，确保 `hoopa` 和 `hoopa.previous` 两个文件名未被占用。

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

预编译包无需 Go，`BUILD-INFO` 记录了源代码提交和工具链。私有依赖安装仅在显式请求时下载官方包（`mihomo` 与可选的 `hoopa-ring`）。

### 首次通过 SSH 或 macOS 终端使用

```sh
hoopa version --verbose --offline
hoopa setup --scenario managed --dry-run
hoopa deps check --scenario managed --offline
hoopa setup --scenario managed
hoopa deps install mihomo --dry-run
hoopa deps install hoopa-ring --dry-run   # 可选：仅在使用私有 Tailnet Ring 时安装
```

`setup` 保留现有配置。`--interactive` 可交互选择，`--shell bash`、`--install-deps` 和（Linux 上的）`--service` 分别授权写入 Shell 集成、安装官方 Mihomo 和安装 `systemd --user` 用户单元。预览不下载或写入。Linux 首次试用以及 macOS 标准用法均在持久终端中前台运行 `hoopa daemon run`。Linux 用户单元需要单独启动和启用，SSH 退出后能否保活取决于用户管理器、linger 和主机策略。

代理路由按需选择 `external` 或 `managed`（仅外部代理或纯 `hoopa ring` 入站/Relay 场景可跳过 Mihomo）。需要私有 Tailnet 时再运行 `hoopa deps install hoopa-ring` 按需安装伴生插件。参考[安装、迁移和验收](docs/LINUX-SSH.zh-CN.md)、[故障恢复](docs/RECOVERY.zh-CN.md)和[待发行说明](docs/RELEASE-NOTES.zh-CN.md)。分享诊断信息前先在本机预览 `hoopa diagnostics --json`。

**安装后**

- [配置 Shell](#首次配置与-shell-补全)，然后[在终端会话中切换路由](#路由与终端会话管理)。
- [诊断路由](#可扩展启动配置与分层诊断)或[查看用量和告警](#v02-用量计量订阅健康与告警)。
- [按需启用 `hoopa ring` 私有 Tailnet 插件](#hoopa-ring-按需-tailnet-插件v10)或[从 v0.3 升级迁移](#从-v03-升级破坏性迁移指南)。

## 在 Linux 与 macOS 上构建与测试

安装 **Go 1.27.4**。Hoopa 采用严格的**双模块隔离结构**（`GOWORK=off`，严禁创建 `go.work`）：

- **核心控制面主程序（`hoopa`）**：根 Go 模块（`github.com/poryatlas/hoopa`），离线 `-mod=vendor` 构建，**零 `tailscale.com` 依赖**。托管路由编排未经修改的官方 **Mihomo `v1.19.36`**（Linux 校验 `debug/elf`，macOS 校验 thin `debug/macho`）。外部路由和 Tier 1 测试不依赖 Mihomo。
- **按需伴生插件（`hoopa-ring`）**：位于 `plugins/hoopa-ring/` 的独立 Go 模块，链接官方未修改的 `tailscale.com@v1.106.8`（`tsnet` + `feature/relayserver`），并以裁剪发布标签（`ts_omit_*`）编译。

```sh
GOWORK=off GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

既有核心配置（`config.yaml`、`routes.yaml`、`routing.yaml`、`pools.yaml`、`notify.yaml`）、编译器与 `/v1/*` Control API 保持 `v1` 向后兼容；Ring 声明式配置（`config/ring.yaml`）与 `/v2/ring/*` Control API 采用 `schema_version: v2`，SQLite 计量库带校验备份事务式从 schema `1` 升级至 `2`。

[v0.1 快速入门](specs/001-core-control-plane/quickstart.md)介绍核心配置与测试，[v0.2 快速入门](specs/002-metering-health-alerts/quickstart.md)介绍计量与告警，[v0.3 M1 验证指南](specs/003-nvim-agents-diagnostics/quickstart.md)介绍分层诊断，[v1.0 Hoopa Ring 与跨平台验证指南](specs/006-hoopa-ring-cross-platform/quickstart.md)完整覆盖双模块离线门禁、隔离多进程集成、Linux/macOS 真机验收以及按需实网 Tailnet 验证。

Tier 1 需要 `/bin/bash` 和 `/bin/zsh` 运行原生 Shell 测试（若 `PATH` 中存在 `fish` 或 `pwsh` 也会运行对应测试）。竞态检测需要启用 CGO 与 C 编译器，证据校验脚本需要 Python 3。

| 层级 | 验证范围 |
| --- | --- |
| **Tier 1 — 离线单元、契约、金标与迁移门禁** | 通过 `scripts/offline-gate.sh` 在两个 Go `1.27.4` 模块上纯离线运行（校验根模块零 `tailscale.com`、共享 `contracts/ring/v2/` 金标、分 OS `scripts/check-test-evidence.py --mode tier1 --os linux\|darwin`、插件发布标签测试与四目标 `CGO_ENABLED=0` 构建），并配合 `scripts/bench-footprint.sh` 检验 SC-001 体积/冷启动/RSS 预算。 |
| **Tier 2 — 隔离本地多进程集成测试** | 使用官方未修改 Mihomo `v1.19.36`、发布标签 `hoopa-ring` 与仅回环的 `plugins/hoopa-ring/cmd/hoopa-ring-lab-control`，零公网访问。通过 `scripts/check-test-evidence.py --mode tier2 --os linux\|darwin` 与 `--mode tier2-ring` 校验。 |
| **Tier 3 — Linux 与 macOS 双架构真机主机验收** | 在每个声称支持的目标硬件上原生运行：Linux（`amd64`/`arm64`，`netns-lo-only`，`--mode tier3-linux`）与 macOS（`arm64`/`amd64`，`loopback-control+socket-audit`，`--mode tier3-darwin`）。交叉编译与 Rosetta 不计为原生验证，未实测目标保持标注预览/未验证。 |
| **Tier 4 — 按需授权的外网与真实 Tailnet 验证** | 在离线 CI 之外按需手动验证，涵盖真实订阅、真实 Tailnet（含三节点 Peer Relay 与真实 NAT/DERP）、真实 Webhook 或真实 AI Agent。与其他层级分列报告，未实际执行绝不宣称通过。 |

## 首次配置与 Shell 补全

将 `hoopa` 加入 `PATH`。若未执行 `setup`，首次运行 `hoopa config init` 会在权限为 `0700` 的私有目录中创建权限为 `0600` 的默认 `config.yaml`，并打印路径。已有文件不会被覆盖（退出码 3）。初始化保留空的 `default_route`，不启动服务。Linux 默认遵循标准 XDG 目录（`~/.config/hoopa/config/config.yaml`），macOS 使用私有用户目录；指定 `--home <dir>` 或 `HOOPA_HOME` 后路径为 `<dir>/config/config.yaml`。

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

使用 `hoopa sub add primary --file ./primary.yaml` 注册本地订阅，或通过 `--url-file` 读取保存 URL 的 `0600` 私有文件。导入时会自动安全跳过 Mihomo 内置非远程伪节点（`direct`、`reject`、`reject-drop`、`pass`、`compatible`，未知代理类型仍拒绝），并清洗解析支持的内联 `rules:` 供规则分流路由按需复用。`hoopa sub update --all` 更新缓存，期间 Mihomo 持续运行。远程更新默认直连，可通过 `--route <name>` 指定代理路由。使用 `hoopa policy whitelist add ...`、`hoopa policy reject add --type domain_suffix telemetry.example`、`hoopa policy blacklist add --type domain_suffix example.org` 等命令独立管理持久化本地规则；通过 `hoopa policy gfwlist update [--file | --url | --url-file]` 更新 GFWList（支持保守域级 `@@` 直连例外），并可按需使用 `hoopa policy gfwlist refresh` 配置 opt-in 定时刷新。对于第三方开源规则集，使用 `hoopa policy ruleset <add|update|remove|list|show|refresh>` 托管：文本/YAML 格式（`domain`/`ipcidr`/`classical`）由控制面按显式 `--direct` 或 `--route <name>` 策略拉取、白名单清洗并按 SHA256 缓存，编译时内联进 `sub-rules` 以支持零断流热重载；`.mrs` 二进制规则集经校验后固化至只读 `mihomo-home/rulesets/` 并仅通过本地 `type: file` `rule-providers` 挂载（绝不向 Mihomo 透传不受控的远端 HTTP `rule-providers`）。可使用 `hoopa policy test <host-or-ip> [--route <name>] [--json]` 纯离线模拟任意域名或 IP 在编译规则栈中的命中结果。

使用 `hoopa pool <add|update|remove|list|show>` 在 `config/pools.yaml` 中定义无端口命名出口池——既可创建叶子节点池（`--sub` + 过滤条件 + `--strategy select|url-test|fallback`），也可创建有界无环组合池（`--pool`，最多 3 层，例如跨订阅 `fallback` 串联 `url-test` 池，或顶层 `select` 切换各地区池），并与路由共享防重命名空间。使用 `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US` 添加托管路由（`pinned` 路由还支持重复指定 `--tier` 实现独立跨订阅分层主备，不与 Pool 共享选点状态）。托管路由支持通过 `--strategy select|url-test|fallback`（配合 `--strategy-url`、`--strategy-interval`、`--strategy-tolerance`、`--strategy-timeout`、`--strategy-lazy`）启用自动故障转移；`rule-routed` 路由支持 `--rule-mode custom|hybrid|subscription|rules`（配合 `--rule-source <sub-name>` 或 `--default-target <DIRECT|REJECT|PROXY|pool>`）以及可选的自动 Ring 分流（`--ring auto|off` 与 `--ring-domain NAME`）。在 `rule_mode: rules` 下，可通过 `hoopa policy rule <add|remove|list|move>` 维护全局有序多目标规则，将单端口流量按规则分发至 `DIRECT`、`REJECT`、`PROXY`、`ring` 或命名出口池（纯分发入口可省略自身 `subscriptions`），同时严格禁止分流规则指向独立隔离的 `pinned` 路由。通过 `hoopa apply --dry-run` 预览变更；在另一个终端启动 `hoopa daemon run`（Linux 上也可按需用 `hoopa service render systemd` 渲染 `systemd --user` 单元文件）后运行 `hoopa apply` 发布。使用 `hoopa daemon status`、`hoopa status` 或 `hoopa status --offline` 查看状态，用 `hoopa rollback` 恢复最近一次验证成功的快照。`hoopa daemon stop` 默认保留 Mihomo 运行，传入 `--with-core` 可一并停核。

使用 `hoopa groups` 查看路由与命名出口池的当前选中项、策略及递归穿透解析后的真实叶子节点与缓存延迟（如 `auto -> primary::US-01 (42ms)`）。为已发布的托管路由设置默认值后，下面五个命令都可省略路由名。显式指定的路由或出口池优先。这些操作忽略当前终端的 `HOOPA_ROUTE`。默认路由未设置或已删除时，命令以退出码 6 失败。

```sh
hoopa route default set overseas-us
hoopa nodes --q US
hoopa delay --node 2
hoopa best --dry-run
hoopa pick --delay
hoopa select 2
```

`delay` 默认探测全部候选节点，可按 Ctrl+C 取消。单个位置参数始终代表路由或池名，`delay 2` 也不例外。探测默认路由的第 2 个节点用 `delay --node 2`，显式指定路由则用 `delay overseas-us 2`。同时用位置参数和 `--node` 指定节点会报错。`select` 接受节点名、序号、`auto` 或 `ring`（适用于启用了 `ring: auto` 的规则分流路由）。`best` 默认应用选点结果，使用 `--dry-run` 可仅预览，零可达节点时保持原选择。

使用 `hoopa conns list [--route <name>] [--pool <name>]` 查看活跃连接及其归因的目标出口池，或用 `hoopa conns close-all --route overseas-us` 关闭指定路由连接。`hoopa watch --route overseas-us --json` 以 NDJSON 持续输出带版本号的快照。

通过守护进程使用 `hoopa core start`、`hoopa core status`、`hoopa core restart` 和 `hoopa core stop` 管理 Mihomo。启动时优先使用已保留的最近一次验证成功的快照。`hoopa core logs --lines 100 [--level debug|info|warning|error] [--match <substr>] [--follow]` 持续输出过滤后的脱敏日志，`--direct-errors [--top N]` 可聚合近期 `DIRECT` 拨号超时/重置/EOF 域名（`hoopa doctor` 同样展示该摘要），辅助快速发现漏网海外域名。守护进程离线时仍可运行 `hoopa core geodata check`；在 `core.geodata_sources` 配置来源 URL 后，可用 `hoopa core geodata download` 手动更新缓存，或用 `hoopa core geodata refresh` 开启 opt-in 定时刷新。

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

直接运行 `hoopa doctor` 会检查路由是否可用、本机入口是否可达以及订阅健康状态，不会发起外部探测。守护进程可用时读取实时数据。`--offline` 只读取本地证据，不联网、不写入，历史信号会标注观测时间。仅确认入口可达时，报告仍显示 **client path unknown**（客户端路径未知）。Tailnet 连通性诊断请使用 `hoopa ring doctor`（旧版 `hoopa doctor --tailscale` 已退役，固定以退出码 3 返回 `migration_required`）。

| 单条 `--route` 上的显式操作 | 结果含义 |
| --- | --- |
| `--probe <echo-url>` | 经指定路由发送一次 GET，报告这次请求的出口 IP 和可选地区。需自行提供 HTTPS 服务或本机回环 HTTP 夹具。 |
| `--observe <host:port> -- <command> [args...]` | 配合在线守护进程和托管路由，可验证前台子进程的一条 TCP 连接。请求过短或证据不足时仍可能显示未知。 |
| `--self-check -- <adapter> [args...]` | 受信任的适配器最多执行**两次**。第二次使用保留但不监听的代理端口，若仍获得新响应则提示绕过风险。测试可能产生上游费用，也可能经预期路由之外的路径发出请求。 |

自检仅适用于可重复、非交互并[实现挑战应答协议的适配器](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter)。命令总时限默认为 10 秒，`--timeout` 可设为 `1s` 至 `60s`。Ctrl+C 取消诊断时退出码为 130。处理 JSON 时请同时读取[退出码](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits)和报告。完整报告即使是 `ok:true`，也可能因发现问题退出 1，或因指定路由不可用退出 6。

## Hoopa Ring 按需 Tailnet 插件（`v1.0`）

私有 Tailnet 支持**完全可选且默认关闭**。主程序 `hoopa` 二进制零 `tailscale.com` 依赖；未安装 `hoopa-ring` 的用户零插件进程、零额外内存开销，且普通 Mihomo 配置逐字节不变。

需要私有 Tailnet 能力时，再按需安装与主程序版本匹配、经过校验和核验的伴生插件（采用裁剪发布标签编译，与守护进程仅通过私有短路径 `0600` UDS、继承 FD 秘钥引导、双向 HMAC 与父进程死亡管道通信）：

```sh
hoopa deps install hoopa-ring [--file ARCHIVE] [--dry-run]
hoopa deps check hoopa-ring --strict
```

### 三个独立、默认全关的 Fail-Closed 能力开关

声明式默认策略持久化在 `config/ring.yaml`（`schema_version: v2`，三个开关默认均为 `false` / `stopped`）。三个能力在每个工作区共用**唯一**持久 Tailnet 身份（`state/ring/node/`，首登即绑定确认的 `StableID`），运行期可逐项独立开关且**零重载、零重启 Mihomo**：

1. **出站（`Reach`）—— Fail-Closed 纯 Peer TCP**：
   - **规则分流自动命中（`rule-routed` + `ring: auto`）**：自动将 Tailnet 网段（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`）、`*.ts.net` 以及自定义 `ring_domains` 别名导向 `hoopa-ring`，普通公网请求继续走原有代理/直连规则。
   - **实时选择器切换**：在启用了 `ring: auto` 的规则分流路由上，通过 `hoopa select <route> ring` 随时切入或切出 `ring`，不中断其他路由的活跃流。
   - **专属隔离出口（`pinned` + `target: ring`）**：将该端口所有非回环流量严格限定为获授权的 Tailnet Peer（`hoopa route add private-net --type pinned --port 28081 --target ring`）。
   - 执行三态 `outbound.allowed_peers` 白名单（省略/`null` = 当前可见 Peer，显式空数组 `[]` = 全部拒绝，非空列表 = 精确稳定 Peer ID），且纯 netstack 拨号、绝不回退宿主机网络、宿主机 DNS 或订阅代理。
2. **入站 Gate 与服务（`Expose`）**：
   - 通过 `hoopa ring open|list|extend|close|audit`（或 `config/ring.yaml` 中的复用预设）将本机回环 TCP 服务（`127.0.0.1:<port>` 或 `[::1]:<port>`）限时暴露给获授权的 Tailnet Peer。
   - 临时 TCP Gate 强制有界 TTL（默认 `2h`、上限 `12h`）、三层 `WhoIs` 来源白名单交集（全局、预设、命令行三层同时命中，三层全省略或任一层显式为空均拒绝）、修订号 CAS 保护（`--lease-id` / `--revision`）以及保留端口禁区（严禁暴露 Hoopa Control API、受管代理/控制器/DNS 端口或 Relay/插件端口）。
   - 显式指定 `--protocol https` 可由 Ring 终止 TLS，将 HTTP 请求和 WSS 升级转发到单个回环应用。长期 TCP 或 HTTPS 服务需在 `inbound.services` 声明并单独批准。两种期限均受来源和端口限制。
3. **可选私有 Peer Relay（`Relay`）**：
   - 需在 `config/ring.yaml` 中显式启用 `relay.enabled: true`、指定独立 UDP 端口（`1024-65535`）并在 Tailnet 授予 `tailscale.com/cap/relay` Grant（`hoopa ring relay on|off|status` 或 `enable|disable`）；支持在 `outbound` 与 `inbound` 全关时以 `relay-only` 模式独立运行。
   - 关闭或锁定时强制三证撤权确认（零活跃会话、回读 `RelayServerPort == nil`、OS 级 UDP 端口释放），并强制要求已验证的操作系统预睡眠阻断能力——凡无法证明预睡眠三证撤权的主机，启用前直接 Fail-Closed 拒绝并返回 `relay_suspend_guard_unavailable`（退出码 6）。
   - **明确不支持 Exit Node**（既不作为出口节点，也不消费其他节点的 Exit Node；公网出口由 Hoopa 代理订阅负责）。同样不包含子网路由（`accept_routes`）、公网 Tailnet Funnel 与 HTTP/HTTPS 路径改写式 Serve。

### 严格安全管控与定时生命周期

- **独立开关与快捷模式**：`hoopa ring up`、`down`、`mode <stopped|outbound-only|inbound-only|relay-only|bidirectional>` 以及单能力开关 `hoopa ring outbound|inbound|relay enable|disable`（非零手动覆盖必须显式传入 `--for <dur>`，受 `schedule.max_session` 默认 `12h`、上限 `72h` 约束；无参 `hoopa ring up` 仅激活非零已提交模板，三项全关后自动退出并回收 `hoopa-ring` 进程）。
- **先撤权语义**：关闭能力、收紧 `allowed_peers`、关闭/过期 Gate 或执行 `lockdown` 时，立即阻断新请求并在 `<= 2s` 内主动断开受影响的活跃连接与在途拨号，同时不干扰未变更的能力与其他非 Ring 路由。
- **持久化紧急锁定**：`hoopa ring lockdown` 立即关闭全部能力、确认断开与 Relay 端口释放、回收 `hoopa-ring` 并落盘锁定状态，优先级高于守护进程重启、`hoopa apply` 和定时窗，直到显式执行 `hoopa ring unlock`（解锁后落入持久化停机保护，不会自动启动 Ring）。
- **五级优先级、定时窗与休眠保护**：
  1. 持久化 `lockdown` >
  2. 手动停机 / 单能力停机掩码 / 会话到期 >
  3. 当前定时窗内的静默自动停机抑制（`schedule.idle_timeout`，同窗重启不误复活）>
  4. 有界临时覆盖（`--for <dur>`，不改写 `config/ring.yaml`）>
  5. 周期性 IANA 时区/夏令时定时窗（`config/ring.yaml` 中的 `schedule.windows`）。
  Ring 核对墙钟、单调时钟与包含休眠的经过时间。主机休眠跨过截止时间或发生不可信时钟跳变时立即拒转发（`clock_untrusted`）；处于 `stopped` 时，普通代理请求绝不会触发静默冷唤醒。

### Ring 首次登录

守护进程运行且 Ring 未锁定时，如果工作区尚未绑定 Tailnet，也未配置 `node.tailnet_id`，可直接运行 `hoopa ring login` 入网。`hoopa ring login` 仅做身份认证：绑定或刷新 Tailnet 身份后，Ring 保持 `stopped`（`template_armed=false`，零活跃能力）。认证完成后，执行无参 `hoopa ring up` 激活非零已提交模板（或显式指定 `--for` 运行如 `hoopa ring up --mode outbound-only --for 1h`）。若 `hoopa ring up` 返回 `needs_login`，请先完成 `hoopa ring login`。

打开终端显示的一次性链接，在浏览器完成登录后，核对终端显示的 Tailnet StableID 和 MagicDNS 后缀，再确认绑定。等待确认时，Ring 处于 `needs_confirmation`，所有业务权限保持关闭，直到确认并成功提交原请求的策略。入网仍须在原来的五分钟内完成；若请求剩余时间更短，以较短者为准。输入 `y` 或 `yes` 确认。拒绝或按 Ctrl+C 会取消本次尝试，也可以运行 `hoopa ring login --cancel <operation-id>` 或 `hoopa ring down`。

取消会停止本机的绑定流程。若浏览器已完成登录，下次运行 `hoopa ring login` 时可能仍会显示同一网络。若选错网络，请在等待确认时另开终端运行 `hoopa ring logout`，然后重新登录。

没有 TTY 或使用 `--json` 时，登录命令会立即返回。在浏览器完成登录后，再次运行 `hoopa ring login` 或 `hoopa ring login --json` 查看候选网络，并运行 `hoopa ring login --confirm-tailnet <tailnet-id> --operation-id <operation-id>`，填入已核实的 StableID 和同一次响应中的 `operation_id`。常规状态只显示登录阶段和操作 ID。状态和日志均不记录一次性链接或认证密钥。入站访问仍需单独授权。

### 选择入站期限

临时 TCP Gate 沿用 `hoopa ring open`。仅指定 443 端口不会启用 HTTPS。使用长期服务时，先审阅 `hoopa ring apply --dry-run --json`，再用 `hoopa ring apply` 提交符合条件的入站变更。独立纯入站主机无需 Mihomo。Ring 获得授权后，查看 `hoopa ring service plan NAME --json`，核对目标与来源后才用 `--confirm-long-lived` 批准续期。HTTPS 还须通过 `--confirm-fqdn` 确认已核对的完整域名，临时 Gate 也一样。

参阅[配置与批准示例](docs/LINUX-SSH.zh-CN.md#批准-ring-长期服务或预览临时-https-gate)和[就绪检查、恢复与已有 T3 路由](docs/RING-SERVICES.zh-CN.md)。

### 分层诊断、实时监控与隔离计量

```sh
hoopa route set daily --ring auto --ring-domain db.corp.internal
hoopa apply --dry-run
hoopa apply
hoopa ring up --mode outbound-only --for 2h
hoopa ring login   # up 返回 needs_login 时执行
hoopa ring status --require-ready --json
hoopa ring peers --json
hoopa ring ping build --method disco --samples 5 --json
hoopa ring netcheck --standalone --json
hoopa ring doctor --peer build --port 22 --route daily --json
hoopa ring watch --peer build --json
hoopa ring history --peer build --since 2h --json
hoopa ring logs --lines 100
hoopa ring inbound enable --for 30m
hoopa ring open demo --target 127.0.0.1:8080 --port 18080 --allow-peer n-admin --ttl 30m
hoopa ring extend demo --ttl 45m
hoopa ring audit --json
hoopa ring close demo
hoopa ring lockdown
hoopa ring unlock
```

- **六态路径判定与 15 条确定性根因规则**：将 Peer 传输路径准确划分为 `direct`、`peer_relay`、`derp`、`derp_likely`、`idle` 与 `unknown`，附带观测时间、证据来源与置信度（绝不凭 Home DERP 误判正在走中继）；区分冷启动 Disco 预热与真实路径退化；提供 L0–L6 + Relay 分层诊断，其中 L6 路由探测默认执行安全零载荷 TCP 握手校验（对 `:22` 等任意端口如实报告 `application_outcome: "inconclusive_no_app_probe"`）。
- **受安全态约束的诊断边界**：当 Ring 处于 `stopped`、`lockdown`、定时窗外、`inbound-only`、`relay-only` 或 `inbound+relay` 状态时，任何诊断命令都绝不会唤醒插件或发出主动出站探测，仅返回显式带时间戳的缓存或被动观测结果。
- **作用域事件、脱敏告警与零重复计费**：通过 `hoopa events list --scope-kind ring|ring_peer|gate` 查看 Ring 与历史 Gate 事件。按需开启 `diagnostics.alerts` 后，去重且经字段白名单脱敏的 `ring_*` 告警（`ring_control_disconnected`、`ring_peer_unreachable`、`ring_path_degraded`、`ring_path_flapping`、`ring_latency_high`、`ring_key_expiring`、`ring_observation_gap`、`ring_plugin_failed`、`ring_relay_unavailable`、`ring_gate_expiring`）走现有 `config/notify.yaml` 通道。Ring 流量计数与 Mihomo 订阅用量严格隔离，绝不重复计费。

详见 [Ring 配置契约](specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md)、[CLI 与退出码契约](specs/006-hoopa-ring-cross-platform/contracts/cli-and-exit-codes-v6.md)以及 [Control API v2 契约](specs/006-hoopa-ring-cross-platform/contracts/control-api-v6.md)。

## 从 v0.3 升级（破坏性迁移指南）

Hoopa v1.0 正式退役 v0.3 的外部 `tailscaled` 编排（`config/tailscale.yaml`、宿主机 `tailscale serve`、Exit Node、子网路由、HTTP/HTTPS/路径 Serve 以及附加 Mihomo `type: tailscale` 出站），并内置强制清理互锁（无 `--force` 绕过参数），确保升级后不会在后台遗留未关闭的旧版 Serve 暴露。

请按以下 **4 步安全升级路径**操作：

1. **在过渡版 v0.3 上封存并关闭旧暴露**：
   先在 v0.3 过渡版本上运行 `hoopa gate close --all --seal-migration`，封存新 Gate 创建、关闭仅由 Hoopa 拥有的 Serve 映射、独立复核 Serve 清空状态并写入一次性 `cleanup_receipt`。停用旧版自启后，执行 `hoopa daemon stop --with-core`。
2. **安装 v1.0 程序与按需插件**：
   安装 v1.0 `hoopa`（见[安装预编译包](#安装预编译包)），按需执行 `hoopa deps install hoopa-ring`（托管代理路由同时保留或安装官方 Mihomo）。
3. **离线预览并执行迁移**：
   确认新旧守护进程均已停止后，运行：
   ```sh
   hoopa ring migrate --dry-run [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX]
   hoopa ring migrate --apply   [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX]
   ```
   对每一条检测到的旧宿主机共存路由显式提供 `--coexistence-route ROUTE=auto|off`，只要有任一路由转为 `auto` 即需显式提供 `--magic-dns-suffix <tailnet>.ts.net`（缺失时以退出码 3 返回 `ring_suffix_required`）。迁移绝不直接复制旧 `tailscaled.state`，v1.0 会在 `state/ring/node/` 中建立干净的新身份。
4. **发布配置并完成首次入网**：
   启动 v1.0 守护进程（`hoopa daemon run` 或 Linux 上的 `hoopa service start`），运行 `hoopa apply`，再显式执行 `hoopa ring up`（若返回 `needs_login`，参见 [Ring 首次登录](#ring-首次登录)）。

**已退役入口与只读历史兼容**：
- `hoopa tailscale ...`、`hoopa gate ...` 及 `hoopa doctor --tailscale` 均 Fail-Closed 返回**退出码 `3`（`migration_required`）**并附带安全迁移提示。
- 旧版鉴权 Gate/Tailscale HTTP 接口返回 **HTTP `410 Gone`（`migration_required`）**。
- 历史 `gate` 事件仍可通过 `hoopa events list --scope-kind gate` 与 `GET /v1/events?scope_kind=gate` 只读查询（v1.0 不再写入任何新的 `gate` 作用域事件；SQLite 带校验备份事务式从 schema `1` 升级至 `2`）。

## v0.2 用量计量、订阅健康与告警

从 `v0.1`–`v0.3` 升级时，可直接沿用原有配置启动守护进程（v1.0 启动时会带校验备份事务式将 SQLite 计量库从 schema `1` 升级至 `2`，在保留历史只读 `gate` 事件的同时支持 `ring` / `ring_peer` 作用域）。以下命令可按路由查看本周用量，并查询配额、健康状态和事件，不会触发订阅刷新。

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

用 `hoopa events show <event-id> --json` 查看告警详情，用 `hoopa events list --scope-kind ring|ring_peer|gate` 按作用域筛选 Ring 或历史 Gate 事件。

### CLI

[v0.2 CLI 契约](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md)定义了以下命令（v1.0 增补了 `--scope-kind ring|ring_peer|gate`）。

```text
hoopa usage [summary | by-route | by-pool | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--tz utc|local] [--top <n>]
  [--trend hourly|daily] [--raw-bytes] [--export-csv] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--pool <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa breaker [list [--offline] | reset <target>] [--json]
hoopa events [list [--scope-kind route|subscription|pool|core|ring|ring_peer|gate] | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

用量窗口默认按 UTC 自然日、周一开始的自然周和自然月划分；`--tz local` 借助小时桶聚合本地时区边界（`metering.retention_hourly_days` 支持放宽至 `93` 天，超出小时桶覆盖的历史区间诚实说明回退至 UTC 日桶）。`--compare` 对比所选类型中最近两个已结束的周期。`--from` 和 `--to` 自定义范围不在 CLI 契约内。

使用 `--offline` 时，用量、配额、健康状态和事件查询仅读取已发布的 `state/telemetry-ro.db` 快照，读取端零文件系统写入。`health check`、`notify channels` 和 `notify test` 要求守护进程正在运行。

### 默认设置与出站请求

- **外部定时监控与流量风控默认关闭，需主动启用。** 沿用原有工作目录时，Hoopa 会启动本地计量和事件记录，不会自行发起任何外部网络请求。定时订阅刷新、全灭检测、GFWList 刷新、GeoData 刷新、Rule-Set 刷新、双向异常流量风控以及 Ring 主动探测/告警默认均为关闭状态（`health.refresh.enabled: false`、`health.outage.enabled: false`、`gfwlist.refresh.enabled: false`、`core.geodata_sources.refresh.enabled: false`、规则集 `refresh.enabled: false`、`auto_apply: false`、`metering.guardrails.enabled: false` 且默认 `action: alert`、`diagnostics.active_probes: false`、`diagnostics.alerts: false`）。显式开启 `action: reject` 自动熔断后，多目标分流路由仅将超限 Pool 或代理目标切为 `REJECT`（保留 `DIRECT` 直连），`pinned` 专口整口切为 `REJECT` 并断开活跃连接、留存 Top 域名/进程证据快照，绝不静默回退 `DIRECT`，支持 TTL 到期恢复与 `hoopa breaker reset <target>` 手动解除。
- **全灭检测至少需要两个独立探测目标。** 定时检测和手动 `health check --outage` 都要求至少两个独立目标直连返回 HTTP `200` 或 `204`，之后才探测路由候选节点。直连检查不跟随任何重定向。`health.outage.allow_loopback_targets: false` 为默认值，Hoopa 会拒绝回环目标，并在建立连接时拒绝实际对端 IP 为回环地址或未指定地址的连接。使用本地测试夹具时可显式启用回环目标。
- **外部 Webhook 渠道需主动启用。** 权限为 `0600` 的 `config/notify.yaml` 只保存 Webhook URL、签名密钥和请求头的引用。按渠道需要使用 `url_file`、`secret_file` 和 `headers_file` 指向各自独立的 `0600` 私有文件。告警投递和测试发送均不跟随重定向，且标准输出、标准错误、日志和事件历史均严格脱敏密钥、Ring 认证 URL、原始端点与私密标识。详见 [v0.2 通知配置架构](specs/002-metering-health-alerts/contracts/config-schemas-v2.md) 与 [v1.0 Ring 通知脱敏规范](specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md#notification-scopes-and-redaction)。

### 报告的计量范围

- **用量**总计来自 Mihomo 累计字节计数器，并分别展示代理、`DIRECT` 和未归因的流量。`by-route` 保持入口路由口径，`by-pool` 按目标出口策略组（`hoopa-pool::*` / `hoopa-route::*` / `DIRECT`）归因。终端文本默认以可读单位（`KiB`/`MiB`/`GiB`）展示 `UP / DOWN / TOTAL / CONNS`（`observed_conns` 为采样观测连接数；传 `--raw-bytes` 查看精确字节，`--json` 保持 `v1` 原始字节契约不变）。外部路由显示 `unknown`，原因为 `external_route`。内核替换和守护进程停机均记录明确的采集缺口，例如 `core_replaced_tail` 和 `daemon_downtime`。Ring 的 Peer、Gate 与 Relay 计数与 Mihomo 订阅用量严格分离，绝不重复计费。
- **配额**估算分别展示服务商报告的用量和 `raw_local_delta_bytes`。共享状态未知（默认）或显式使用 `hoopa sub add --shared true` 声明多设备共享时，均报告 `local_delta_is_lower_bound: true`。使用 `--shared false` 声明仅单设备使用。当缺少远端 `Subscription-Userinfo` 时，可通过 `metering.guardrails.local_monthly_budgets` 配置本地月预算作为预警基线。
- **健康**报告分别展示套餐配额、订阅刷新健康、实时节点可用性与 Ring 传输健康，并同时覆盖订阅、路由、命名出口池（`pool_outage`）与 Ring Peer。缺少有效探测证据时，节点可用性显示 `unknown`，原因为 `no_probe_evidence`。刷新失败时保留最近一次有效的订阅缓存。

## 为什么做 Hoopa？

以 Clash Verge Rev 为代表的桌面代理客户端在单人桌面场景非常成熟，但在无头 Linux SSH 开发机和 macOS 终端工作流中同时运行多个会话、容器、自动化任务或并发编程任务时，传统单入口桌面客户端和单端口命令行脚本都会遇到明显瓶颈。

Hoopa 旨在补齐这一空白，核心特征包括：

- **坚持官方原生数据面与轻量按需插件**：绝不魔改或锁死定制内核；轻量 Go `1.27.4` 主程序零 Tailnet 依赖，编排官方原生 Mihomo `v1.19.36` 与已有外部代理，仅在需要私有 Tailnet 时按需安装伴生插件 `hoopa-ring`。
- **逻辑路由（Route）为一等公民**：把已有外部代理、多份 Mihomo 订阅与多监听端口、命名出口池及可选 `hoopa-ring` Peer 路由纳入同一张路由表，让多个并发会话独立选路、互不干扰。
- **默认 Fail-Closed 安全护栏**：分层配置编译叠加变更前校验与运行态回滚；锁定出口与受保护 Ring 匹配失效时明确拒绝，绝不静默回退 `DIRECT` 或其他地区，同时提供三开关隔离、持久化 `lockdown` 与零重载切换。
- **终端优先、零工具链绑定**：支持当前终端会话一键启停与切换代理（关闭时精确恢复原环境变量），一键输出 Shell、Node、Docker、dotenv/IDE 与可复用 `exec` 包装片段，并通过配置化的 `env.profiles` 干净适配任意外部工具。

## 架构总览

```text
  [上游代理源]     多份 Mihomo 订阅缓存  +  已有外部本地代理  +  可选 hoopa-ring (Tailnet)
        │
        ▼
  [分层策略编译]   本地白/拒/黑名单 + GFWList + 受控开源规则集 + 命名出口池 DAG
                   Ring 保护前缀与别名 (mihomo -t · Fail-Closed · 回滚)
        │
        ▼
  [数据面转发]     官方原生 Mihomo v1.19.36 (规则分流 / 锁定出口 Listeners)
                   + 外部代理直通
                   + 可选按需 hoopa-ring (tsnet Peer TCP · 限时入站 Gate · 可选私有 Peer Relay)
        │
        ▼
  [Hoopa 控制面]   轻量 Go 1.27.4 主程序 (零 tailscale.com 依赖)：
                   CLI · 用户级守护进程 · 本地回环鉴权 Control API (/v1/* 与 /v2/ring/*)
                   SQLite v2 计量 · 健康检查 · 分层诊断 · Ring 协调器 · 告警通知
        │
        ▼
  [客户端]         终端 Shell env · 可扩展启动 Profile · JSON / NDJSON · 可选 hoopa.nvim / TUI
```

## 计划中的版本

> **项目状态** — 本分支在 `v0.1`–`v0.3` 基础上实现了 `v1.0` 里程碑（`006-hoopa-ring-cross-platform`）：Linux（`amd64`、`arm64`）与 macOS（`arm64`、`amd64`）双平台对等支持、带三开关默认全关管控的按需伴生插件 `hoopa-ring`、L0–L6 + Relay 分层诊断、SQLite v1→v2 隔离计量以及安全的 v0.3 迁移互锁。原生平台支持仅对在 Tier 3 真机通过验证的目标声明；按需授权的 Tier 4 真实 Tailnet 验收单独报告。

| 版本 | 阶段重点 |
| --- | --- |
| **[v0.3](docs/ROADMAP.zh-CN.md#v03--通用扩展配置分层诊断与用户态-tailscale)** | 历史里程碑：通用启动 Profile 与 `env.profiles`、分层 `doctor`，以及初版外部 `tailscaled` 编排（已在 v1.0 中经安全迁移互锁退役）。 |
| **[v1.0](docs/ROADMAP.zh-CN.md#v10--hoopa-ring-按需插件严格安全管控深度诊断与-linuxmacos-双平台对等交付)** | 按需伴生插件 `hoopa-ring`（`hoopa ring`）、三开关安全管控与锁定/定时窗、L0–L6 + Relay 诊断、v0.3 迁移互锁与 Linux/macOS 双平台对等交付。 |
| **[Future](docs/ROADMAP.zh-CN.md#future--按需扩展)** | 按需评估 Windows 原生支持、薄前端 `hoopa.nvim`、独立 Go TUI 和轻量 Web 控制台。 |

详细交付项与验收标准见 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)。

## 明确不做（Non-Goals）

- 不魔改或自研 Mihomo 或 Tailscale 数据面内核，绝不在主程序 `hoopa` 中链接 `tailscale.com`。
- 不提供 Tailnet Exit Node、子网路由（`accept_routes`）、公网 Tailnet Funnel、宿主机 TUN/VPN 网卡或自动编排外部系统 `tailscaled`。
- 不做重型桌面 GUI 客户端（Electron / Tauri）。
- 不硬编码私人/特定厂商工具适配、不内置 AI 接口协议、不接管应用凭证。
- 锁定出口或受保护 Ring 匹配失效时绝不静默回退到 `DIRECT` 或其他路由，普通代理请求绝不自动唤醒处于 `stopped` 状态的 Ring。

## 相关文档与开发规范

- [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md) · [Product Requirements Document (English)](docs/PRD.md)
- [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md) · [Product Roadmap (English)](docs/ROADMAP.md)
- [Linux SSH 与 macOS 安装及迁移指南（简体中文）](docs/LINUX-SSH.zh-CN.md) · [Setup & Migration Guide (English)](docs/LINUX-SSH.md)
- [故障恢复指南（简体中文）](docs/RECOVERY.zh-CN.md) · [Recovery Guide (English)](docs/RECOVERY.md)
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
