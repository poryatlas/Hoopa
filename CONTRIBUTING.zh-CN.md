# 贡献与开发规范（Contributing Guide）

[English](CONTRIBUTING.md) · 简体中文 · [返回 README](README.zh-CN.md)

感谢参与 Hoopa 的开发与共建！本文档约定项目的分支策略、提交规范、防误提交护栏、Go `1.27.4` 双模块隔离规则与四层诚实验证标准，确保 `main` 分支始终干净、可复现、不被临时修改或危险操作破坏。

---

**007 · v1.0 入站扩展（开发中）**　默认关闭。临时 Gate 仍默认 TCP，最长 12 小时。显式登记并批准的服务使用可撤销的有限授权。两种入口均可选择单目标 HTTPS。取证须确认绑定节点的完整域名，该名称会写入公开证书透明度日志。仅限 Tailnet，保留已有配对。 [范围与验收](specs/007-ring-https-services/spec.md)

## 一、本地快速启用防呆钩子（推荐）

克隆仓库后，执行一次命令即可启用仓库自带的轻量 Git 钩子：

```sh
git config core.hooksPath .githooks
```

这组钩子采用纯 POSIX `sh` 编写、零外部依赖，提交前会自动检查：
- **禁止误向 `main` 分支直接提交**（仅在极少数初始化或维护发布场景下，允许显式传 `HOOPA_ALLOW_MAIN=1` 放行）。
- **校验作者与提交者身份合法性**（拦截空值、占位/本机默认邮箱，并支持通过本机私有配置 `hoopa.allowedEmailPattern` 限制允许的邮箱规则）。
- **禁止存在行尾空白异常或未解决冲突标记**（`git diff --cached --check`）。
- **拦截常见临时文件、本地数据库、订阅 YAML 及 Webhook/代理敏感凭据**。
- **校验 Commit Message 是否符合 Conventional Commits 规范**。

---

## 二、分支策略与 `main` 分支保护

本项目采用社区主流的 **GitHub Flow（短生命周期功能分支 + PR 合并）**：

- **`main` 永远保持干净、可构建、可发布**。禁止直接在 `main` 上开发功能、做探索性实验或直接改写提交历史。
- **按任务拉取短生命周期分支**（并行开发或 AI Agent 协作时优先使用独立 `git worktree`）：
  - `feat/<topic>` — 新产品功能（如 `feat/v1.0-ring-diagnostics`）
  - `fix/<topic>` — 缺陷修复（如 `fix/env-off-restore`）
  - `docs/<topic>` — 文档更新（如 `docs/prd-roadmap`）
  - `refactor/<topic>` — 不改变行为的内部重构
  - `test/<topic>` — 测试补强
  - `chore/<topic>` — 构建、CI、钩子或仓库杂项维护
- **合并入 `main`**：
  - 通过 Pull Request 并在检查通过后合并，推荐 **Squash and Merge**（或保持原子提交栈的 **Rebase and Merge**）。
  - 严禁对 `main` 执行强推（`git push --force`）。
- **GitHub 远端仓库保护规则建议（`main`）**：
  - 要求合并前必须经过 Pull Request；
  - 要求 CI 状态检查全部通过（`go vet`、`go test -race`、双模块离线检查与文档链接/锚点检查）；
  - 禁止强推与删除 `main` 分支。

---

## 三、提交人身份与隐私隔离规范

在工作机或共享开发机上参与公开开源项目时，建议通过以下组合彻底避免工作邮箱或非法身份误入公开历史：

1. **优先使用 GitHub `noreply` 隐私邮箱**：在 GitHub **Settings → Emails** 开启 *Keep my email addresses private* 与 *Block command line pushes that expose my email*，使用 `<ID>+<username>@users.noreply.github.com`。
2. **用 `~/.gitconfig` 的 `includeIf` 按目录自动隔离身份**：
   ```ini
   [includeIf "gitdir:~/oss/"]
     path = ~/.gitconfig-oss
   ```
   在 `~/.gitconfig-oss` 中配置开源仓库专用身份与邮箱白名单规则：
   ```ini
   [user]
     name = your-github-handle
     email = 12345678+your-github-handle@users.noreply.github.com

   [hoopa]
     allowedEmailPattern = @users\\.noreply\\.github\\.com$
   ```
3. **本地钩子自动护栏（不向仓库写入任何私有域名）**：
   - `.githooks/pre-commit` 默认拦截作者与提交者的空名称、`root`、非法邮箱格式以及 `@localhost` / `.local` / `.localdomain` / `example.com` 等本机默认或占位邮箱。
   - 在本机（仓库 `.git/config` 或 `~/.gitconfig-oss`）配置 `hoopa.allowedEmailPattern` 后，钩子会自动拦截任何不匹配该规则的邮箱（例如误继承的公司邮箱），且不在公开仓库暴露任何私有域名。
4. **提交签名（可选）**：欢迎使用 SSH / GPG 签名获得 `Verified` 徽章，但不作为强制作业要求，避免频繁换机器带来额外配置负担。

---

## 四、临时产物与敏感信息红线

Hoopa 涉及代理配置、订阅链接、私有 Tailnet 身份与告警通知，**仓库洁净度同时也是安全底线**：

- **临时验证工具绝不入库**：
  - 一次性探测脚本、环境摸底原型、临时调试文件应放在仓库外（或已忽略的本地暂存目录），**严禁提交到正式分支或混入正式发布**。
- **严禁提交任何敏感信息与本机隐私**：
  - 订阅链接、下载的订阅 YAML、节点明细、Tailnet 认证密钥、交互式登录 URL、Ring `state/ring/node/` 文件、钉钉/Webhook 令牌（如 `access_token=`、`SEC...`）、`.env`、私钥、SQLite 流量数据库或本机绝对路径，一律禁止暂存与提交。
- **每次提交前自检**：
  ```sh
  git status --short
  git diff --cached --stat
  git diff --cached --check
  ```

---

## 五、Commit Message 规范

采用社区标准的 **[Conventional Commits 1.0](https://www.conventionalcommits.org/)** 格式：

```text
<type>(<可选-scope>): <简明祈使句摘要>

[可选正文：说明为什么这么改，而不只是改了什么]

[可选脚注：如 Closes #123 或 BREAKING CHANGE: ...]
```

### 允许的 Type
| Type | 说明 |
| --- | --- |
| `feat` | 面向用户的产品新功能 |
| `fix` | 缺陷修复 |
| `docs` | 仅文档变更（`README`、`docs/`、注释） |
| `refactor` | 不改变外部行为的代码重构 |
| `test` | 新增或修正测试 |
| `perf` | 性能或资源占用优化 |
| `build` | 构建系统、Go 模块或打包配置 |
| `ci` | CI 流水线与自动化脚本 |
| `chore` | 仓库维护（钩子、`.gitignore` 等） |
| `revert` | 回退历史提交 |

### 推荐 Scope
`core`、`compiler`、`routes`、`ring`、`deps`、`platform`、`migration`、`env`、`meter`、`doctor`、`notify`、`guard`、`nvim`、`docs`、`repo`

### 写作约定
- 标题简明扼要（建议 ≤ 72 字符，**钩子硬上限 ≤ 100 字符**），冒号后接非空具体动作（如 `feat(ring): enforce three-way relay revocation before sleep`）。
- **原子提交**：一个 commit 只做一件逻辑完整的事，避免把格式调整、文档重写与功能实现混在同一个提交里。

---

## 六、开发、双模块隔离与四层诚实验证

- **需求边界对齐**：所有功能变更应对齐 [docs/PRD.zh-CN.md](docs/PRD.zh-CN.md) 与 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)，避免静默越界（如魔改 Mihomo 内核、引入 Exit Node 或宿主机 TUN/VPN、在主程序 `hoopa` 中链接 `tailscale.com` 或悄悄跨出口回退）。可选 Neovim 前端位于 `clients/nvim/`，统一命名为 **`hoopa.nvim`**。
- **Go `1.27.4` 与双模块隔离规范**：
  - 两个 Go 模块均固定使用 **`go 1.27.4`**。所有 Go 命令均需保持 **`GOWORK=off`**，且**严禁创建 `go.work` 或 `go.work.sum`**（`scripts/offline-gate.sh` 会直接拒绝）。
  - **根控制面模块（`github.com/poryatlas/hoopa`）**：内部领域包收敛于 `internal/`（不建顶层 `pkg/`），离线 `-mod=vendor` 构建，且在 `go.mod`、`vendor/modules.txt`、测试代码与产出二进制中必须保持**零 `tailscale.com` 与零 `plugins/hoopa-ring` 引用或替换**。
  - **可选伴生插件模块（`plugins/hoopa-ring/`，`github.com/poryatlas/hoopa/plugins/hoopa-ring`）**：使用 `GOWORK=off`、`-mod=readonly`、`go mod verify` 与独立预热缓存 `RING_GOMODCACHE` 独立构建，以裁剪发布标签（`ts_omit_*`）链接 `tailscale.com@v1.106.8`。
  - 跨模块共享 IPC 契约与合成金标位于 `contracts/ring/v2/`，需由两个模块共同校验。
  - 使用 `gofmt` 保持两个模块格式统一（根模块 `gofmt -l cmd internal` 及 `plugins/hoopa-ring` 内部）。

### 四层诚实验证模型

请按 [v1.0 Hoopa Ring 与跨平台验证指南](specs/006-hoopa-ring-cross-platform/quickstart.md)执行，并在 PR（参考 [PR 模板](.github/PULL_REQUEST_TEMPLATE.md)）中分层如实报告验证证据；未执行的层级必须明确标注**未验证**。

| 层级 | 验证范围与权威命令 |
| --- | --- |
| **Tier 1 — 离线单元、契约、金标与迁移门禁** | 运行 `RING_GOMODCACHE="$RING_GOMODCACHE" scripts/offline-gate.sh`（校验 Go `1.27.4`、无 `go.work`、根模块零 `tailscale.com`、`gofmt`、`go vet`、分 OS `scripts/check-test-evidence.py --mode tier1 --os linux\|darwin` 根模块 `-race` 测试、插件默认与发布标签 `-race` 测试及四目标 `CGO_ENABLED=0` 交叉编译与 `go version -m` 校验），并运行 `BASELINE_HOOPA=/path/to/pre-006-hoopa scripts/bench-footprint.sh` 核验 SC-001 体积/冷启动/RSS 预算。[CI](.github/workflows/ci.yml) 同时在每次目标为 `main` 的 PR 上执行 Bash/Zsh/Fish 测试与 Markdown 链接/锚点校验。 |
| **Tier 2 — 隔离本地多进程集成** | 使用真实 `hoopa`、官方未修改 Mihomo `v1.19.36`、发布标签 `hoopa-ring` 及仅回环的 `plugins/hoopa-ring/cmd/hoopa-ring-lab-control`，零公网访问。使用 `scripts/check-test-evidence.py --mode tier2 --os linux\|darwin` 与 `--mode tier2-ring` 核验。 |
| **Tier 3 — Linux 与 macOS 双平台真机主机验收** | 在每个声称支持的目标硬件上原生运行：**Linux（`amd64`、`arm64`）**在 `netns-lo-only` 隔离命名空间下执行（`scripts/check-test-evidence.py --mode tier3-linux`），**macOS（`arm64`、`amd64`）**在 `loopback-control+socket-audit` 隔离下执行（`scripts/check-test-evidence.py --mode tier3-darwin`）。交叉编译与 Rosetta **绝不**等同于原生验证。 |
| **Tier 4 — 按需授权的外网与真实 Tailnet 验证** | 经明确授权的手动验证，覆盖真实订阅、真实 Tailnet（含三节点 Peer Relay 与真实 NAT/DERP 行为）、真实钉钉/Webhook 或真实 AI Agent。未在真实环境实际执行，绝不宣称通过 Tier 4。 |

- **文档语言与防漂移约定**：
  - 顶层门面、运维与治理文档（`README`、`docs/PRD`、`docs/ROADMAP`、`docs/LINUX-SSH`、`docs/RECOVERY`、`docs/RELEASE-NOTES`、`CONTRIBUTING`）采用英文主文档 + `.zh-CN.md` 同步维护，并由 CI 自动校验相对链接与标题锚点；
  - 内部深度工程规格或 ADR（如 `specs/`、`docs/architecture/`、`docs/adr/`）允许采用单一主语言编写，避免高频迭代期产生双语同步负担与漂移。
- **安全上报**：
  - 遵循 [SECURITY.md](SECURITY.md)，严禁在公开 Issue 或 PR 中粘贴真实订阅链接、Tailnet 认证密钥、节点凭据或 Webhook 令牌。

### 双平台构建与发布校验

- **四目标编译与元数据核验（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`darwin/amd64`）**：`scripts/offline-gate.sh` 使用 `CGO_ENABLED=0` 为全部四个 v1.0 目标交叉构建 `hoopa`（根模块 `-mod=vendor`，通过 `go version -m` 校验零 `tailscale.com` 元数据）与 `hoopa-ring`（插件模块 `-mod=readonly` + 发布裁剪标签，校验包含 `tailscale.com v1.106.8`）。
- **四目标发布归档（`scripts/package-release.sh`）**：准备 Go `1.27.4`、Python 3、Git、GNU/BSD tar、gzip、coreutils/`shasum` 与 `file`，运行 `RING_GOMODCACHE="$RING_GOMODCACHE" scripts/package-release.sh dist [vX.Y.Z]` 从 `HEAD` 已提交源码打包 `linux/amd64`、`linux/arm64`、`darwin/arm64` 与 `darwin/amd64`。脚本会**先**以 13 个 `ts_omit_*` 发布裁剪标签构建并打包全部四个 `hoopa-ring` 伴生插件（排除测试辅助 `hoopa-ring-lab-control`），再通过 `-ldflags` 将已校验的归档与可执行文件 SHA-256 摘要注入主程序 `hoopa`、核验 `hoopa` 零 `tailscale.com` 依赖，并输出全部 8 个 `.tar.gz` 压缩包与 `SHA256SUMS` 至 `dist/`。[Release binaries 工作流](.github/workflows/linux-binaries.yml) 调用 `scripts/package-release.sh` 在 `main` 推送时产出预览包、在四平台原生 Runner 上完成安装冒烟校验，并在匹配的 `vX.Y.Z` 标签上生成发布草稿。
  本地预览使用 `scripts/package-release.sh --working-tree dist`，不附发布标签。主程序与插件共用根据暂存构建输入计算的临时 Git 树标识，主程序归档在 `BUILD-INFO` 中记为 `source_tree`。正式构建仍使用已提交的修订。
- **v0.3 迁移过渡包**：`scripts/package-transition.sh` 用于构建带有 `hoopa gate close --all --seal-migration` 的受控过渡版本，供 v0.3 → v1.0 迁移演练与封存使用；由于 v1.0 已移除 `internal/tailscale/` 并退役 `hoopa gate`，复现该过渡封存二进制时必须在**退役前提交**（`internal/tailscale/` 移除之前）上运行 `scripts/package-transition.sh`。
- **诚实发布声明**：为任意 OS/架构晋级正式发布标签前，必须在该目标真机上完成 Tier 1–3 验证（未实测目标显式标注为预览/未验证），并将 Tier 4 实网结果单独报告。

---

## 七、开源协议

本项目采用 **[MIT License](LICENSE)**，所有向本仓库提交的贡献均默认按 MIT 协议授权。
