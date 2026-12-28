# 贡献与开发规范（Contributing Guide）

[English](CONTRIBUTING.md) · 简体中文 · [返回 README](README.zh-CN.md)

感谢参与 Hoopa 的开发与共建！本文档约定项目的分支策略、提交规范、防误提交护栏与评审标准，确保 `main` 分支始终干净、可复现、不被临时修改或危险操作破坏。

---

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
  - `feat/<topic>` — 新产品功能（如 `feat/v0.1-route-compiler`）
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
  - 要求 CI 状态检查全部通过（后续接入 `go vet`、`go test -race`、linter 与文档链接检查）；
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

Hoopa 涉及代理配置、订阅链接与告警通知，**仓库洁净度同时也是安全底线**：

- **临时验证工具绝不入库**：
  - 一次性探测脚本、环境摸底原型、临时调试文件应放在仓库外（或已忽略的本地暂存目录），**严禁提交到正式分支或混入正式发布**。
- **严禁提交任何敏感信息与本机隐私**：
  - 订阅链接、下载的订阅 YAML、节点明细、钉钉/Webhook 令牌（如 `access_token=`、`SEC...`）、`.env`、私钥、SQLite 流量数据库或本机绝对路径，一律禁止暂存与提交。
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
`core`、`compiler`、`routes`、`env`、`meter`、`doctor`、`notify`、`guard`、`nvim`、`docs`、`repo`

### 写作约定
- 标题简明扼要（建议 ≤ 72 字符，**钩子硬上限 ≤ 100 字符**），冒号后接非空具体动作（如 `feat(env): restore prior variables on session off`）。
- **原子提交**：一个 commit 只做一件逻辑完整的事，避免把格式调整、文档重写与功能实现混在同一个提交里。

---

## 六、开发、测试与文档规范

- **需求边界对齐**：所有功能变更应对齐 [docs/PRD.zh-CN.md](docs/PRD.zh-CN.md) 与 [docs/ROADMAP.zh-CN.md](docs/ROADMAP.zh-CN.md)，避免静默越界（如魔改 Mihomo 内核或悄悄跨出口回退）。
- **Go 代码基线**（自 `v0.1` 启动）：
  - 模块路径统一全小写 `github.com/poryatlas/hoopa`，内部领域包收敛于 `internal/`，不建顶层 `pkg/`；
  - 使用 `gofmt` / `goimports` 保持格式统一；
  - 提 PR 前本地通过 `go vet ./...` 与 `go test -race ./...`，依赖和命令见 [v0.2 验证指南](specs/002-metering-health-alerts/quickstart.md)。[CI](.github/workflows/ci.yml) 对每个目标为 `main` 的 PR 运行包含 Bash、Zsh 和 Fish 的 Tier 1 测试。专用任务会校验官方 Mihomo `v1.19.36` 的校验和，将其安装到 `/bin/mihomo`，并运行 Tier 1 和 Tier 2 的完整测试。
  - 默认测试必须离线可复现，涉及外网或真实 Agent 的测试通过显式开关/tag 隔离。
- **验证证据诚实标注**：
  - 按 [PR 模板](.github/PULL_REQUEST_TEMPLATE.md)区分离线单元及夹具测试、外网实测和真实 AI Agent 验证，如实说明验证范围。
- **文档语言与防漂移约定**：
  - 顶层门面与治理文档（`README`、`docs/PRD`、`docs/ROADMAP`、`CONTRIBUTING`）采用英文主文档 + `.zh-CN.md` 同步维护，并由 CI 自动校验相对链接与锚点；
  - 后续新增的内部深度工程设计或 ADR（如 `docs/architecture/`、`docs/adr/`）允许采用单一主语言编写，避免高频迭代期产生双语同步负担与内容漂移。
- **安全上报**：
  - 遵循 [SECURITY.md](SECURITY.md)，严禁在公开 Issue 或 PR 中粘贴真实订阅链接、节点凭据或 Webhook 令牌。

### Linux 发布构建

在 Linux amd64 或 arm64 工作树中运行 `scripts/package-linux.sh`。构建需要 Go、Python 3、Git、GNU tar、gzip、coreutils 和 `file`。脚本从 `HEAD` 提取已提交的源码和仓库内的依赖，向 `dist/` 写入两个静态二进制压缩包和 `SHA256SUMS`。第一个可选参数指定输出目录，第二个参数可检查候选标签与 `hoopa --version` 是否一致，检查过程不会创建标签。

推送到 `main`、提交涉及打包的 PR 或手动运行 [Linux binaries 工作流](.github/workflows/linux-binaries.yml) 都可生成预览包。打标签前请确认目标提交的 CI 结果、完成[路线图](docs/ROADMAP.zh-CN.md)中的实网验收并更新 CLI 版本。在已合入 `main` 的提交上推送与版本一致的 `vX.Y.Z` 标签后，工作流会创建附带两个压缩包和校验文件的**发布草稿**。维护者审核草稿与验证记录后再手动发布。

---

## 七、开源协议

本项目采用 **[MIT License](LICENSE)**，所有向本仓库提交的贡献均默认按 MIT 协议授权。
