# Contributing to Hoopa

English · [简体中文](CONTRIBUTING.zh-CN.md) · [Back to README](README.md)

Thank you for contributing to Hoopa! This document defines our branch workflow, commit rules, secret/temporary-file guardrails, and review standards so `main` stays clean, reproducible, and safe at all times.

---

## 1. Quick Setup (Recommended Local Guardrails)

After cloning, enable the repository's lightweight Git hooks once:

```sh
git config core.hooksPath .githooks
```

These POSIX `sh` hooks require zero external dependencies and automatically check:
- **No accidental direct commits to `main`** (can be explicitly bypassed only for rare maintainer bootstrap/release commits via `HOOPA_ALLOW_MAIN=1`).
- **Valid author & committer identity** (rejects empty/placeholder/host-local emails, and optionally enforces your local `hoopa.allowedEmailPattern`).
- **No whitespace errors or merge conflict markers** (`git diff --cached --check`).
- **No staged temporary files, databases, subscription YAMLs, or obvious webhook/proxy secrets**.
- **Valid Conventional Commits message headers**.

---

## 2. Branching & Protecting `main`

We follow **GitHub Flow (short-lived branches + Pull Requests)**:

- **`main` is always clean and green.** Never implement features, test experiments, or push unverified changes directly to `main`.
- **Use short-lived topic branches** (or isolated `git worktree` checkouts for parallel tasks):
  - `feat/<topic>` — new product features (e.g., `feat/v0.1-route-compiler`)
  - `fix/<topic>` — bug fixes (e.g., `fix/env-off-restore`)
  - `docs/<topic>` — documentation updates (e.g., `docs/prd-roadmap`)
  - `refactor/<topic>` — behavior-preserving internal cleanup
  - `test/<topic>` — test coverage improvements
  - `chore/<topic>` — build, CI, hooks, or tooling maintenance
- **Merging into `main`**:
  - Prefer **Squash and Merge** (or **Rebase and Merge** for clean atomic stacks) via Pull Request after checks pass.
  - Never force-push (`git push --force`) to `main`.
- **Recommended GitHub Repository Protection Rules for `main`**:
  - Require a Pull Request before merging.
  - Require status checks to pass before merging (once CI is configured: `go vet`, `go test -race`, linter, doc link check).
  - Block force pushes and branch deletion on `main`.

---

## 3. Author & Committer Identity Hygiene

To avoid leaking corporate or private emails into public Git history across shared workstations:

1. **Prefer GitHub `noreply` email**: Enable *Keep my email addresses private* and *Block command line pushes that expose my email* in GitHub **Settings → Emails**, and use `<id>+<username>@users.noreply.github.com`.
2. **Isolate open-source directories via `~/.gitconfig` `includeIf`**:
   ```ini
   [includeIf "gitdir:~/oss/"]
     path = ~/.gitconfig-oss
   ```
   Put your public GitHub handle, `noreply` email, and optional allowlist inside `~/.gitconfig-oss`:
   ```ini
   [user]
     name = your-github-handle
     email = 12345678+your-github-handle@users.noreply.github.com

   [hoopa]
     allowedEmailPattern = @users\\.noreply\\.github\\.com$
   ```
3. **Local Hook Enforcement (Zero Private Domains in Repo)**:
   - `.githooks/pre-commit` always blocks empty, malformed, `root`, `@localhost`, `.local`, `.localdomain`, and `example.com` identities for both author and committer.
   - Setting `hoopa.allowedEmailPattern` locally (in `.git/config` or `~/.gitconfig-oss`) enforces that only your approved public email pattern can be committed — without hardcoding any private or corporate domain into this repository.
4. **Commit Signing (Optional)**: SSH or GPG commit signing is welcomed for `Verified` badges, but not required for contributing.

---

## 4. Temporary Files & Secrets Policy

Because Hoopa manages proxies, subscriptions, and webhook alerts, **repository hygiene is a security boundary**:

- **Keep temporary verification tools out of Git**:
  - One-off probes, scratch experiments, and throwaway prototypes must stay outside the repository (or inside gitignored scratch locations). They must **never** be committed to formal branches or included in releases.
- **Never commit secrets or private data**:
  - Subscription URLs, downloaded subscription YAMLs, node lists, DingTalk/Webhook tokens (`access_token=`, `SEC...`), `.env` files, private keys, SQLite usage databases, or machine-local absolute paths must never be staged.
- **Pre-commit sanity check** before committing:
  ```sh
  git status --short
  git diff --cached --stat
  git diff --cached --check
  ```

---

## 5. Commit Message Convention

We follow **[Conventional Commits 1.0](https://www.conventionalcommits.org/)**:

```text
<type>(<optional-scope>): <short imperative summary>

[optional body explaining WHY, not just WHAT]

[optional footer, e.g. Closes #123 or BREAKING CHANGE: ...]
```

### Allowed Types
| Type | Purpose |
| --- | --- |
| `feat` | User-visible product feature |
| `fix` | Bug fix |
| `docs` | Documentation only (`README`, `docs/`, comments) |
| `refactor` | Code restructuring without behavior change |
| `test` | Adding or updating tests |
| `perf` | Performance or resource-usage improvement |
| `build` | Build system, Go modules, or packaging |
| `ci` | CI workflows and automation |
| `chore` | Maintenance tasks (hooks, `.gitignore`, etc.) |
| `revert` | Reverts a previous commit |

### Suggested Scopes
`core`, `compiler`, `routes`, `env`, `meter`, `doctor`, `notify`, `guard`, `nvim`, `docs`, `repo`

### Guidelines
- Keep the header concise (recommended ≤ 72 characters, **hard limit ≤ 100 characters**), imperative, and non-empty after `: ` (e.g., `feat(env): restore prior variables on session off`).
- Keep commits **atomic**: one logical change per commit; avoid mixing unrelated formatting churn with logic changes.

---

## 6. Development, Testing & Documentation Standards

- **Scope Discipline**: Changes should map to [docs/PRD.md](docs/PRD.md) and [docs/ROADMAP.md](docs/ROADMAP.md). Avoid silent scope creep (such as custom Mihomo patches or silent failover across exits).
- **Go Quality Baseline** (starting from `v0.1`):
  - Module slug: `github.com/poryatlas/hoopa` (all-lowercase); keep domain packages under `internal/` rather than top-level `pkg/`.
  - Format with `gofmt` / `goimports`.
  - Run `go vet ./...` and `go test -race ./...` before opening a PR. Follow the [v0.2 verification guide](specs/002-metering-health-alerts/quickstart.md) for dependencies and commands. [CI](.github/workflows/ci.yml) runs Tier 1 with Bash, Zsh and Fish on every PR to `main`. A dedicated job installs checksum-verified official Mihomo `v1.19.36` at `/bin/mihomo` and runs both Tier 1 and Tier 2.
  - Keep unit/integration tests deterministic and offline by default; isolate live network tests behind explicit opt-in flags/build tags.
- **Honest Verification Evidence**:
  - Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md) to distinguish offline unit and fixture tests from live network or real AI agent verification.
- **Documentation Language Policy**:
  - Entry-point and governance docs (`README`, `docs/PRD`, `docs/ROADMAP`, `CONTRIBUTING`) are English-first with paired `.zh-CN.md` translations kept in sync and verified by CI link/anchor checks.
  - Future deep internal engineering specs or ADRs (e.g., `docs/architecture/` or `docs/adr/`) may use a single primary language to avoid unnecessary bilingual maintenance drift.
- **Security Disclosures**:
  - Follow [SECURITY.md](SECURITY.md) — never post live subscription URLs, node credentials, or webhook tokens in issues or PRs.

### Linux release builds

Run `scripts/package-linux.sh` from a Linux amd64 or arm64 checkout with Go, Python 3, Git, GNU tar, gzip, coreutils and `file`. It builds committed sources at `HEAD` using vendored modules, then writes two static archives and `SHA256SUMS` to `dist/`. An optional first argument changes the output directory. A second argument checks that a proposed tag matches `hoopa --version` without creating a tag.

The [Linux binaries workflow](.github/workflows/linux-binaries.yml) builds previews on pushes to `main`, packaging PRs and manual runs. Before tagging, verify the target commit's CI results, complete the live checks in the [roadmap](docs/ROADMAP.md) and update the CLI version. Pushing a matching `vX.Y.Z` tag on a commit reachable from `main` creates a **draft** with the two packages and checksums. Review the draft and verification evidence before publishing it manually.

---

## 7. Licensing

All contributions to Hoopa are licensed under the **[MIT License](LICENSE)**.
