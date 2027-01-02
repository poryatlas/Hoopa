# Contributing to Hoopa

English · [简体中文](CONTRIBUTING.zh-CN.md) · [Back to README](README.md)

Thank you for contributing to Hoopa! This document defines our branch workflow, commit rules, secret/temporary-file guardrails, dual-module Go `1.27.4` rules, and four-tier verification standards so `main` stays clean, reproducible, and safe at all times.

---

**007 · v1.0 ingress extension (in development)** — Inbound stays off by default. Temporary Gates default to TCP and expire within 12 hours. Explicitly approved services use finite, revocable grants. Both support single-target HTTPS. Issuance requires confirmation of the bound node’s full name, which becomes public in certificate transparency logs. Access stays private to the Tailnet. Existing pairings remain intact. [Scope and acceptance](specs/007-ring-https-services/spec.md)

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
  - `feat/<topic>` — new product features (e.g., `feat/v1.0-ring-diagnostics`)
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
  - Require status checks to pass before merging (`go vet`, `go test -race`, dual-module offline checks, doc link/anchor check).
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

Because Hoopa manages proxies, subscriptions, private Tailnet identities, and webhook alerts, **repository hygiene is a security boundary**:

- **Keep temporary verification tools out of Git**:
  - One-off probes, scratch experiments, and throwaway prototypes must stay outside the repository (or inside gitignored scratch locations). They must **never** be committed to formal branches or included in releases.
- **Never commit secrets or private data**:
  - Subscription URLs, downloaded subscription YAMLs, node lists, Tailnet auth keys, interactive login URLs, Ring `state/ring/node/` files, DingTalk/Webhook tokens (`access_token=`, `SEC...`), `.env` files, private keys, SQLite usage databases, or machine-local absolute paths must never be staged.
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
`core`, `compiler`, `routes`, `ring`, `deps`, `platform`, `migration`, `env`, `meter`, `doctor`, `notify`, `guard`, `nvim`, `docs`, `repo`

### Guidelines
- Keep the header concise (recommended ≤ 72 characters, **hard limit ≤ 100 characters**), imperative, and non-empty after `: ` (e.g., `feat(ring): enforce three-way relay revocation before sleep`).
- Keep commits **atomic**: one logical change per commit; avoid mixing unrelated formatting churn with logic changes.

---

## 6. Development, Dual-Module Isolation & Four-Tier Verification

- **Scope Discipline**: Changes should map to [docs/PRD.md](docs/PRD.md) and [docs/ROADMAP.md](docs/ROADMAP.md). Avoid silent scope creep (such as custom Mihomo patches, Exit Node support, host TUN/VPN interfaces, linking `tailscale.com` into core `hoopa`, or silent failover across exits). Optional Neovim client work belongs under `clients/nvim/` using the **`hoopa.nvim`** name.
- **Go `1.27.4` & Dual-Module Isolation Rules**:
  - Both Go modules pin **`go 1.27.4`**. Always run Go commands with **`GOWORK=off`**, and **never create `go.work` or `go.work.sum`** (rejected by `scripts/offline-gate.sh`).
  - **Root control-plane module (`github.com/poryatlas/hoopa`)**: all domain packages live under `internal/` (no top-level `pkg/`), built offline with `-mod=vendor`, and MUST have **zero `tailscale.com` or `plugins/hoopa-ring` imports or replacements** across `go.mod`, `vendor/modules.txt`, tests, and compiled binaries.
  - **Optional companion plugin module (`plugins/hoopa-ring/`, `github.com/poryatlas/hoopa/plugins/hoopa-ring`)**: built independently with `GOWORK=off`, `-mod=readonly`, `go mod verify`, and a dedicated pre-warmed `RING_GOMODCACHE`, linking `tailscale.com@v1.106.8` with stripped release omit tags (`ts_omit_*`).
  - Shared IPC contracts and synthetic golden fixtures live in `contracts/ring/v2/` and must stay verified by both Go modules.
  - Format both modules with `gofmt` (`gofmt -l cmd internal` and inside `plugins/hoopa-ring`).

### Four-Tier Honest Verification Model

Follow the [v1.0 Hoopa Ring & Cross-Platform quickstart](specs/006-hoopa-ring-cross-platform/quickstart.md) and report each tier separately in pull requests (using the [PR template](.github/PULL_REQUEST_TEMPLATE.md)). Unexecuted tiers must be marked **unverified**.

| Tier | Scope & Authoritative Commands |
| --- | --- |
| **Tier 1 — Offline Unit, Contract, Golden & Migration Gate** | Run `RING_GOMODCACHE="$RING_GOMODCACHE" scripts/offline-gate.sh` (verifies Go `1.27.4`, zero `go.work`, zero `tailscale.com` in root, `gofmt`, `go vet`, root `-race` Tier 1 via `scripts/check-test-evidence.py --mode tier1 --os linux\|darwin`, plugin default & release-tag `-race` suites, and 4-target `CGO_ENABLED=0` builds with `go version -m`) plus `BASELINE_HOOPA=/path/to/pre-006-hoopa scripts/bench-footprint.sh` for SC-001 binary/cold-start/RSS budgets. [CI](.github/workflows/ci.yml) also runs Bash/Zsh/Fish shell tests and Markdown link/anchor verification on every PR to `main`. |
| **Tier 2 — Isolated Local Multi-Process Integration** | Runs real `hoopa`, official unmodified Mihomo `v1.19.36`, release-tagged `hoopa-ring`, and loopback-only `plugins/hoopa-ring/cmd/hoopa-ring-lab-control` with zero public network access. Validate with `scripts/check-test-evidence.py --mode tier2 --os linux\|darwin` and `--mode tier2-ring`. |
| **Tier 3 — Native Dual-Platform Host Verification** | Run natively on real hardware for each claimed OS/architecture: **Linux (`amd64`, `arm64`)** inside `netns-lo-only` (`scripts/check-test-evidence.py --mode tier3-linux`) and **macOS (`arm64`, `amd64`)** with `loopback-control+socket-audit` (`scripts/check-test-evidence.py --mode tier3-darwin`). Cross-compilation and Rosetta **never** count as native verification. |
| **Tier 4 — Opt-In Live External & Tailnet Verification** | Explicitly authorized manual checks with real subscriptions, real Tailnets (including 3-node Peer Relay & real NAT/DERP behavior), live DingTalk/Webhook endpoints, or real AI agents. Never claim Tier 4 verification without running it on real environments. |

- **Documentation Language Policy**:
  - Entry-point, operational, and governance docs (`README`, `docs/PRD`, `docs/ROADMAP`, `docs/LINUX-SSH`, `docs/RECOVERY`, `docs/RELEASE-NOTES`, `CONTRIBUTING`) are English-first with paired `.zh-CN.md` translations kept in sync and verified by CI relative link and heading-anchor checks.
  - Deep internal engineering specs or ADRs (e.g., `specs/`, `docs/architecture/`, or `docs/adr/`) may use a single primary language to avoid unnecessary bilingual maintenance drift.
- **Security Disclosures**:
  - Follow [SECURITY.md](SECURITY.md) — never post live subscription URLs, Tailnet auth keys, node credentials, or webhook tokens in issues or PRs.

### Dual-Platform Build & Release Checks

- **Four-target compile & metadata check (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`)**: `scripts/offline-gate.sh` cross-compiles both `hoopa` (root `-mod=vendor`, verified zero `tailscale.com` metadata via `go version -m`) and `hoopa-ring` (plugin `-mod=readonly` with release omit tags, verified `tailscale.com v1.106.8`) for all four v1.0 targets with `CGO_ENABLED=0`.
- **Four-target release archives (`scripts/package-release.sh`)**: Run `RING_GOMODCACHE="$RING_GOMODCACHE" scripts/package-release.sh dist [vX.Y.Z]` with Go `1.27.4`, Python 3, Git, GNU/BSD tar, gzip, coreutils/`shasum`, and `file` to package committed `HEAD` sources for `linux/amd64`, `linux/arm64`, `darwin/arm64`, and `darwin/amd64`. The script builds and packages all four `hoopa-ring` companion binaries **first** (under the 13 `ts_omit_*` release tags, excluding `hoopa-ring-lab-control`), injects their verified archive and executable SHA-256 digests into `hoopa` via `-ldflags`, verifies zero `tailscale.com` dependencies in `hoopa`, and writes all 8 `.tar.gz` bundles plus `SHA256SUMS` under `dist/`. The [Release binaries workflow](.github/workflows/linux-binaries.yml) runs `scripts/package-release.sh` to build preview artifacts on `main`, smoke-tests each archive natively across all four OS/architecture runners, and creates draft releases on matching `vX.Y.Z` tags.
  For a local preview, use `scripts/package-release.sh --working-tree dist` without a tag. The CLI and plugin share a temporary Git tree ID calculated from the staged build inputs. The CLI archive records it as `source_tree` in `BUILD-INFO`. Release builds continue to use the committed revision.
- **v0.3 transition seal binary**: `scripts/package-transition.sh` builds a verified transition binary carrying `hoopa gate close --all --seal-migration` for controlled v0.3 → v1.0 migration testing; because v1.0 removes `internal/tailscale/` and retires `hoopa gate`, run `scripts/package-transition.sh` against a **pre-retirement commit** (before `internal/tailscale/` removal) whenever reproducing the transition seal binary.
- **Honest platform promotion**: Before promoting a release tag for any OS/architecture, complete Tier 1–3 native checks on real hardware for that target (and explicitly label any unverified target as preview/unverified), and report Tier 4 live checks separately.

---

## 7. Licensing

All contributions to Hoopa are licensed under the **[MIT License](LICENSE)**.
