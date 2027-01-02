# Repository Guidelines for AI Agents & Contributors

This repository follows strict trunk-safe development rules. Read [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

## Non-Negotiable Rules

1. **Never develop directly on `main`**:
   - Create a dedicated branch (`feat/...`, `fix/...`, `docs/...`, `chore/...`) or an isolated `git worktree` before making changes.
   - Never force-push to `main` or rewrite shared history.
2. **Never commit temporary or sensitive files**:
   - Ad-hoc exploration scripts, local verification prototypes, and scratch outputs do **not** belong in Git history or releases.
   - Never commit subscription URLs/YAMLs, proxy credentials, Tailnet auth keys, interactive login URLs, Ring identity state, webhook tokens/secrets, `.env` files, SQLite state, or machine-specific local paths.
3. **Follow Conventional Commits & Valid Author Identity**:
   - Format: `<type>(<scope>): <concise imperative summary>` (e.g., `docs(prd): add top-level product requirements`).
   - Keep commits atomic and scoped to a single logical change.
   - Never commit with placeholder/host-local identities (`root`, `@localhost`, `example.com`) or unintended corporate emails; respect local `hoopa.allowedEmailPattern` if configured.
4. **Stay Aligned with Product Boundaries**:
   - Follow [docs/PRD.md](docs/PRD.md) and [docs/ROADMAP.md](docs/ROADMAP.md): official unmodified Mihomo `v1.19.36` data plane, lightweight Go `1.27.4` control plane (`0` `tailscale.com` deps in root), optional on-demand `hoopa-ring` companion plugin (3 default-off switches, Fail-Closed Peer TCP / finite loopback TCP/HTTPS Gates and explicitly approved services / opt-in Peer Relay, zero-reload Ring toggles), Fail-Closed pinned routes, and decoupled UI clients (using **`hoopa.nvim`** for the optional Neovim frontend).
   - Respect explicit non-goals: no Exit Nodes, no subnet routing (`accept_routes`), no public Funnel, no host TUN/VPN interfaces, and no automatic external `tailscaled` orchestration.
   - Respect **dual Linux & macOS platform boundaries** (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`): foreground `hoopa daemon run` on macOS (no automatic LaunchAgent), optional `systemd --user` on Linux, controlled Mihomo restart + LKG rollback on macOS (zero-reload Ring toggles on both OSes).
5. **Keep Documentation Synchronized & Evidence Honest**:
   - Keep `README.md` (English primary) and `README.zh-CN.md` (and paired `docs/*.md` / `docs/*.zh-CN.md`, `CONTRIBUTING.md` / `CONTRIBUTING.zh-CN.md`) aligned whenever user-facing scope changes.
   - Follow the **4-tier honest evidence model**: clearly separate Tier 1 offline (`scripts/offline-gate.sh`, `scripts/bench-footprint.sh`), Tier 2 isolated multi-process (`scripts/check-test-evidence.py --mode tier2|tier2-ring`), Tier 3 native host execution on Linux (`netns-lo-only`, `--mode tier3-linux`) & macOS (`loopback-control+socket-audit`, `--mode tier3-darwin`), and Tier 4 opt-in live Tailnet/external/AI agent verification.
   - **Never claim native macOS host execution or Tier 4 live Tailnet verification without running on those real environments** (cross-compilation and Rosetta never substitute for native execution).

## Dual-Module Go 1.27.4 Isolation Guardrails

- Pin **`Go 1.27.4`** across both modules and always run with **`GOWORK=off`**.
- **Never create `go.work` or `go.work.sum`** anywhere in the repository (`scripts/offline-gate.sh` fails if present).
- **Root module (`github.com/poryatlas/hoopa`)**: built with `-mod=vendor` and MUST contain **zero `tailscale.com` or `plugins/hoopa-ring` imports or replacements** in `go.mod`, `vendor/modules.txt`, tests, or compiled binaries.
- **Companion plugin module (`plugins/hoopa-ring/`)**: built independently with `GOWORK=off`, `go mod verify`, `-mod=readonly`, a dedicated pre-warmed `RING_GOMODCACHE`, and release omit tags (`ts_omit_*`), sharing synthetic IPC fixtures under `contracts/ring/v2/` (retain historical v1 fixtures).
