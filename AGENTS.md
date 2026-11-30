# Repository Guidelines for AI Agents & Contributors

This repository follows strict trunk-safe development rules. Read [CONTRIBUTING.md](CONTRIBUTING.md) for full details.

## Non-Negotiable Rules

1. **Never develop directly on `main`**:
   - Create a dedicated branch (`feat/...`, `fix/...`, `docs/...`, `chore/...`) or an isolated `git worktree` before making changes.
   - Never force-push to `main` or rewrite shared history.
2. **Never commit temporary or sensitive files**:
   - Ad-hoc exploration scripts, local verification prototypes, and scratch outputs do **not** belong in Git history or releases.
   - Never commit subscription URLs/YAMLs, proxy credentials, webhook tokens/secrets, `.env` files, SQLite state, or machine-specific local paths.
3. **Follow Conventional Commits & Valid Author Identity**:
   - Format: `<type>(<scope>): <concise imperative summary>` (e.g., `docs(prd): add top-level product requirements`).
   - Keep commits atomic and scoped to a single logical change.
   - Never commit with placeholder/host-local identities (`root`, `@localhost`, `example.com`) or unintended corporate emails; respect local `hoopa.allowedEmailPattern` if configured.
4. **Stay Aligned with Product Boundaries**:
   - Follow [docs/PRD.md](docs/PRD.md) and [docs/ROADMAP.md](docs/ROADMAP.md): official unmodified Mihomo data plane, Go single-binary control plane, Fail-Closed pinned routes, and decoupled UI clients.
5. **Keep Documentation Synchronized & Evidence Honest**:
   - Keep `README.md` (English primary) and `README.zh-CN.md` (and paired `docs/*.md` / `docs/*.zh-CN.md`) aligned whenever user-facing scope changes.
   - Clearly distinguish offline unit/fixture checks from live external network or real AI agent verification; never claim live verification without running it.
