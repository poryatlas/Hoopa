<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Hoopa Logo">
</p>

<h1 align="center">Hoopa</h1>

<p align="center">
  <strong>An SSH-native, multi-route proxy control plane built for developers and multi-agent workflows.</strong>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="docs/PRD.md">Product Requirements (PRD)</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

> **Project Status**: Top-level product specification & roadmap phase. Core implementation has not started yet; this repository currently defines the product architecture, requirements, and release milestones.

## Why Hoopa?

Desktop GUI proxy clients such as Clash Verge Rev excel at single-user desktop workflows, while ad-hoc single-port CLI wrappers struggle once you run multiple terminals and AI coding agents (Cursor CLI, T3 Code, Pi, Codex, Claude Code, etc.) on a headless Linux SSH workstation.

Hoopa bridges that gap by combining:

- **Unmodified official Mihomo core** — no custom core forks or binary lock-in; upgrade Mihomo independently.
- **First-class logical routes** — unify existing external proxies (e.g., a local/domestic HTTP proxy) and multiple Mihomo subscriptions/listeners under one route table so concurrent sessions can use different exits without interfering with one another.
- **Fail-Closed safety** — layered config compilation with pre-apply validation and runtime rollback; pinned routes fail explicitly instead of silently falling back to `DIRECT` or another region.
- **Terminal-first ergonomics** — instant per-terminal session proxy toggling (`on` / `switch` / `off` with state restoration) and copy-ready environment snippets for shells, Node/Cursor, Pi, Docker, IDEs, and T3 Local ACP.
- **Accurate metering, diagnostics & alerts** — persistent local byte accounting paired with remote `Subscription-Userinfo` snapshots, layered path diagnostics, cross-route model/stream diffing, and extensible notifications (Terminal, DingTalk, generic Webhooks).

## Planned CLI Preview

> *Illustrative CLI workflow planned across `v0.1`–`v0.3`:*

```sh
# 1. Toggle or switch proxy routes in the current shell (restores prior env on off)
hoopa env on overseas
hoopa env switch domestic
hoopa env off

# 2. Generate copy-ready proxy settings for specific runtimes or orchestrators
hoopa env show overseas --target cursor
hoopa env show overseas-us --target docker

# 3. Run concurrent sessions on isolated exits (Fail-Closed on pinned routes)
hoopa run overseas-us -- cursor-agent --list-models

# 4. Diagnose real exit paths, quota snapshots, and cross-route model availability
hoopa doctor overseas-us
hoopa diff domestic overseas --client cursor
```

## Core Capabilities

| Capability Domain | What Hoopa Provides |
| --- | --- |
| **Layered Config & Three Route Types** | Manages multiple subscriptions alongside external proxies, preserves local whitelist/blacklist + optional GFWList across subscription refreshes, and distinguishes **external**, **rule-routed**, and **pinned (Fail-Closed)** routes. |
| **Terminal `env` Workflow** | Per-session shell proxy toggling (`bash`, `zsh`, `fish`, `PowerShell`) that restores prior variables on `off`, plus `env show` templates for shells, Node/Cursor, Pi, Docker, IDEs, and T3 ACP. |
| **Accurate Usage & Subscription Health** | Combines remote `Subscription-Userinfo` snapshots with persisted core byte-counter deltas to estimate remaining quota even when a subscription URL goes stale; detects link expiry, quota thresholds, and route/subscription outages with anti-false-positive verification. |
| **Multi-Agent Integration & Diagnostics** | Unified route injection for coding agents, evidence-tiered `doctor` (ingress → client attribution → anti-leak self-check), and cross-route model catalog & minimal streaming `diff`. |
| **Pluggable Frontends & Notifications** | CLI (`pick`, `watch`, `--json`) + authenticated local Control API at the core; **`hoopa-ring.nvim`** as the first rich Neovim control console; async deduplicated alerts to Terminal, DingTalk, and Webhooks, plus optional workstation guardrails. |

## Architecture at a Glance

```text
  [Upstream Sources]     Multiple Mihomo Subscriptions  +  External Local Proxies
          │
          ▼
  [Policy Compiler]      Local Whitelist/Blacklist + GFWList + Route Rules
                         (mihomo -t validation · Fail-Closed · Atomic Rollback)
          │
          ▼
  [Data Plane]           Official Unmodified Mihomo (Rule & Pinned Listeners)
                         + External Proxy Passthrough
          │
          ▼
  [Hoopa Control Plane]  Single Go Binary: CLI · User Daemon · Local Control API
                         SQLite Metering · Diagnostics · Event Bus & Notifications
          │
          ▼
  [Pluggable Clients]    Shell env · Agent Adapters (Cursor / T3 / Pi / Codex)
                         Neovim Control Plugin (hoopa-ring.nvim) · Future TUI / Web UI
```

## Technology & Platform Strategy

- **Language & Module**: **Go** (`github.com/poryatlas/hoopa`) single binary per platform (CLI + user-level daemon + local Control API, pure-Go SQLite without CGO). Official Mihomo runs and upgrades independently.
- **Platforms**: **Linux SSH** is the first-class target. **macOS** and **Windows** share the same core route model, config compiler, CLI, metering, diagnostics, and notifications, with OS-specific process launching, file permissions/ACLs, service hooks, and process telemetry rolled out in `v1.0`.

## Roadmap Summary

| Release | Focus |
| --- | --- |
| **[v0.1](docs/ROADMAP.md#v01--core-control-plane--daily-terminal-workflow)** | Linux SSH Go control plane, official Mihomo lifecycle, multi-subscription layered compiler & rollback, three route types, CLI/API (`pick`/`watch`), and full `env` session switching & copyable snippets. |
| **[v0.2](docs/ROADMAP.md#v02--accurate-metering-subscription-health--proactive-alerts)** | Persistent SQLite usage metering (core byte counters), remote-snapshot + local-delta quota estimation, subscription validity checks, anti-false-positive outage detection, and DingTalk/Webhook alerts. |
| **[v0.3](docs/ROADMAP.md#v03--hoopa-ringnvim-multi-agent-integration--deep-diagnostics)** | **`hoopa-ring.nvim`** Neovim control console, Cursor CLI / T3 Local ACP / Pi / Codex integration, layered `doctor`, and cross-route model/stream `diff`. |
| **[v1.0](docs/ROADMAP.md#v10--cross-platform-support-workstation-guardrails--smooth-migration)** | macOS & Windows support, workstation guardrails (large-download audit, scheduled hours, safe idle-agent notices/guard), and smooth import/migration from existing Mihomo setups. |
| **[Future](docs/ROADMAP.md#future--optional-pluggable-frontends)** | Optional standalone Go TUI (if needed on Neovim-less SSH hosts) and lightweight Web UI over SSH port forwarding reusing the same Control API. |

See [docs/ROADMAP.md](docs/ROADMAP.md) for detailed deliverables and release exit criteria.

## Non-Goals

- Forking or patching the Mihomo data-plane binary.
- Building a heavyweight desktop GUI (Electron / Tauri).
- Managing AI agent runtimes, skills, prompts, or model credentials.
- Silently falling back to `DIRECT` or another route when a pinned exit fails.

## Documentation & Contributing

- [Product Requirements Document (English)](docs/PRD.md) · [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md)
- [Product Roadmap (English)](docs/ROADMAP.md) · [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md)
- [Contributing & Development Guidelines (English)](CONTRIBUTING.md) · [贡献与开发规范（简体中文）](CONTRIBUTING.zh-CN.md)
- [Security Policy](SECURITY.md) · [AI Agent Repository Guidelines](AGENTS.md)
- [简体中文 README](README.zh-CN.md)

Before committing locally, enable the repository's Git guardrail hooks:

```sh
git config core.hooksPath .githooks
```

## License

Released under the [MIT License](LICENSE).
