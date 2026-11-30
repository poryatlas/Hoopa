# Hoopa Product Roadmap

English · [简体中文](ROADMAP.zh-CN.md) · [Back to README](../README.md) · [PRD](PRD.md)

---

> **Roadmap Policy**: This roadmap tracks **formal product releases and future capability evolution only**. Ad-hoc exploration scripts or local verification prototypes are kept strictly as temporary scratch artifacts and are not part of product milestones, releases, or main repository history.

## Release Overview

| Version | Milestone Theme | Primary Platform Scope |
| --- | --- | --- |
| **v0.1** | Core Control Plane & Daily Terminal Workflow | Linux SSH |
| **v0.2** | Accurate Metering, Subscription Health & Proactive Alerts | Linux SSH |
| **v0.3** | `hoopa-ring.nvim`, Multi-Agent Integration & Deep Diagnostics | Linux SSH |
| **v1.0** | Cross-Platform Support, Workstation Guardrails & Smooth Migration | Linux / macOS / Windows |
| **Future** | Optional Pluggable Frontends & Ecosystem Extensions | Cross-platform |

---

## v0.1 — Core Control Plane & Daily Terminal Workflow

**Goal**: Deliver a rock-solid Go control plane on Linux SSH that handles official Mihomo, multi-subscription layered compilation, concurrent routes, and daily terminal proxy workflows cleanly.

### Deliverables
- **Control Plane & Core Lifecycle**:
  - Single Go binary (`CLI` + user-level daemon + authenticated loopback Control API).
  - Official unmodified Mihomo lifecycle management (`start`, `stop`, `restart`, `logs`, GeoData check/download).
- **Layered Config Compiler & Three Route Types**:
  - Multi-subscription caching with namespace isolation.
  - Persistent local routing policy (whitelist `DIRECT`, blacklist proxy group, optional GFWList) preserved across refreshes.
  - Support for **external proxy**, **rule-routed**, and **pinned (Fail-Closed)** routes via native Mihomo `listeners`.
  - Pre-apply validation (`mihomo -t` + semantic empty-group guards), atomic publication, and runtime-verified rollback.
- **Daily CLI & Lightweight Interaction**:
  - Group/node switching, cancelable latency tests, active connection listing/closing, `--json` output, non-fullscreen `pick`, and copy-friendly `watch`.
- **Full `env` Module**:
  - Per-terminal session proxy toggling (`on`, `switch`, `off` with prior-state restoration, `status`) for `bash`, `zsh`, `fish`, and `PowerShell`.
  - `env show <route> --target ...` copyable snippets for shells, Node/Cursor, Pi, Docker, IDEs, and T3 Local ACP.

### Exit Criteria
- Runs cleanly on independent ports alongside existing proxy setups without disrupting active sessions.
- Two terminal sessions select independent routes concurrently; switching nodes on Route A does not interrupt an active streaming session on Route B.
- Rule-routed (`DIRECT`/proxy list) and pinned (Fail-Closed) routes each pass explicit behavioral verification; broken configs preserve and roll back cleanly to the last working state.
- `env off` restores exact pre-activation environment variables.

---

## v0.2 — Accurate Metering, Subscription Health & Proactive Alerts

**Goal**: Eliminate blind spots caused by stale/expired subscription links and silent node outages through accurate local metering and low-noise proactive alerts.

### Deliverables
- **Accurate Persistent Usage Metering**:
  - SQLite-backed byte accounting anchored on persisted cumulative core byte counters (segmented across core restarts, explicit gap markers on collection outages).
  - Breakdowns by route, subscription, application/process, domain, and node, with daily/weekly/monthly trend comparisons.
  - Explicit separation of `DIRECT`/unattributed traffic and `unknown` telemetry labels for external proxies.
- **Dual-Source Quota Tracking**:
  - Persist `Subscription-Userinfo` snapshots (`upload`, `download`, `total`, `expire`, `fetched_at`).
  - Same-cycle estimation (`snapshot_used + local_attributable_delta`) with clear snapshot-age indicators when links are stale and transparent lower-bound / raw-byte disclosures.
- **Subscription Health & Outage Detection**:
  - Scheduled & on-demand subscription validity checks (HTTP reachability, valid non-empty YAML, expiry countdown, estimated remaining quota thresholds), preserving cached nodes when refreshes fail.
  - Anti-false-positive outage detector (rules out local network loss and single probe-target failures before batched re-probes) distinguishing **route outage** vs **subscription outage**.
- **Event Bus & Extensible Notifications**:
  - Async, deduplicated event notifications with affected scope, suggested `doctor` command, and recovery notices.
  - Built-in channels: Terminal/Log, **DingTalk Webhook**, and Generic Webhook (Feishu / Slack / Telegram / custom endpoints).

### Exit Criteria
- Short-lived request bursts are accurately reflected in persisted cumulative byte totals (not dropped by connection polling).
- Simulated subscription link expiry keeps cached nodes serving while emitting a distinct refresh-failure alert and continuing local delta quota estimation.
- Simulated route outage and subscription outage trigger deduplicated alerts to Terminal and DingTalk/Webhook, followed by a recovery notification once restored.

---

## v0.3 — hoopa-ring.nvim, Multi-Agent Integration & Deep Diagnostics

**Goal**: Deliver a rich, responsive route-control console in Neovim and complete end-to-end routing and verification across AI coding agent workflows.

### Deliverables
- **Neovim Route-Control Plugin (`hoopa-ring.nvim`)**:
  - Thin optional Lua client under `clients/nvim/` (`lazy.nvim` `subdir`-ready) talking to Hoopa's local Control API / `--json`.
  - Splits/views for routes, groups/nodes (with cancelable latency probes), active connections, usage/quota summaries, and logs.
  - Native fuzzy search and register yanking for env snippets and diagnostic reports.
- **Multi-Agent Adapters & Route Convergence**:
  - Standardized integration for Cursor CLI, T3 Local ACP, Pi, Codex/Claude, and generic `run`.
  - Converge external agent environment managers (such as Rotom's Pi launchers) onto Hoopa's route table as the single source of truth, eliminating duplicate port definitions.
- **Layered `doctor` & Cross-Route `diff`**:
  - Evidence-tiered `doctor`: ingress & probe exit IP/region + active subscription snapshot, client path attribution (explicit *"unknown"* when unproven), and invalid-port anti-leak / background-reuse self-check.
  - Cross-route `diff`: same-account, same-version model catalog comparison (distinguishing *"not enumerable"* from empty) plus minimal real streaming verification.

### Exit Criteria
- `hoopa-ring.nvim` remains responsive during node timeouts and supports canceling latency tests without freezing Neovim.
- Updating a route port in Hoopa propagates automatically to CLI, T3 ACP, and Pi without editing separate configs.
- `doctor` accurately attributes verified client paths and catches background-reuse / `NO_PROXY` leaks in invalid-port tests.
- `diff` cleanly reports model catalog differences and minimal streaming outcomes across routes.

---

## v1.0 — Cross-Platform Support, Workstation Guardrails & Smooth Migration

**Goal**: Complete cross-platform readiness across Linux, macOS, and Windows, deliver modular workstation guardrails, and provide seamless import and cutover from existing Mihomo setups.

### Deliverables
- **macOS & Windows Support**:
  - Native user config directories & secret permissions (Unix `0700`/`0600`, Windows ACLs).
  - Cross-platform process execution (`exec` on Unix; child-process stdio, cancellation, and exit-code passthrough on Windows) verified end-to-end for CLI and ACP workflows.
  - Platform-appropriate local control transports (Unix socket / Windows named pipe alongside loopback auth HTTP) and optional service auto-start hooks.
- **Modular Workstation Guardrails**:
  - Large-download audit (configurable size threshold + alert channel hook).
  - Scheduled work-hours auto start/stop (respecting manual overrides).
  - Idle-agent awareness & optional guard (safe default: notify-only when concurrent same-name sessions cannot be disambiguated).
- **Migration, Coexistence & Distribution**:
  - Import workflow from raw Mihomo profiles and single-script CLI setups (subscriptions, local whitelist/blacklist, GFWList, preferences) plus one-step rollback procedure.
  - Optional automated read-only mirror synchronization of `clients/nvim/` to `poryatlas/hoopa-ring.nvim` once the `v1.0` Control API contract is locked.

### Exit Criteria
- Core workflows (`env`, route selection, ACP stdio/cancellation, metering, notifications) pass verification across Linux, macOS, and Windows.
- Imported setups run uninterrupted through a full subscription refresh, outage/rollback recovery cycle, and daily multi-agent workload without regressing to legacy wrapper scripts.

---

## Future — Optional Pluggable Frontends

Built strictly on top of the existing local Control API without modifying core logic, prioritized by real user demand:

- **Standalone Lean Go TUI**: Delivered if Neovim-less SSH environments demonstrate strong ongoing need for multi-pane terminal control (keyboard-first, no mouse-selection hijacking, narrow-pane single-column layout, ASCII fallback).
- **Lightweight Web Console**: Optional embedded static Web UI accessible via SSH port forwarding for remote visual dashboards (Clash-Verge-style graphs, connection explorer, rule inspector).
- **Additional Notification & Agent Integrations**: Native OS desktop notifications and new coding agent / IDE templates as workflows evolve.
