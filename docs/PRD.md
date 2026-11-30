# Hoopa — Product Requirements Document (PRD)

English · [简体中文](PRD.zh-CN.md) · [Back to README](../README.md) · [Roadmap](ROADMAP.md)

---

## 1. Product Vision & Positioning

**Hoopa** is a single-binary, SSH-native proxy control plane built for developers and multi-AI-agent workflows. It provides a cohesive replacement for ad-hoc single-script Mihomo wrappers (such as `mihomo-mgr` scripts) while closing the multi-exit concurrency and terminal-first gaps of desktop GUI proxy clients (such as Clash Verge Rev).

### Product Form
- **Control Plane Binary**: One self-contained **Go** executable per platform delivering:
  1. **CLI** — low-latency commands for shell workflows, scripting (`--json`), non-fullscreen single-step node picking (`pick`), and live table inspection (`watch`).
  2. **User-Level Daemon** — exclusive owner of config compilation/publication, runtime rollback, Mihomo lifecycle management, usage metering, health probing, guardrails, and async notification delivery.
  3. **Authenticated Local Control API** — the single contract shared by CLI, agent integrations, and all optional interactive frontends.
- **Data Plane Separation**: Hoopa does **not** fork or embed a patched proxy core. It orchestrates an **official, unmodified Mihomo binary** (installed and upgraded independently) alongside **existing external proxies** (such as a local or corporate domestic HTTP proxy).
- **Pluggable Interactive Frontends**:
  - Rather than coupling business logic to a fragile custom fullscreen TUI, Hoopa keeps its built-in CLI minimal and copy-friendly, and delegates rich multi-pane terminal interaction to thin API clients.
  - **First Rich Control Client (`hoopa-ring.nvim`)**: A thin Neovim route-control plugin consuming the local Control API, leveraging Neovim's mature splits, fuzzy search, registers, and terminal rendering. Developed inside `clients/nvim/` during `v0.3` (supporting `lazy.nvim` `subdir = "clients/nvim"` so API and plugin evolve in lockstep), with optional automated read-only mirroring to a standalone `poryatlas/hoopa-ring.nvim` repository once the `v1.0` API stabilizes.
  - **Future Optional Frontends**: A lean standalone Go TUI (for Neovim-less SSH hosts if proven necessary) and a lightweight Web UI (via SSH port forwarding) can plug into the exact same Control API without touching core logic.

---

## 2. Core Design Goals & Non-Goals

### Core Goals
1. **Clash-Verge-Grade Usability in SSH**: Non-destructive layered subscription enhancement (local rules survive subscription updates), fast node selection, cancelable latency tests, and clear visibility into routes, connections, and traffic.
2. **True Multi-Exit Concurrency for AI Agents**: Multiple terminal or orchestrator sessions must be able to pick independent routes simultaneously; switching nodes or refreshing subscriptions on Route A must not disrupt active streaming conversations on Route B.
3. **Fail-Closed & Verifiable by Default**: Pinned routes must never silently fall back to `DIRECT` or another exit when upstream targets disappear. Diagnostics must separate what was actually proven from what remains unknown.
4. **Resilient Quota & Outage Awareness**: When a subscription link expires or stops updating, users must not stay blind to quota limits until every node times out. Local byte accounting, subscription health checks, and outage alerts work together as first-class capabilities.
5. **Smooth Coexistence & Migration**: Support side-by-side operation on independent ports and straightforward import from existing Mihomo configs or single-script CLI setups, allowing zero-disruption cutover.

### Non-Goals
- **No custom or forked proxy core** — data-plane forwarding remains with official Mihomo and external proxies.
- **No heavyweight desktop GUI** — no Electron or Tauri shell.
- **No agent runtime/credential ownership** — installing agent runtimes, skills, and model OAuth/API credentials stays with dedicated agent environment managers (e.g., Rotom).
- **No silent failover across exits** — explicit failure is preferred over silent region/IP drift.
- **No temporary prototypes in formal releases** — ad-hoc verification tools remain scratch artifacts outside the product roadmap, releases, and main repository history.

---

## 3. Core Abstraction: Logical Routes (`Routes`)

Every consumer (shell session, coding agent, UI client, diagnostic command) addresses exits solely by **Route name**, shielding callers from underlying ports, subscription naming churn, and core topology.

Hoopa explicitly distinguishes **three route semantics** (crucial because Mihomo's listener-level `proxy:` binding bypasses general routing rules):

| Route Type | Illustrative Example | Behavior & Guarantee |
| --- | --- | --- |
| **External Proxy Route** | `domestic` → `http://127.0.0.1:10802` | Points to a pre-existing external proxy. Hoopa manages route mapping, client env injection, and basic reachability/exit probes, without managing the upstream process. |
| **Rule-Routed Exit** | `overseas` → Mihomo `10808` | Preserves local whitelist (`DIRECT`), blacklist (proxy group), and optional GFWList; unmatched traffic defaults to `DIRECT`. Covers everyday split-tunnel workstation traffic. |
| **Pinned / Strict Exit** | `overseas-us`, `sub-backup` → dedicated Mihomo `listener` | Forces all non-loopback traffic entering that listener through a bound subscription/group. Enforces **Fail-Closed**: if a subscription refresh empties the bound group, compilation blocks activation or binds explicitly to `REJECT`. |

---

## 4. Functional Scope (Five Capability Domains)

### 4.1 Multi-Source Layered Configuration & Core Lifecycle
- **Multi-Subscription Coexistence**: Cache and validate multiple subscriptions offline, isolate node names via subscription namespaces, and compile them into one official Mihomo runtime configuration so different routes can use different subscriptions concurrently.
- **Layered Enhancement Pipeline** (inspired by Clash Verge Rev):
  1. Raw subscription caches + external proxy declarations;
  2. Local routing policy (whitelist, blacklist, optional GFWList) preserved across all refreshes;
  3. Logical route definitions (rule-routed and pinned listeners);
  4. Machine runtime settings (bind addresses, controller API, DNS, GeoData paths) + optional validated override escape hatch.
- **Safe Activation & Rollback**: All changes run through pre-apply validation (`mihomo -t` + semantic checks for empty groups/missing targets), atomic daemon-owned publication, and automatic rollback to the last runtime-verified snapshot upon activation failure.
- **Core Operations**: Official Mihomo start/stop/restart/logs, GeoData check & download, group/node listing and switching, cancelable latency tests, and active connection inspection/closing.

### 4.2 Terminal Session Switching & Environment Reference (`env`)
Two high-frequency terminal workflows share the exact same route table:

1. **Current Terminal Session Toggle (`on` / `switch` / `off` / `status`)**
   - Thin shell integration for `bash`, `zsh`, `fish`, and `PowerShell` loaded once per shell profile.
   - `on [route]` and `switch <route>` apply proxy variables to the current shell only; subsequent child processes inherit the chosen route while other terminals and already-running agent connections stay untouched.
   - **`off` restores exact pre-activation state**: variables that were previously unset are unset; variables that had prior values are restored to those original values.
2. **Copyable Environment Reference (`env show <route> --target ...`)**
   - Outputs copy-ready, properly escaped configuration snippets tailored to the target consumer, handling uppercase/lowercase `HTTP(S)_PROXY`, `ALL_PROXY`, and `NO_PROXY`:
     - **Shells** (`bash`, `zsh`, `fish`, `pwsh`);
     - **Node / Cursor CLI** (adds `NODE_USE_ENV_PROXY=1` and `GLOBAL_AGENT_*`);
     - **Pi / Rotom** (adds `PI_PROXY_CURSOR`);
     - **Docker** (outputs container-reachable host proxy addresses instead of `127.0.0.1`);
     - **IDE / `.env`** (key-value pairs);
     - **T3 Local ACP** (command path and argument array).

### 4.3 Accurate Usage Metering, Quota Estimation & Subscription Health
Hoopa strictly separates three distinct signals so users can diagnose issues immediately: **(1) Plan Quota**, **(2) Subscription Refresh Health**, and **(3) Live Node Availability**.

- **Dual-Source Quota Estimation**
  - On every successful subscription fetch, persist the `Subscription-Userinfo` snapshot (`upload`, `download`, `total`, `expire`, `fetched_at`).
  - Within the same billing cycle, compute:
    ```text
    estimated_used = last_snapshot_used + local_attributable_byte_delta_since_snapshot
    ```
  - A fresh remote snapshot resets the baseline; a new billing cycle starts a fresh window.
  - **Honest Boundaries**:
    - When a subscription URL is broken/stale, display snapshot age explicitly; if `total` is omitted, mark quota as `unknown`.
    - For subscriptions shared across multiple devices, local delta is explicitly labeled as a **lower bound** on new usage (estimated remaining quota may be optimistic).
    - When upstream node traffic multipliers (e.g., `2x` / `5x`) are unknown, Hoopa never fabricates multiplied numbers — it reports raw local transferred bytes separately.
- **Accurate Local Metering Architecture**
  - **Do not rely solely on low-frequency polling of `/connections`**, which drops short-lived requests (API calls, quick TLS handshakes).
  - Anchor totals on persisted **cumulative core byte counters** in SQLite, segmented across core restarts, with explicit gap markers whenever telemetry collection is interrupted. Rate integration is treated as secondary estimation only.
  - Attribute traffic by route, subscription, application/process, domain, and node where telemetry exists; separate `DIRECT` and unattributed bytes in rule-routed mode; mark external proxies without telemetry as `unknown`.
- **Subscription Health & All-Node Outage Detection**
  - **Subscription Validity Checks**: Verify HTTP reachability, parseable YAML with non-empty nodes, expiry countdown thresholds, and estimated remaining quota thresholds. When refresh fails, **keep serving the last valid cached subscription** and report *"subscription update failed"* separately from *"cached nodes still operational"*.
  - **Anti-False-Positive Outage Detection**: Before raising an outage alert, rule out local host network loss and single probe-target failures, then run rate-limited batched re-probes. Distinguish **Route Outage** (all candidates of one route fail consecutively in a window) from **Subscription Outage** (all nodes of a subscription fail).

### 4.4 Multi-Agent Integration, Layered Diagnostics & Cross-Route Diff
- **Client Integration**: Provide first-class route launching and config generation for Cursor CLI, T3 Local ACP, Pi (sharing a single route source of truth with external agent managers such as Rotom), Codex/Claude, and generic commands (`run`). Surface conflicts explicitly if a client reuses a resident background process that ignores new env vars.
- **Evidence-Tiered `doctor`**:
  - **Layer 1 (Ingress & Probe)**: Port reachability, probe-observed exit IP/region, active subscription snapshot & age.
  - **Layer 2 (Client Attribution)**: Correlate real client requests to target port/proxy records; if telemetry cannot prove the client path, explicitly display *"client path unknown"*.
  - **Anti-Leak Self-Check**: Pointing a test session at an intentionally invalid/closed port must fail; if replies still succeed, warn the user to inspect `NO_PROXY` or background process reuse.
- **Cross-Route Model & Streaming `diff`**:
  - Under the same account, client version, and close time window, compare visible model catalogs across two routes (marking *"not enumerable"* instead of an empty list when unsupported), and run a minimal real streaming request against a target model to separate *listed* from *actually usable*.

### 4.5 Event Bus, Extensible Notifications & Workstation Guardrails
- **Pluggable Notification System**:
  - Event-driven subscriptions scoped by **application/route, event type, and severity**.
  - **Async, deduplicated delivery**: coalesce repeated failures, include affected scope plus a suggested `doctor` command, and emit a follow-up **recovery notification** when healthy again.
  - **Channels**: Terminal/Log, **DingTalk Webhook**, Generic Webhook (Feishu / Slack / Telegram / custom receivers), and optional local desktop notifications.
  - **Key Events**: Subscription refresh failure, automatic config rollback, expiry/quota warning, route or subscription outage, large-download alert, guardrail action/recovery, and scheduled start/stop.
- **Optional Modular Guardrails** (each independently toggleable; never coupled to core forwarding):
  - **Large-Download Audit**: Record and optionally alert on transfers exceeding a configurable size threshold.
  - **Scheduled Work Hours**: Automatic start/stop on configured schedules while honoring manual overrides until the next boundary.
  - **Idle-Agent Guard**: Notify on prolonged idle agent sessions; automatic proxy blocking/restoration is opt-in and **falls back to notify-only whenever concurrent same-name sessions cannot be safely disambiguated**.

---

## 5. Technology Stack, Repository Layout & Cross-Platform Strategy

### Technology Decision: Go (`github.com/poryatlas/hoopa`)
- **Why Go**: Single static binary per platform with ~5–15ms CLI startup (critical when shells and orchestrators spawn wrapped agent commands frequently), low-overhead concurrency for daemon streaming/probes, zero-CGO SQLite (`modernc.org/sqlite`), native alignment with the Mihomo ecosystem, and straightforward `go:embed` if an optional Web UI is added later.
- **Why all-lowercase module & repo slug**: `github.com/poryatlas/hoopa` avoids Go module proxy case-encoding pitfalls across case-insensitive filesystems on macOS and Windows.
- **Why not Python long-term**: Interpreter startup latency, virtualenv/PATH drift across subprocess environments, and daemon packaging overhead.
- **Why not Rust by default**: Rust (`Ratatui` / `rusqlite`) is a viable alternative if extreme RSS constraints dominate, but since Mihomo owns the data plane, Go delivers faster iteration on dynamic YAML compilation and simpler cross-platform distribution.

### Target Repository & Go Package Blueprint (`v0.1+`)
Following official Go module layout conventions, all Go domain packages remain private under `internal/` (Hoopa's public contract is its CLI and Local Control API, not Go library imports — no top-level `pkg/`):

```text
hoopa/
├── cmd/hoopa/          # Thin binary entrypoint (CLI & daemon dispatch)
├── internal/
│   ├── cli/            # Commands, --json output, pick/watch, env snippet templates
│   ├── daemon/         # User-level daemon & authenticated Control API server
│   ├── compiler/       # 4-layer Mihomo config compiler, namespace isolation & validation
│   ├── core/           # Official Mihomo process lifecycle, reload & snapshot rollback
│   ├── route/          # External / rule-routed / pinned route domain model
│   ├── meter/          # Cumulative core byte counter deltas, SQLite store & quota calc
│   ├── doctor/         # Layered diagnostics, outage detector & cross-route diff
│   ├── notify/         # Async deduplicated event bus & DingTalk/Webhook sinks
│   ├── guard/          # Optional guardrails (large-download, schedule, safe idle guard)
│   └── platform/       # OS-specific exec/proc/paths/ACL/socket adapters
├── clients/nvim/       # hoopa-ring.nvim thin Lua control plugin (v0.3+)
├── docs/               # PRD, ROADMAP & architecture specs
├── testdata/           # Sanitized deterministic test fixtures
└── go.mod
```

### Cross-Platform Support Matrix

| Capability Layer | Linux (SSH Primary) | macOS | Windows |
| --- | --- | --- | --- |
| Route model, config compiler, rollback, CLI/API, metering, `doctor`, notifications | Tier 1 (`v0.1`–`v0.3`) | Tier 1 (`v1.0`) | Tier 1 (`v1.0`) |
| Process execution (`run` / ACP stdio / cancel / exit codes) | `exec` replacement | `exec` replacement | Child process + signal/exit-code forwarding |
| Config & secret storage permissions | XDG dirs (`0700`/`0600`) | macOS User dirs (`0700`/`0600`) | AppData + Windows ACLs |
| Control API transport | Loopback auth HTTP + Unix socket | Loopback auth HTTP + Unix socket | Loopback auth HTTP + Named pipe |
| OS service auto-start & process/idle attribution | systemd user service + `/proc` | launchd (staged) | Windows service / Task Scheduler (staged) |

---

## 6. Ecosystem Boundaries

- **Hoopa**: Sole source of truth for proxy core lifecycle, subscriptions, local routing policies, route table, usage/health/notifications, and client proxy injection.
- **Agent Configuration Managers (e.g., Rotom)**: Own agent runtimes, plugins, skills, and model credentials; consume Hoopa routes instead of maintaining duplicate proxy port mappings.
- **Multi-Agent Orchestrators (e.g., T3 Code)**: Invoke Hoopa route commands (e.g., Local ACP wrappers) or bind to stable local Hoopa ports.
