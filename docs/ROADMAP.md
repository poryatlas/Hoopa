# Hoopa Product Roadmap

English · [简体中文](ROADMAP.zh-CN.md) · [Back to README](../README.md) · [PRD](PRD.md)

---

> **Roadmap Policy**: This roadmap tracks **formal product releases and future capability evolution only**. Ad-hoc exploration scripts or local verification prototypes are kept strictly as temporary scratch artifacts and are not part of product milestones, releases, or main repository history.

## Release Overview

| Version | Milestone Theme | Primary Platform Scope |
| --- | --- | --- |
| **v0.1** | Core Control Plane & Daily Terminal Workflow | Linux SSH |
| **v0.2** | Accurate Metering, Subscription Health & Proactive Alerts | Linux SSH |
| **v0.2.1** | Practical Daily-Use Readiness (Subscription Compatibility, GFWList, Route Failover & Rule Modes) | Linux SSH |
| **v0.2.2** | Multi-Target Routing, Named Outbound Pools, Controlled Rule-Sets & Traffic Guardrails | Linux SSH |
| **v0.3** | Extensible Profiles, Layered Diagnostics & Userspace Tailscale | Linux SSH |
| **v1.0** | Linux SSH stability and Mihomo migration | Linux SSH |
| **Future** | Optional platforms, frontends and integrations | Based on demand |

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
  - `env show <route> --target ...` copyable snippets for shells, Node, Docker, dotenv/IDE, and reusable command wrappers (`exec`).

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

## v0.2.1 — Practical Daily-Use Readiness

**Goal**: Remove everyday adoption blockers when replacing ad-hoc Linux SSH Mihomo scripts with Hoopa while staying 100% compatible with `v1` schemas, snapshots, and Fail-Closed guarantees.

### Deliverables
- **Subscription Compatibility & Inline Rule Sanitization**:
  - Safely skip built-in Mihomo non-remote pseudo-nodes (`direct`, `reject`, `reject-drop`, `pass`, `compatible`) during import while still rejecting unknown proxy types, zero-remote-proxy subscriptions, and `dialer-proxy` references to skipped pseudo-nodes.
  - Sanitize supported top-level subscription `rules:` (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `GEOSITE`, `IP-CIDR`, `IP-CIDR6`, `GEOIP`, `MATCH`), safely skipping unsupported third-party rules without failing subscription import, and surface skipped pseudo-node warnings and available rule counts in `sub add/update/list/show`.
- **GFWList Conservative `@@` Exceptions & Opt-In Scheduled Refresh**:
  - Parse pure domain-level `@@` direct exceptions conservatively (skipping path-scoped/regex/wildcard exceptions) and store them in backward-compatible `!domain` cache lines.
  - Add opt-in daemon scheduled GFWList refresh (`gfwlist.refresh.enabled: false` and `auto_apply: false` by default) with `hoopa policy gfwlist refresh`, preserving the last valid cache on failures and using atomic apply with automatic LKG rollback when `auto_apply: true` detects a digest change.
- **Route-Level Automatic Failover & `hoopa best`**:
  - Add optional `strategy` (`select` | `url-test` | `fallback`) and `strategy_options` for managed routes using a zero-regression two-tier Mihomo topology (`hoopa-auto::<route>` inside outer `hoopa-route::<route>` `select`), preserving remote-only `Candidates`, manual overrides, and `hoopa select <route> auto`.
  - Add `hoopa best <route>` to probe filtered candidates via Control API and switch to the fastest reachable node (with `--dry-run`, `--apply`, candidate-order tie-break, and Fail-Closed zero-reachable behavior).
- **Rule-Routed Rule Modes (`custom` | `hybrid` | `subscription`)**:
  - Allow `rule-routed` routes to choose between local-only rules (`custom`), local whitelist/blacklist ahead of sanitized subscription rules (`hybrid`), or sanitized subscription rules directly (`subscription`), with GeoData pre-checks covering subscription `GEOSITE`/`GEOIP` rules while keeping `pinned` routes strictly direct Fail-Closed.

### Exit Criteria
- Real-world subscriptions mixing pseudo-nodes and third-party rules import cleanly without losing Fail-Closed safety guarantees.
- Default `select` / `custom` configurations compile byte-for-byte identically to `v0.2.0` snapshots and pass all `v1` contract regression goldens.

---

## v0.2.2 — Multi-Target Routing, Named Outbound Pools, Controlled Rule-Sets & Traffic Guardrails

**Goal**: Combine Clash-style single-port multi-target split routing, portless named outbound pools, cross-subscription failover tiers, controlled open-source rule-sets, and bidirectional traffic guardrails with Hoopa's strict `pinned` port isolation, zero unsolicited outbound network defaults, and `v1` backward compatibility.

### Deliverables
- **Quick Wins, Reject Rules & Daily Operations**:
  - Recursive live leaf-node & cached-delay resolution in `hoopa groups` (`resolved_node`, `resolved_chain`, `resolved_delay_ms`) across nested auto/pool/tier groups.
  - Persistent local `hoopa policy reject` (`whitelist -> reject -> blacklist -> gfwlist/sub -> MATCH` in `custom`/`hybrid`) and zero-network offline rule simulator `hoopa policy test <host-or-ip> [--route <name>]`.
  - Opt-in GeoData scheduled refresh (`hoopa core geodata refresh`), filtered core logs (`--level`, `--match`, `--direct-errors`), `hoopa service render systemd`, and `hoopa daemon stop --with-core`.
  - Upgraded `hoopa usage` terminal views (human-readable units, `UP / DOWN / TOTAL / CONNS`, `--raw-bytes`, `--top`, `--tz utc|local`, `--trend hourly|daily`, `--export-csv`, and hourly retention up to 93 days while keeping `--json` `v1` raw-byte compatibility).
- **Named Outbound Pools (DAG), Tiered Failover & Single-Port Multi-Target Routing**:
  - Separate `config/pools.yaml` + `hoopa pool <add|update|remove|list|show>` for portless leaf and bounded acyclic composite pools (max depth 3, `select`/`url-test`/`fallback`), sharing a collision-free namespace with routes across `groups`/`nodes`/`select`/`best`/`delay`/`pick`.
  - Inline `--tier` cross-subscription failover on `pinned` routes (strictly isolated selectors) and `rule_mode: rules` on `rule-routed` routes consuming ordered global `rules:` in `config/routing.yaml` (`hoopa policy rule`), supporting `--default-target` and pure-dispatcher routes without route subscriptions while forbidding rules from targeting `pinned` routes.
  - Pool-level `health status --pool` and `pool_outage` detection, `hoopa usage by-pool` outbound strategy attribution, and `hoopa conns list --pool` filtering.
- **Controlled Open-Source Rule-Sets, `DIRECT` Error Discovery & Bidirectional Traffic Guardrails**:
  - Dual-track controlled rule-sets (`hoopa policy ruleset <add|update|remove|list|show|refresh>`): Phase A `domain`/`ipcidr`/`classical` (`text`/`yaml`) fetched via explicit `--direct`/`--route`, sanitized, SHA256-cached, and inlined into `sub-rules` for hot reload; Phase B validated `.mrs` binaries pinned in `state/ruleset-blobs/` and mounted read-only under `mihomo-home/rulesets/` as local `type: file` `rule-providers` (never remote HTTP `rule-providers`).
  - Recent `DIRECT` dial timeout/reset/EOF domain aggregation in `hoopa core logs --direct-errors` and `hoopa doctor`.
  - Opt-in bidirectional traffic guardrails (`metering.guardrails.enabled: false`, default `action: alert`): local monthly budgets, rolling-window total/upload burst alerts, single-connection large-transfer audits, and opt-in Fail-Closed circuit breaker (`action: reject`, preserving `DIRECT` on multi-target routes, isolating `pinned` routes + closing active connections, recording top domain/process snapshots, with TTL expiry and `hoopa breaker list|reset`).

> **SSH follow-ups** — Ambient proxy inspection in `hoopa env status`, opt-in multi-target `doctor` probes and Tailscale coexistence presets remain queued.

### Exit Criteria
- Multi-target single-port routes dispatch to named pools, `DIRECT`, and `REJECT` while `pinned` routes keep isolated selectors and strict Fail-Closed semantics.
- Controlled text/YAML rule-sets hot-reload cleanly via inlined `sub-rules` and `.mrs` rule-sets mount strictly via local read-only `type: file` providers with zero remote `rule-providers` URLs.
- Opt-in guardrails default to disabled/alert-only, Fail-Closed breakers never fall back to `DIRECT`, and unchanged `v1` configurations remain 100% compatible with existing `v1`/`v2`/`v3` contract regressions.

---

## v0.3 — Extensible Profiles, Layered Diagnostics & Userspace Tailscale

**Goal**: Keep the standalone CLI clean, general-purpose, and verifiable for real-world daily Linux SSH use, and add non-root userspace Tailscale egress and time-bounded ingress management.

### Deliverables
- **Generic Launch Profiles & Config Extensions** *(implemented)*:
  - Built-in generic profiles (`generic`, `node`) and reusable `exec` / `--launch` command exports that resolve logical routes dynamically on every launch.
  - User-configurable `env.profiles` in `config.yaml` (`extends`, `extra_env` with safe placeholders, optional `resident_warning`) with zero hardcoded personal or vendor tool names.
- **Daily SSH commands (Pack 4, implemented)**
  - Offline Bash, Zsh and Fish completion, private `config init` and redacted `config show`.
  - Profile-aware `hoopa-env on` and `switch` with rollback and restoration in all four supported shells.
  - Optional route arguments for `nodes`, `pick`, `delay`, `select` and `best`, preserving explicit route and pool semantics.
- **Evidence-Tiered `doctor`** *(implemented)*:
  - Layer 1 ingress reachability, listener ownership, subscription health, and explicit exit-IP probing.
  - Layer 2 foreground child TCP path attribution (explicit `client path unknown` when unproven).
  - Layer 3 invalid-port anti-leak / background-reuse self-check with challenge-response adapters.
- **Unified Userspace & Host Tailscale Egress and On-Demand Gate** *(implemented)*:
  - Opt-in single-identity `config/tailscale.yaml` (`mode: disabled | host | userspace`): `host` mode reuses native `tailscaled` via `DIRECT` coexistence rules (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) and non-destructive `--operator` per-mapping serve leases; `userspace` mode orchestrates one isolated `0700` non-root `tailscaled --tun=userspace-networking` sharing optional outbound (`hoopa-ts-default`) and multi-port TTL Gates (`hoopa gate`), stopping cleanly on `hoopa daemon stop`.
  - Optional `extra_mihomo_outbounds` compiled into official Mihomo `type: tailscale` proxies (`hoopa-ts-<name>`) with isolated `0700` `state-dir` outside read-only `mihomo-home` (controlled `SAFE_PATHS`), scratch `TmpDir` `mihomo -t` validation, and portless internal `ts://` MagicDNS.
  - Strict child proxy-env isolation (`control_proxy.mode: direct` default), fixed `--udp-port`, explicit anti-loop `control_proxy.mode: route` (control-plane HTTPS & TCP DERP fallback only), `direct` vs `DERP` / `netcheck` diagnostics in `gate status` and `doctor --tailscale`, and `scope_kind: gate` events & notifications.

- **Linux SSH onboarding and migration (Packs 5–10, unreleased)**
  - Check and manage official dependencies by scenario, including offline installation, selection and rollback. Expose local route readiness, optional strict exits, detailed help, build metadata and redacted diagnostics.
  - Guide first use with `setup`, `config set` and user units. Add bounded verified history, runtime undo and opt-in cold restoration.
  - Audit Gate mappings and retry cleanup, report delivery health and deduplicate replay, and check, back up and restore telemetry offline. Follow the [migration](LINUX-SSH.md) and [recovery](RECOVERY.md) guides before release.

> **Scope decisions**: Cross-route AI model catalog/streaming `diff` is intentionally outside Hoopa's network control-plane boundary. Interactive UI clients (`hoopa-ring.nvim`, standalone TUI) are decoupled from v0.3 so the standalone CLI ships clean and battle-tested first.

### Exit Criteria
- Updating a route port or upstream in Hoopa propagates automatically to all saved `exec` / `--launch` invocations (built-in and custom `env.profiles`) with zero edits to external configs.
- `doctor` accurately attributes verified client paths and catches bypass / `NO_PROXY` leaks in invalid-port trials.
- Userspace Tailscale outbound connects without root and coexists with host Tailnet traffic. Temporary Gates expose declared loopback ports to the private Tailnet and retry overdue removals on daemon restart. A surviving Serve mapping can outlast the TTL during downtime. Hoopa never enables or supports public Funnel and rejects host ports with Funnel enabled.
- Live Tier 3 dogfooding validates real subscriptions, real notifications, and daily SSH workflows before cutting a public release.

---

## v1.0 — Linux SSH Stability and Mihomo Migration

Make it possible to move an existing Linux SSH workstation to Hoopa while keeping a working rollback path.

### Deliverables
- Import subscriptions, local allowlists and blocklists, GFWList settings and preferences from existing Mihomo profiles and management scripts.
- Allow both setups to run side by side on separate ports during the transition and provide a one-step rollback.

### Exit Criteria
- Verify `env`, `run`, multi-route switching, metering, health alerts, `doctor` and userspace Tailscale on Linux SSH.
- With the old scripts stopped, verify subscription refresh, recovery after a failed update and daily multi-route use. Confirm that the previous setup can be restored.

---

## Future — Optional Extensions

### Native macOS and Windows support

Evaluate each platform independently as demand for local use grows. Both ports are unscheduled and outside the v1.0 acceptance criteria. This roadmap supersedes earlier platform schedules in feature specs.

Before declaring support, verify permissions, process execution, local control channels, routing and Tailscale on the target OS. The [PRD](PRD.md#cross-platform-support-matrix) describes the platform requirements.

### Frontends and integrations

Optional clients use the existing local Control API and leave routing decisions to Hoopa.

- **Neovim Route-Control Client (`hoopa-ring.nvim`)**: Thin optional Lua client under `clients/nvim/` (`lazy.nvim` `subdir`-ready) with splits for routes, groups/nodes (cancelable latency probes), active connections, usage/quota summaries, Tailscale gates, logs, fuzzy search, and register yanking.
- **Standalone Lean Go TUI**: Keyboard-first multi-pane terminal UI for Neovim-less SSH hosts (no mouse-selection hijacking, narrow-pane layout, ASCII fallback).
- **Lightweight Web Console**: Optional embedded static Web UI accessible via SSH port forwarding or a temporary Tailscale Gate for remote visual dashboards.
- **Additional Notification Integrations**: Native OS desktop notifications and additional webhook templates as workflows evolve.
