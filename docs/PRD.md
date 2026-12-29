# Hoopa — Product Requirements Document (PRD)

English · [简体中文](PRD.zh-CN.md) · [Back to README](../README.md) · [Roadmap](ROADMAP.md)

---

## 1. Product Vision & Positioning

**Hoopa** is a clean, general-purpose, open-source **SSH-native multi-route proxy control plane** for developers. Delivered as a single Go binary, it replaces ad-hoc single-port proxy scripts while closing the headless Linux SSH and concurrent multi-exit gaps left by desktop GUI proxy clients (such as Clash Verge Rev).

Parallel terminal sessions, automation pipelines, containers, and multi-agent coding workflows are first-class use cases — while Hoopa itself stays strictly focused on the **network and proxy control plane** without coupling to any specific application, AI provider protocol, or personal toolchain.

### Product Form
- **Control Plane Binary**: One self-contained **Go** executable per platform delivering:
  1. **Standalone CLI** — low-latency commands that are complete and comfortable on their own: shell proxy toggling, scripting (`--json`), non-fullscreen single-step node picking (`pick`), live inspection (`watch`), and layered diagnostics (`doctor`).
  2. **User-Level Daemon** — exclusive owner of config compilation/publication, runtime rollback, official Mihomo lifecycle management, usage metering, health probing, async notification delivery, and optional userspace Tailscale ingress leases.
  3. **Authenticated Local Control API** — the single loopback contract shared by the CLI, external automation, and any optional interactive frontend.
- **Official Data Plane Separation**: Hoopa does **not** fork, patch, or embed heavy forwarding engines. It orchestrates:
  - **Official, unmodified Mihomo** (installed and upgraded independently) for multi-subscription routing, local split-tunnel policies, and optional native `type: tailscale` outbound;
  - **Existing external proxies** (such as a local or corporate HTTP/SOCKS proxy);
  - **Official, unmodified `tailscaled`** (both host-shared via `--operator` and non-root userspace `--tun=userspace-networking`) for optional single-identity outbound and time-bounded Tailnet ingress.
- **Pluggable Optional Frontends**:
  - Core usability never depends on a fullscreen UI; the standalone CLI remains fast, copy-friendly, and complete.
  - Thin optional UIs — such as a Neovim control client (`hoopa-ring.nvim`), a lean standalone Go TUI, or a lightweight Web console — can be added incrementally on top of the exact same Control API without duplicating business logic.

---

## 2. Core Design Goals & Non-Goals

### Core Goals
1. **Clash-Verge-Grade Usability in SSH**: Non-destructive layered subscription enhancement (local rules survive subscription updates), fast node selection, cancelable latency tests, and clear visibility into routes, connections, and traffic.
2. **True Multi-Exit Concurrency**: Multiple terminal sessions, background jobs, or coding tools can use independent routes simultaneously; switching nodes or refreshing subscriptions on Route A must not disrupt active streaming connections on Route B.
3. **Fail-Closed & Verifiable by Default**: Pinned routes must never silently fall back to `DIRECT` or another exit when upstream targets disappear. Diagnostics must separate what was actually proven from what remains unknown.
4. **Resilient Quota & Outage Awareness**: When a subscription link expires or stops updating, users must not stay blind to quota limits until every node times out. Local byte accounting, subscription health checks, and outage alerts work together as first-class capabilities.
5. **Userspace Tailscale Egress & Temporary Ingress**: Let headless SSH machines reach Tailnets or Exit Nodes cleanly without root, and optionally open time-bounded, non-root Tailnet ingress gates for local loopback services without polluting system `tailscaled` or embedding network tunnels inside unrelated tools.
6. **Smooth Coexistence & Migration**: Support side-by-side operation on independent ports and straightforward import from existing Mihomo configurations for zero-disruption cutover.

### Non-Goals
- **No custom or forked forwarding core** — packet/proxy forwarding stays with official Mihomo, external proxies, and official userspace `tailscaled`.
- **No heavyweight desktop GUI** — no Electron or Tauri shell.
- **No vendor/tool lock-in or AI application protocols** — Hoopa does not hardcode personal or vendor-specific agent profiles, does not implement LLM API clients or cross-route model `diff`, and does not manage agent runtimes, skills, prompts, or application credentials.
- **No silent failover across exits** — explicit failure is preferred over silent region/IP drift.
- **No application lifecycle guardrails or redundant OS schedulers** — idle-agent killing belongs in upper orchestrators; scheduled start/stop belongs in native OS timers (`systemd timer`, `cron`, `launchd`).
- **No temporary prototypes in formal releases** — ad-hoc verification scripts remain scratch artifacts outside the roadmap, releases, and main repository history.

---

## 3. Core Abstractions: Logical Routes & Optional Gates

### Logical Routes (`Routes` — Egress)
Every consumer (shell session, wrapped command, container, UI client, diagnostic command) addresses outbound exits solely by **Route name**, shielding callers from underlying ports, subscription naming churn, and core topology.

Hoopa explicitly distinguishes **three route semantics** (crucial because Mihomo's listener-level `proxy:` binding bypasses general routing rules):

| Route Type | Illustrative Example | Behavior & Guarantee |
| --- | --- | --- |
| **External Proxy Route** | `domestic` → `http://127.0.0.1:10802` | Points to a pre-existing external proxy. Hoopa manages route mapping, client env injection, and basic reachability/exit probes, without managing the upstream process. |
| **Rule-Routed Exit** | `overseas` → Mihomo `10808` | Supports `custom` (local whitelist `DIRECT`, local `reject` `REJECT`, blacklist proxy group, and optional GFWList with conservative `@@` direct exceptions), `hybrid` (local whitelist/reject/blacklist ahead of sanitized subscription inline rules), `subscription`, and ordered multi-target `rules` mode (dispatching traffic to `DIRECT`, `REJECT`, `PROXY`, or portless named outbound pools while forbidding targets on isolated `pinned` routes). Covers everyday single-port split-tunnel workstation traffic. |
| **Pinned / Strict Exit** | `overseas-us`, `sub-backup` → dedicated Mihomo `listener` | Forces all non-loopback traffic entering that listener through a bound subscription/group or isolated inline failover `tiers:`. Enforces **Fail-Closed**: if a subscription refresh empties the bound group or an opt-in circuit breaker trips, compilation blocks activation or binds explicitly to `REJECT`. |

Portless **Named Outbound Pools** (`config/pools.yaml`) complement routes as internal strategy groups (leaf pools or bounded acyclic composite DAGs up to 3 levels supporting `select`, `url-test`, and `fallback`) referenced by multi-target `rule-routed` policies without occupying extra local ports or sharing selectors with `pinned` routes.

### On-Demand Userspace / Host Tailscale Gate (`Gates` — Ingress)
A symmetric, strictly optional control-plane abstraction for **time-bounded inbound access** to loopback services on headless workstations:
- Managed by Hoopa's user daemon using official unmodified `tailscaled` and `tailscale serve` in either `mode: userspace` (isolated `0700` state directory and private Unix socket, optionally sharing one identity with outbound) or `mode: host` (non-destructive per-mapping leases on system `tailscaled` via `--operator`).
- A single node serves multiple declared ports and paths with private Tailnet access to local loopback targets (`127.0.0.1` / `[::1]`) or Hoopa routes. Hoopa never enables or supports public Funnel and rejects host ports with Funnel enabled.
- Gate leases require a TTL. Graceful shutdown attempts immediate removal. Background Serve may stay accessible beyond expiry during a Hoopa outage. Restart retries overdue and interrupted removals and resumes timers for unexpired leases. Unconfirmed cleanup remains visible. Closing the last Gate on a shared node preserves authorized userspace outbound traffic.

---

## 4. Functional Scope

### 4.1 Multi-Source Layered Configuration & Core Lifecycle
- **Multi-Subscription Coexistence**: Cache and validate multiple subscriptions offline, isolate node names via subscription namespaces, safely skip built-in non-remote pseudo-nodes (`direct`, `reject`, `reject-drop`, `pass`, `compatible`), sanitize supported inline subscription `rules:`, and compile them into one official Mihomo runtime configuration so different routes can use different subscriptions concurrently.
- **Layered Enhancement Pipeline** (inspired by Clash Verge Rev):
  1. Raw subscription caches + external proxy declarations + optional local Tailscale outbound declarations;
  2. Local routing policy (whitelist, reject, blacklist, optional GFWList with conservative domain-level `@@` direct exceptions, controlled open-source rule-sets fetched/sanitized by the control plane as inlined text/YAML or pinned local-only `.mrs` `type: file` providers, and ordered multi-target `rules:`) preserved across all refreshes, verifiable offline via `policy test`;
  3. Named outbound pools (portless leaf and bounded DAG composite pools) and logical route definitions (rule-routed listeners with `custom`/`hybrid`/`subscription`/`rules` modes, pinned Fail-Closed listeners with optional inline failover `tiers:`, and route/pool-level `select`/`url-test`/`fallback` failover strategies with manual override and `auto` return);
  4. Machine runtime settings (bind addresses, controller API, DNS, GeoData paths with opt-in scheduled refresh) + optional validated override escape hatch.
- **Safe Activation & Rollback**: All changes run through pre-apply validation (`mihomo -t` + semantic checks for empty groups/missing targets), atomic daemon-owned publication, and automatic rollback to the last runtime-verified snapshot upon activation failure.
- **Core Operations**: Official Mihomo start/stop/restart/logs, GeoData check & download, group/node listing and switching (including `best` fastest-node selection and `select <route> auto`), cancelable latency tests, and active connection inspection/closing.
- **Default route for node operations** — `nodes`, `pick`, `select`, `delay` and `best` use `default_route` when the group is omitted. Explicit routes and pools retain their meaning. A single positional argument to `delay` names a group. Use `--node` for a single candidate on the default route. An unavailable default must never trigger selection on another route.
- **Local setup and completion** — `config init` creates private defaults without replacing existing data. `config show` exposes only a read-only summary. Bash, Zsh and Fish completion may suggest declared names offline and must keep endpoints, credentials and environment values private.

### 4.2 Terminal Session Switching & Extensible Environment Profiles (`env`)
Two high-frequency terminal workflows share the exact same route table:

1. **Current Terminal Session Toggle (`on` / `switch` / `off` / `status`)**
   - Thin shell integration for `bash`, `zsh`, `fish`, and `PowerShell` loaded once per shell profile.
   - `on [route] [--target <profile>]` and `switch [route] [--target <profile>]` resolve the selected route and profile together, defaulting to `default_route` and `generic`. Only the current shell and its future children receive the settings.
   - Switches restore variables dropped by the new profile. A failed update leaves the previous session intact. **`off` restores prior values and export state**, distinguishing empty values from unset variables.
2. **Copyable Environment Reference & Extensible Profiles (`env show` / `run`)**
   - Built-in static export targets handling uppercase/lowercase `HTTP(S)_PROXY`, `ALL_PROXY`, and `NO_PROXY`:
     - **Shells** (`bash`, `zsh`, `fish`, `pwsh`);
     - **Docker** (outputs container-reachable host proxy addresses instead of `127.0.0.1`);
     - **Key-value** (`dotenv`, `ide`);
     - **Reusable launcher JSON** (`exec`, emitting a command/args wrapper that resolves the route dynamically via `hoopa run`).
   - Built-in launch profiles for `run <route> --target <profile> -- <cmd>`, `env show <route> --target <profile> [--launch]`, and `doctor --target <profile>`:
     - **`generic`** (default): standard 8 proxy variables plus `HOOPA_ROUTE`.
     - **`node`**: standard proxy variables plus Node.js ecosystem conventions (`NODE_USE_ENV_PROXY=1`, `GLOBAL_AGENT_*`).
   - **User-defined custom profiles (`env.profiles` in `config.yaml`)**: extend `generic` or `node`, add validated `extra_env` entries using safe placeholders (`{{proxy_url}}`, `{{no_proxy}}`, `{{route}}`), and optionally enable `resident_warning: true` for clients that may reuse a resident background daemon — allowing any external tool or orchestrator to integrate cleanly without hardcoding tool names in Hoopa.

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
  - Attribute traffic by inbound route (`by-route`), outbound strategy group/pool (`by-pool`), subscription, application/process, domain, and node where telemetry exists; separate `DIRECT` and unattributed bytes in rule-routed mode; mark external proxies without telemetry as `unknown`.
  - Support opt-in bidirectional traffic guardrails (`metering.guardrails`, default disabled / `action: alert`) covering local monthly budgets, rolling-window total/upload burst alerts, single-connection large-transfer audits, and optional Fail-Closed circuit breaking (`action: reject`, never falling back to `DIRECT`).
- **Subscription Health & All-Node Outage Detection**
  - **Subscription Validity Checks**: Verify HTTP reachability, parseable YAML with non-empty nodes, expiry countdown thresholds, and estimated remaining quota thresholds. When refresh fails, **keep serving the last valid cached subscription** and report *"subscription update failed"* separately from *"cached nodes still operational"*.
  - **Anti-False-Positive Outage Detection**: Before raising an outage alert, rule out local host network loss and single probe-target failures, then run rate-limited batched re-probes. Distinguish **Route Outage**, **Pool Outage**, and **Subscription Outage**.

### 4.4 Layered Diagnostics (`doctor`)
- **Evidence-Tiered `doctor`**:
  - **Layer 1 (Ingress & Probe)**: Route availability, local listener ownership and reachability, active subscription snapshot & age, three-signal health status, recent `DIRECT` dial-error domain aggregation from redacted core logs, and optional explicitly requested probe-observed exit IP/region.
  - **Layer 2 (Client Path Attribution)**: Correlate a bounded foreground child's live TCP socket to the target managed listener and proxy records; whenever telemetry cannot prove the path, explicitly display *"client path unknown"*.
  - **Layer 3 (Anti-Leak Self-Check)**: Run a trusted, repeatable challenge-response adapter against the route and against a reserved, guaranteed-closed local proxy port; if the closed-port run still produces a fresh reply, report bypass risk (`NO_PROXY`, ambient overrides, or resident process reuse).
- Application-level API checks (such as comparing AI provider model catalogs or streaming endpoints across routes) remain outside Hoopa's scope; callers needing them can invoke `hoopa run <route> -- <command>` from external scripts or upper-layer tools.

### 4.5 Unified Userspace & Host Tailscale Egress and On-Demand Gate
- **Unified Single-Identity Model (`config/tailscale.yaml`, disabled by default)**:
  - **`mode: host`**: Reuses existing system `tailscaled` via `DIRECT` coexistence rules (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) and non-destructive per-mapping `tailscale serve` leases (requires `--operator`, never runs `serve reset` or stops host `tailscaled`).
  - **`mode: userspace`**: Orchestrates one Hoopa-managed non-root `tailscaled --tun=userspace-networking` in an isolated `0700` state directory and private Unix socket (zero conflict with `/var/run/tailscale`), optionally sharing the same Tailnet identity for Mihomo outbound through the Hoopa loopback SOCKS5 guard (`hoopa-ts-default`). The guard rejects connections until the node is running, requires an online exit when configured, and limits Tailnet-only connections to known Tailnet IPs, known peer names, and accepted non-default subnet routes. Stopping the Hoopa daemon tears down Gates Fail-Closed and stops any Hoopa-managed `userspace` `tailscaled`.
  - **`extra_mihomo_outbounds` (optional)**: Compiles secondary Tailnets/Headscale networks into official Mihomo native `type: tailscale` proxies (`hoopa-ts-<name>`) with isolated `0700` `state-dir`s outside read-only `mihomo-home` (via explicit controlled `SAFE_PATHS`), scratch `TmpDir` substitution during `mihomo -t`, and optional portless internal `ts://` MagicDNS (`enhanced-mode: redir-host`). Untrusted remote subscriptions never control local Tailscale state directories.
- **On-Demand Single-Node Multi-Port Gate & NAT Stabilization**:
  - Expose declared loopback HTTP/TCP targets (`127.0.0.1:<port>` / `[::1]:<port>`) or published Hoopa routes (`--proto tcp` with configurable exposed port) on one node via private Tailnet `tailscale serve`. Hoopa never enables or supports public Funnel and rejects host ports with Funnel enabled. Static directory serving and reserved Hoopa ports are prohibited.
  - Manage bounded TTL leases (`open`, `list`, `extend`, `close`, `login`, `logout`, `logs`) and revoke mappings on expiry, exposed-route removal, port change, circuit-breaker trip, or graceful daemon shutdown. After a crash, startup verifies managed process identity with `pidfd`, cleans up expired leases immediately, and resumes unexpired TTL timers. Closing the last Gate on a shared userspace outbound node resets Serve while `tailscaled` continues to serve outbound traffic. Gate lifecycle also includes ephemeral node cleanup (`--state=mem:` + `logout`), strict secret redaction (`auth-key` never logged), and event/notification integration (`scope_kind: gate`).
  - Strip ambient proxy env variables by default (`control_proxy.mode: direct`) to avoid breaking UDP NAT traversal; support fixed `--udp-port`, explicit anti-loop `control_proxy.mode: route` (HTTPS control plane and TCP DERP fallback only — UDP WireGuard is not proxied), and structured `direct` vs `DERP` / `netcheck` diagnostics in `gate status` and `doctor --tailscale`.

### 4.6 Event Bus & Extensible Notifications
- **Pluggable Notification System**:
  - Event-driven subscriptions scoped by **route/subscription, event type, and severity**.
  - **Async, deduplicated delivery**: coalesce repeated failures, include affected scope plus a suggested `doctor` command, and emit a follow-up **recovery notification** when healthy again.
  - **Channels**: Terminal/Log, **DingTalk Webhook**, Generic Webhook (Feishu / Slack / Telegram / custom receivers), and optional local desktop notifications.
  - **Key Events**: Subscription refresh failure, automatic config rollback, expiry/quota warning, route/pool/subscription outage, opt-in traffic guardrail alerts & Fail-Closed circuit-breaker notices (local monthly budget, rolling burst, large connection, breaker trip/reset/expiry), and Tailscale Gate lifecycle notices (opened / expiring / closed).

### 4.7 Linux SSH onboarding and migration

- **Installation.** Support Linux amd64 and arm64 without root. Compare CLI and daemon tools with running versions. Verify and install official, unmodified binaries only on request. Prefer explicit paths, then private selections, then PATH. External-only and Gate-only workflows can omit Mihomo. Keep the existing GeoData commands.
- **Evidence.** Report publication, listener ownership, dependencies, authentication and local outbound eligibility separately. Preserve differences among mixed pool members. Unknowns fail strict checks. Remote reachability needs separate verification. Diagnostics are previewed locally.
- **User control.** Preview initialization and validated scalar edits. Obtain separate choices for shell integration, downloads and a user unit. Use a predictable workspace and PATH. Never elevate privileges, change linger or manage system services.
- **Recovery.** Keep failure recovery against the last known good snapshot. Separately retain up to ten previously verified versions for runtime diff and undo. Cold restoration requires opt-in and respects intentional stops. Reject expired Gate reuse, subscription identity changes and breaker bypass. Report delivery health independently and preview replay before explicit enqueue. Require exclusive offline telemetry recovery, preserving old files, breaker restrictions and gap records.

See [migration and acceptance](LINUX-SSH.md), [recovery](RECOVERY.md) and the [CLI and API addendum](../specs/005-linux-ssh-readiness/contracts/linux-ssh.md).

---

## 5. Technology Stack, Repository Layout & Cross-Platform Strategy

### Technology Decision: Go (`github.com/poryatlas/hoopa`)
- **Why Go**: Single static binary per platform with ~5–15ms CLI startup (critical when shells and wrappers spawn routed commands frequently), low-overhead concurrency for daemon streaming/probes, zero-CGO SQLite (`modernc.org/sqlite`), native alignment with the Mihomo ecosystem, and straightforward `go:embed` if an optional Web UI is added later.
- **Why official external data planes instead of embedded cores**: Keeping Mihomo and `tailscaled` as official external binaries keeps `hoopa` compact and fast, avoids massive dependency trees (such as embedding `tailscale.com/tsnet`), and lets users adopt upstream security patches immediately.
- **Why all-lowercase module & repo slug**: `github.com/poryatlas/hoopa` avoids Go module proxy case-encoding pitfalls across case-insensitive filesystems on macOS and Windows.

### Target Repository & Go Package Blueprint (`v0.1+`)
Following official Go module layout conventions, all Go domain packages remain private under `internal/` (Hoopa's public contract is its CLI and Local Control API, not Go library imports — no top-level `pkg/`):

```text
hoopa/
├── cmd/hoopa/          # Thin binary entrypoint (CLI & daemon dispatch)
├── internal/
│   ├── cli/            # Commands, --json output, pick/watch, env/run/doctor UX
│   ├── daemon/         # User-level daemon & authenticated Control API server
│   ├── compiler/       # 4-layer Mihomo config compiler, namespace isolation & validation
│   ├── core/           # Official Mihomo process lifecycle, reload & snapshot rollback
│   ├── envfmt/         # Shell integrations, copyable snippets & extensible env profiles
│   ├── route/          # External / rule-routed / pinned route domain model
│   ├── sub/            # Multi-subscription cache, parser & refresh journal
│   ├── policy/         # Persistent local whitelist, blacklist & GFWList rules
│   ├── store/          # Atomic config/state I/O, locking & permissions enforcement
│   ├── meter/          # Cumulative core byte counter deltas, SQLite store & quota calc
│   ├── health/         # Subscription health & anti-false-positive outage detection
│   ├── doctor/         # Layered diagnostics, TCP path attribution & anti-leak self-check
│   ├── notify/         # Async deduplicated event bus & DingTalk/Webhook sinks
│   ├── tailscale/      # Official userspace/host tailscaled & Tailscale outbound/gate control
│   └── platform/       # OS-specific exec/proc/paths/ACL/socket adapters
├── clients/            # Optional thin API frontends (e.g., Neovim plugin, added on demand)
├── docs/               # PRD, ROADMAP & architecture docs
├── testdata/           # Sanitized deterministic test fixtures
└── go.mod
```

### Cross-Platform Support Matrix

Linux SSH is the supported runtime through `v1.0`. Native macOS and Windows support is [optional future work](ROADMAP.md#future--optional-extensions) with no scheduled release. The last two columns describe design requirements for possible ports.

| Capability Layer | Linux (SSH Primary) | macOS (optional) | Windows (optional) |
| --- | --- | --- | --- |
| Route model, config compiler, rollback, CLI/API, metering, `doctor`, notifications | Tier 1 (`v0.1`–`v0.3`) | Under consideration | Under consideration |
| Userspace Tailscale egress & temporary Gate | Tier 1 (`v0.3`) | Under consideration | Under consideration |
| Process execution (`run` / stdio / cancel / exit codes) | `exec` replacement | `exec` replacement | Child process + signal/exit-code forwarding |
| Config & secret storage permissions | XDG dirs (`0700`/`0600`) | macOS User dirs (`0700`/`0600`) | AppData + Windows ACLs |
| Control API transport | Loopback auth HTTP + Unix socket | Loopback auth HTTP + Unix socket | Loopback auth HTTP + Named pipe |
| OS service auto-start & process attribution | systemd user service + `/proc` | launchd (staged) | Windows service / Task Scheduler (staged) |

---

## 6. Ecosystem Boundaries

- **Hoopa**: Sole source of truth for proxy core lifecycle, subscriptions, local routing policies, logical routes, usage/health/notifications, userspace Tailscale egress/gates, and generic client proxy injection.
- **External Launchers, Orchestrators & Environment Managers**: Own application runtimes, plugins, skills, and application credentials; integrate cleanly with Hoopa via `hoopa env resolve`, `hoopa run <route> [--target <profile>] -- <cmd>`, user-configured `env.profiles`, or Hoopa's authenticated local Control API without duplicating port mappings or managing network tunnels themselves.
