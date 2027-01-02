# Hoopa — Product Requirements Document (PRD)

English · [简体中文](PRD.zh-CN.md) · [Back to README](../README.md) · [Roadmap](ROADMAP.md)

---

**007 · v1.0 ingress extension (in development)** — Inbound stays off by default. Temporary Gates default to TCP and expire within 12 hours. Explicitly approved services use finite, revocable grants. Both support single-target HTTPS. Issuance requires confirmation of the bound node’s full name, which becomes public in certificate transparency logs. Access stays private to the Tailnet. Existing pairings remain intact. [Scope and acceptance](../specs/007-ring-https-services/spec.md) · [Ring services and T3 routes](RING-SERVICES.md)

## 1. Product Vision & Positioning

**Hoopa** is a clean, general-purpose, open-source **multi-route proxy control plane** for developers across **Linux SSH servers (`amd64`, `arm64`)** and **macOS workstations (`darwin/arm64`, `darwin/amd64`)**. Delivered as a lean Go binary with zero host TUN, VPN, or administrator privilege requirements, it replaces ad-hoc single-port proxy scripts while closing the headless SSH and concurrent multi-exit gaps left by desktop GUI proxy clients (such as Clash Verge Rev).

Parallel terminal sessions, automation pipelines, containers, and multi-agent coding workflows are first-class use cases — while Hoopa itself stays strictly focused on the **network and proxy control plane** without coupling to any specific application, AI provider protocol, or personal toolchain.

### Product Form
- **Core Control Plane Binary (`hoopa`)**: One self-contained **Go 1.27.4** executable per platform (`0` `tailscale.com` packages in its dependency closure) delivering:
  1. **Standalone CLI** — low-latency commands that are complete and comfortable on their own: shell proxy toggling, scripting (`--json`), non-fullscreen single-step node picking (`pick`), live inspection (`watch`), layered diagnostics (`doctor`), and unified `hoopa ring` control.
  2. **User-Level Daemon** — exclusive owner of config compilation/publication, runtime rollback, official Mihomo lifecycle management, usage metering, health probing, async notification delivery, and optional `hoopa-ring` supervision/authorization.
  3. **Authenticated Local Control API** — the single loopback contract (`/v1/*` and `/v2/ring/*`) shared by the CLI, external automation, and any optional interactive frontend.
- **Official Data Plane & Optional Companion Plugin Separation**: Hoopa does **not** fork, patch, or embed heavy forwarding engines into its core binary. It orchestrates:
  - **Official, unmodified Mihomo (`v1.19.36`)** (installed and upgraded independently; `debug/elf` on Linux, thin `debug/macho` on macOS) for multi-subscription routing and local split-tunnel policies;
  - **Existing external proxies** (such as a local or corporate HTTP/SOCKS proxy);
  - **Optional, on-demand companion plugin (`hoopa-ring`)** — maintained in a separate Go `1.27.4` module (`plugins/hoopa-ring/`), installed explicitly via `hoopa deps install hoopa-ring` (checksum-verified, release-matched, compiled with stripped release omit tags linking official unmodified `tailscale.com/tsnet` and `tailscale.com/feature/relayserver`). Users who do not install `hoopa-ring` incur zero Tailnet dependency bloat or runtime overhead.
- **Pluggable Optional Frontends**:
  - Core usability never depends on a fullscreen UI; the standalone CLI remains fast, copy-friendly, and complete.
  - Thin optional UIs — such as a Neovim control client (**`hoopa.nvim`**), a lean standalone Go TUI, or a lightweight Web console — consume the exact same Control API without duplicating business logic or accessing private plugin sockets directly.

---

## 2. Core Design Goals & Non-Goals

### Core Goals
1. **Clash-Verge-Grade Usability in Terminals**: Non-destructive layered subscription enhancement (local rules survive subscription updates), fast node selection, cancelable latency tests, and clear visibility into routes, connections, and traffic.
2. **True Multi-Exit Concurrency**: Multiple terminal sessions, background jobs, or coding tools can use independent routes simultaneously; switching nodes, refreshing subscriptions, or toggling `hoopa-ring` capabilities must not disrupt active streaming connections on unrelated routes.
3. **Fail-Closed & Verifiable by Default**: Pinned routes and protected Ring matches must never silently fall back to `DIRECT`, host DNS, or another exit when upstream targets disappear or capabilities are revoked. Diagnostics must separate verified observations from unknown states.
4. **Resilient Quota & Outage Awareness**: When a subscription link expires or stops updating, users must not stay blind to quota limits until every node times out. Local byte accounting, subscription health checks, and outage alerts work together as first-class capabilities while keeping Ring counters isolated from proxy subscription usage.
5. **Optional On-Demand Private Tailnet (`hoopa-ring`) with Strict Security Controls**: Let developers on Linux and macOS access Tailnet peers dynamically (`Reach`), publish loopback applications through temporary Gates or approved services (`Expose`), and optionally run private Peer Relay (`Relay`) from a single managed identity — with three default-off switches, persistent `lockdown`, recurring schedules, sleep/wake protection, and layered connectivity diagnostics, without host TUN/VPN, root privileges, or external `tailscaled` orchestration.
6. **Smooth Coexistence, Native Cross-Platform Parity & Safe Migration**: Deliver native Linux (`amd64`, `arm64`) and macOS (`arm64`, `amd64`) parity, coexist side-by-side with existing proxies and system Tailscale desktop/host apps, and enforce a safe, reversible migration interlock when retiring legacy v0.3 external `tailscaled` setups.

### Non-Goals
- **No custom or forked forwarding cores & zero `tailscale.com` in core `hoopa`** — proxy forwarding stays with official unmodified Mihomo and external proxies; optional Tailnet networking is isolated strictly inside the independently installed `hoopa-ring` companion plugin.
- **No Tailnet Exit Nodes, subnet routing, public Funnel, or HTTP/HTTPS path Serve** — Ring neither advertises nor consumes Exit Nodes (public internet egress belongs to Hoopa's proxy subscriptions), rejects `accept_routes`, never enables public Funnel, and never runs HTTP/HTTPS path-rewriting Serve proxies or unapproved TLS certificate issuance.
- **No host TUN/VPN interfaces & no automatic external `tailscaled` orchestration** — Hoopa operates entirely in user space without admin privileges and retires v0.3 external `tailscaled` / host `tailscale serve` management via a mandatory migration interlock.
- **No proxy-traffic-triggered auto-wake from `stopped`** — ordinary proxy requests hitting a protected Ring route while Ring is `stopped` or locked down fail closed immediately without launching `hoopa-ring`.
- **No heavyweight desktop GUI** — no Electron or Tauri shell.
- **No vendor/tool lock-in or AI application protocols** — Hoopa does not hardcode personal or vendor-specific agent profiles, does not implement LLM API clients or cross-route model `diff`, and does not manage agent runtimes, skills, prompts, or application credentials.
- **No silent failover across exits** — explicit failure is preferred over silent region/IP drift.
- **No temporary prototypes in formal releases** — ad-hoc verification scripts remain scratch artifacts outside the roadmap, releases, and main repository history.

---

## 3. Core Abstractions: Logical Routes & Hoopa Ring

### Logical Routes (`Routes` — Egress)
Every consumer (shell session, wrapped command, container, UI client, diagnostic command) addresses outbound exits solely by **Route name**, shielding callers from underlying ports, subscription naming churn, and core topology.

Hoopa explicitly distinguishes **three route semantics** (crucial because Mihomo's listener-level `proxy:` binding bypasses general routing rules):

| Route Type | Illustrative Example | Behavior & Guarantee |
| --- | --- | --- |
| **External Proxy Route** | `domestic` → `http://127.0.0.1:10802` | Points to a pre-existing external proxy. Hoopa manages route mapping, client env injection, and basic reachability/exit probes, without managing the upstream process. |
| **Rule-Routed Exit** | `overseas` → Mihomo `10808` | Supports `custom` (local whitelist `DIRECT`, local `reject` `REJECT`, blacklist proxy group, and optional GFWList with conservative `@@` direct exceptions), `hybrid` (local whitelist/reject/blacklist ahead of sanitized subscription inline rules), `subscription`, and ordered multi-target `rules` mode (dispatching to `DIRECT`, `REJECT`, `PROXY`, `ring`, or portless named outbound pools while forbidding targets on isolated `pinned` routes). Optional `ring: auto` (+ `ring_domains`) emits a protected first-match prefix routing Tailnet CIDRs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), `*.ts.net`, and configured aliases to `hoopa-ring-default`, and appends `ring` as a live selector candidate. |
| **Pinned / Strict Exit** | `overseas-us`, `private-net` → dedicated Mihomo `listener` | Forces all non-loopback traffic entering that listener through a bound subscription/group, isolated inline failover `tiers:`, or dedicated `target: ring` (zero subscription required). Enforces **Fail-Closed**: if a subscription refresh empties the bound group, a circuit breaker trips, or Ring outbound is disabled/revoked, compilation blocks activation or rejects explicitly without falling back to `DIRECT`. |

Portless **Named Outbound Pools** (`config/pools.yaml`) complement routes as internal strategy groups (leaf pools or bounded acyclic composite DAGs up to 3 levels supporting `select`, `url-test`, and `fallback`) referenced by multi-target `rule-routed` policies without occupying extra local ports or sharing selectors with `pinned` routes.

### Hoopa Ring: Optional On-Demand Companion Mesh (`Reach` / `Expose` / `Relay`)
A single-identity, strictly optional, default-off private Tailnet subsystem hosted in the independently installed **`hoopa-ring`** companion plugin and governed via `config/ring.yaml` (`schema_version: v2`), unified `hoopa ring` CLI, and authenticated `/v2/ring/*` Control API:
- **Three independent default-off switches** (`outbound`, `inbound`, `relay`, with mode shortcuts `stopped`, `outbound-only`, `inbound-only`, `relay-only`, `bidirectional`). Turning all three off exits `hoopa-ring` completely (zero processes, zero RSS, zero listeners).
- **`Reach` (Peer TCP Outbound)**: Netstack-only Peer TCP dialing over the daemon's stable local TLS-pinned bridge (`hoopa-ring-default`), supporting `ring: auto` + `ring_domains`, live selector switching (`hoopa select <route> ring`), and dedicated `pinned` `target: ring` routes with **zero Mihomo reloads or restarts** across Ring capability toggles or plugin restarts.
- **`Expose` (Time-Bounded Loopback TCP Gates)**: Temporarily expose literal loopback TCP targets (`127.0.0.1:<port>` / `[::1]:<port>`) to authorized Tailnet peers with mandatory bounded TTLs (default `2h`, max `12h`), 3-layer `WhoIs` source allowlists (`global`, `preset`, and CLI layers intersected strictly), CAS lease revisions (`--lease-id` / `--revision`), and strict exclusion of Hoopa's Control API, managed proxy/controller/DNS ports, and plugin/Relay ports.
- **`Expose` (007 extension)** — Protocol and lifetime are independent. TCP passes bytes through. HTTPS terminates TLS for a single bound hostname, enforces SNI and HTTP authority, and proxies HTTP/1.1 and WebSocket upgrades to one loopback backend. Production accepts only publicly trusted certificates for the bound Ring identity. Require explicit consent to publish the full name in certificate transparency logs. Do not configure Serve, private roots or Funnel.
- **`Relay` (Opt-In Private Peer Relay)**: Optional user-owned UDP Peer Relay (`relay.enabled: true` with explicit UDP port `1024-65535` and `tailscale.com/cap/relay` Grant), independent of `outbound` and `inbound`, guarded by 3-way revocation proofs and a mandatory OS pre-sleep barrier (failing closed with `relay_suspend_guard_unavailable` whenever unprovable).

---

## 4. Functional Scope

### 4.1 Multi-Source Layered Configuration & Core Lifecycle
- **Multi-Subscription Coexistence**: Cache and validate multiple subscriptions offline, isolate node names via subscription namespaces, safely skip built-in non-remote pseudo-nodes (`direct`, `reject`, `reject-drop`, `pass`, `compatible`), sanitize supported inline subscription `rules:`, and compile them into one official Mihomo runtime configuration so different routes can use different subscriptions concurrently.
- **Layered Enhancement Pipeline** (inspired by Clash Verge Rev):
  1. Raw subscription caches + external proxy declarations + optional declarative `config/ring.yaml` (`schema_version: v2`);
  2. Local routing policy (whitelist, reject, blacklist, optional GFWList with conservative domain-level `@@` direct exceptions, controlled open-source rule-sets fetched/sanitized by the control plane as inlined text/YAML or pinned local-only `.mrs` `type: file` providers, Ring protected prefix when `ring: auto`, and ordered multi-target `rules:`) preserved across all refreshes, verifiable offline via `policy test`;
  3. Named outbound pools (portless leaf and bounded DAG composite pools) and logical route definitions (rule-routed listeners with `custom`/`hybrid`/`subscription`/`rules` modes and optional `ring: auto`/`ring_domains`, pinned Fail-Closed listeners with optional inline failover `tiers:` or dedicated `target: ring`, and route/pool-level `select`/`url-test`/`fallback` failover strategies with manual override and `auto` return);
  4. Machine runtime settings (bind addresses, controller API, DNS, GeoData paths with opt-in scheduled refresh) + optional validated override escape hatch.
- **Safe Activation, Bridge Isolation & Rollback**: Mihomo configuration changes run through pre-apply validation (`mihomo -t` + semantic checks for empty groups/missing targets), atomic daemon-owned publication, and automatic rollback to the last runtime-verified snapshot upon activation failure. Persisted snapshots keep `hoopa-ring-default` at `type: reject` (never embedding bridge secrets); only live daemon activation binds the verified TLS-pinned local bridge. Rollbacks and cold recovery strictly refuse legacy v0.3 `DIRECT` coexistence snapshots or retired native `type: tailscale` outbounds, and never broaden Ring grants, resurrect expired Gates, or clear persistent `lockdown`.
- **Core Operations**: Official Mihomo start/stop/restart/logs, GeoData check & download, group/node listing and switching (including `best` fastest-node selection, `select <route> auto`, and `select <route> ring`), cancelable latency tests, and active connection inspection/closing.
- **Default route for node operations** — `nodes`, `pick`, `select`, `delay`, and `best` use `default_route` when the group is omitted. Explicit routes and pools retain their meaning. A single positional argument to `delay` names a group. Use `--node` for a single candidate on the default route. An unavailable default must never trigger selection on another route.
- **Local setup and completion** — `config init` creates private defaults without replacing existing data. `config show` exposes only a read-only summary. Bash, Zsh, and Fish completion may suggest declared names offline and must keep endpoints, credentials, and environment values private.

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
Hoopa strictly separates four distinct signals so users can diagnose issues immediately: **(1) Plan Quota**, **(2) Subscription Refresh Health**, **(3) Live Proxy Node Availability**, and **(4) Ring Transport Health**.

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
- **Accurate Local Metering Architecture & Ring Telemetry Separation**
  - **Do not rely solely on low-frequency polling of `/connections`**, which drops short-lived requests (API calls, quick TLS handshakes).
  - Anchor totals on persisted **cumulative core byte counters** in SQLite (`TelemetrySchemaVersion = 2`, upgrading transactionally from v1 with a verified backup while retaining read-only historical `gate` scope queries), segmented across core restarts, with explicit gap markers whenever telemetry collection is interrupted. Rate integration is treated as secondary estimation only.
  - Attribute traffic by inbound route (`by-route`), outbound strategy group/pool (`by-pool`), subscription, application/process, domain, and node where telemetry exists; separate `DIRECT` and unattributed bytes in rule-routed mode; mark external proxies without telemetry as `unknown`.
  - Keep **Ring Peer, Gate, and Relay observability counters strictly separate** from Mihomo subscription metering so traffic traversing both components is never double-counted against subscription quotas.
  - Support opt-in bidirectional traffic guardrails (`metering.guardrails`, default disabled / `action: alert`) covering local monthly budgets, rolling-window total/upload burst alerts, single-connection large-transfer audits, and optional Fail-Closed circuit breaking (`action: reject`, never falling back to `DIRECT`).
- **Subscription Health & All-Node Outage Detection**
  - **Subscription Validity Checks**: Verify HTTP reachability, parseable YAML with non-empty nodes, expiry countdown thresholds, and estimated remaining quota thresholds. When refresh fails, **keep serving the last valid cached subscription** and report *"subscription update failed"* separately from *"cached nodes still operational"*.
  - **Anti-False-Positive Outage Detection**: Before raising an outage alert, rule out local host network loss and single probe-target failures, then run rate-limited batched re-probes. Distinguish **Route Outage**, **Pool Outage**, and **Subscription Outage**.

### 4.4 Layered Diagnostics (`doctor`)
- **Core Proxy `hoopa doctor` (Evidence-Tiered)**:
  - **Layer 1 (Ingress & Probe)**: Route availability, local listener ownership and reachability, active subscription snapshot & age, three-signal health status, recent `DIRECT` dial-error domain aggregation from redacted core logs, and optional explicitly requested probe-observed exit IP/region.
  - **Layer 2 (Client Path Attribution)**: Correlate a bounded foreground child's live TCP socket to the target managed listener and proxy records; whenever telemetry cannot prove the path, explicitly display *"client path unknown"*.
  - **Layer 3 (Anti-Leak Self-Check)**: Run a trusted, repeatable challenge-response adapter against the route and against a reserved, guaranteed-closed local proxy port; if the closed-port run still produces a fresh reply, report bypass risk (`NO_PROXY`, ambient overrides, or resident process reuse).
- **Ring Layered Diagnostics (`hoopa ring doctor`, `ping`, `netcheck`, `status`, `watch`, `history`, `logs`)**:
  - **Layers L0–L6 + Relay**: L0 plugin trust/IPC/schedule → L1 control connectivity (`Self.Online` + health) & key expiry (`7d`/`3d`/`1d`) → L2 Home DERP & regional recent-min latencies → L3 cached node vs explicit `--standalone` host underlay NAT/UDP/IPv6 profile → L4 multi-sample Disco/TSMP peer probes (separating cold-start warm-up samples 1–2 from stable samples 3–5 and flagging probe-induced path changes) → L5 authorized peer target TCP check → L6 end-to-end verified Ring route & bridge correlation (zero-payload TCP handshake by default on arbitrary ports such as `:22`, reporting `application_outcome: "inconclusive_no_app_probe"` and `client_path_unknown` when attribution is unprovable) → local Peer Relay health.
  - **Six-State Path Classification & 15 Deterministic Root-Cause Rules**: Separately classifies `direct`, `peer_relay`, `derp`, `derp_likely`, `idle`, and `unknown` with timestamps, sources, and confidence (never treating Home DERP alone as active relay), and resolves structured root-cause findings separating observed evidence from confidence-rated possible causes and suggested next commands.
  - **Diagnostic Permission Matrix**: Strictly obeys Ring security states — in `stopped`, `lockdown`, outside schedule windows, `inbound-only`, `relay-only`, or `inbound+relay`, diagnostics never cold-start `hoopa-ring` or emit active outbound probes, returning timestamped cache or passive observations only. Legacy `hoopa doctor --tailscale` is retired and exits 3 with `migration_required`.
- Application-level API checks (such as comparing AI provider model catalogs or streaming endpoints across routes) remain outside Hoopa's scope; callers needing them can invoke `hoopa run <route> -- <command>` from external scripts or upper-layer tools.

### 4.5 Optional `hoopa-ring` Companion Plugin, Security Controls & Legacy Migration
- **On-Demand Packaging, Trust & Private IPC**:
  - `hoopa-ring` is installed explicitly via `hoopa deps install|check|upgrade|prune hoopa-ring` (never auto-downloaded by read-only commands), verified for ownership, non-group/world-writable regular file permissions, OS/arch, and trusted release SHA-256 digest before execution.
  - Daemon-to-plugin IPC runs exclusively over private `0600` Unix Domain Sockets in short-path `0700` runtime directories (`<= 103` UTF-8 bytes for macOS `sun_path` safety; zero TCP fallback), using inherited-FD one-time bootstrap secrets, bidirectional HMAC with monotonic anti-replay sequences, kernel peer-credential/PID verification, exclusive `state/ring/node/` identity locking, and a parent-death pipe + liveness heartbeat ensuring autonomous plugin fail-closed exit within `<= 15s` if the daemon dies or freezes.
- **Three-Switch Security Controls, Lockdown & Five-Level Precedence**:
  - `outbound`, `inbound`, and `relay` all default to `false` (`stopped`, plugin exited); `hoopa ring login` is AuthN-only (leaves `stopped`, `template_armed=false`), bare `hoopa ring up` activates only a non-zero committed template (rejecting `template_empty` / `outside_window`), and all non-zero manual overrides (`--mode`, `--outbound/--inbound/--relay`, `enable`, `relay on`) require explicit `--for` (`invalid_request` when omitted). Each toggle enforces revocation-first semantics (new admissions blocked immediately, affected active streams terminated within `<= 2s`).
  - `outbound.allowed_peers` strictly distinguishes omitted/`null` (currently visible peers), explicit `[]` (deny all), and non-empty stable peer IDs; aliases (`outbound.aliases`) never widen the allowlist or fall back to host DNS.
  - `inbound` Gates require loopback TCP targets (`127.0.0.1:<p>` / `[::1]:<p>`), bounded TTL (`1m..12h`, default `2h`), 3-layer `WhoIs` source allowlists (intra-layer OR, inter-layer AND; omitted-all or explicit empty layer denies all), CAS revisions, and strict exclusion of reserved Hoopa/Mihomo/plugin/Relay ports.
  - `inbound.services` adds named declarations to schema v2. `hoopa ring apply` commits eligible changes by digest and revision without starting the plugin or granting access. Service consent digests use `DigestVersion: 2` (excluding `schedule.max_session`, while full config commit digests retain it and legacy v1 approvals are checked against v1). Changes affecting managed routing require full apply. Check the current declaration, identity, source filters, reserved ports, target listener and approval before publishing through the same Gate policy.
  - Long-lived approval permits a succession of finite grants limited by `inbound.max_ttl` (`<= 12h`), `schedule.max_session` (default `12h`, configurable `1m..72h`, decoupled from `<= 12h` wire slices rotated 15m early), window, and key validity. Preserve streams only across uninterrupted renewals. Persist explicit pauses. After restart, `when-authorized` may restore an unchanged approval only for the same verified listener. A replacement listener requires a new approval even at the same address. Rollback cannot restore withdrawn consent.
  - `relay` requires explicit UDP port (`1024-65535`), `tailscale.com/cap/relay` Grant, blocking on unexpected pre-existing on-disk Relay preferences, verified 3-way revocation (zero sessions, `RelayServerPort == nil` readback, OS UDP port release), and a proven OS pre-sleep barrier (otherwise refusing activation with `relay_suspend_guard_unavailable`).
  - **Five-level lifecycle precedence**: (1) Durable `lockdown` > (2) Manual stop / per-capability stop mask / expiry > (3) Current-window idle suppression (`idle_timeout`) > (4) Bounded temporary override (`--for`, bounded by `max_session`, leaving `ring.yaml` unchanged) > (5) Recurring IANA timezone/DST schedule windows (`schedule.windows`). Sleep/wake protection uses a 250ms 3-branch fault-typed clock policy across UTC, monotonic, and suspend-aware clocks (Linux `CLOCK_BOOTTIME`, macOS `mach_continuous_time`), exposing `clock_diagnostics` in `hoopa ring status` and negotiating `"clock_policy_v2"` in IPC v2. Non-Relay committed policies on hosts without a startup kernel wake counter may perform bounded `1s/2s/4s` auto-recovery after confirmed old-child exit, 3×500ms stability samples, and durable constraint re-verification; temporary manual sessions and Gates never auto-recreate, and Relay strictly retains pre-sleep 3-way revocation and manual re-auth.
- **Safe Legacy Migration Interlock & v0.3 Retirement**:
  - `hoopa ring migrate --dry-run` (read-only) and offline `hoopa ring migrate --apply` enforce a mandatory legacy Serve cleanup interlock with **zero `--force` bypass**.
  - Operators upgrading from v0.3 run `hoopa gate close --all --seal-migration` on the transition v0.3 release to seal new Gate opens, close Hoopa-owned Serve mappings, verify clean Serve state, and write a one-time `cleanup_receipt`, then stop legacy services (`hoopa daemon stop --with-core`) before applying offline migration with explicit `--coexistence-route ROUTE=auto|off` and `--magic-dns-suffix` choices.
  - Legacy `hoopa tailscale`, `hoopa gate`, and `hoopa doctor --tailscale` exit 3 (`migration_required`); former authenticated HTTP endpoints return `410 Gone` (`migration_required`); legacy `tailscaled.state` files are never copied directly; historical `gate` telemetry remains readable via `hoopa events list --scope-kind gate`.

### 4.6 Event Bus & Extensible Notifications
- **Pluggable Notification System**:
  - Event-driven subscriptions scoped by **route, subscription, pool, core, `ring`, `ring_peer`**, event type, and severity (preserving read-only historical `gate` queries and legacy rule references).
  - **Async, deduplicated delivery**: coalesce repeated failures, include affected scope plus a suggested `doctor` / `ring doctor` command, and emit a single **recovery notification** when healthy again.
  - **Strict Webhook Redaction**: Ring webhook bodies are restricted to a fixed sanitized field whitelist (`schema,event_id,occurred_at,transition,severity,scope_kind,scope_alias,code,region,previous_path,path,rtt_ms,delta_ms,duration_ms,coverage,action`), stripping keys, auth URLs, tokens, raw endpoints/ports, private identifiers, tags, and local paths before logging, persistence, delivery, and replay.
  - **Channels**: Terminal/Log, **DingTalk Webhook**, Generic Webhook (Feishu / Slack / Telegram / custom receivers), and optional local desktop notifications.
  - **Key Events**: Subscription refresh failure, automatic config rollback, expiry/quota warning, route/pool/subscription outage, opt-in traffic guardrail alerts & Fail-Closed circuit-breaker notices, and 10 `ring_*` alerts (`ring_control_disconnected`, `ring_peer_unreachable`, `ring_path_degraded`, `ring_path_flapping`, `ring_latency_high`, `ring_key_expiring`, `ring_observation_gap`, `ring_plugin_failed`, `ring_relay_unavailable`, `ring_gate_expiring`).

### 4.7 Linux & macOS Onboarding, Packaging and Migration

- **Dual-Platform Installation**: Support Linux (`amd64`, `arm64`) and macOS (`arm64`, `amd64`) without root or admin privileges. Verify and install official unmodified Mihomo (`v1.19.36`, `debug/elf` on Linux, thin `debug/macho` on macOS) and optional release-matched `hoopa-ring` only on explicit request. External-only and standalone Ring inbound/relay workflows can omit Mihomo.
- **Evidence & User Control**: Report publication, listener ownership (`procfs`/`pidfd` on Linux; zero-CGO `libproc`/`kqueue` on macOS), dependencies, authentication, and outbound readiness separately. Preview initialization (`setup --dry-run`) and scalar edits (`config set --dry-run`); foreground `hoopa daemon run` works identically on Linux and macOS, while `systemd --user` integration is opt-in on Linux (Hoopa never elevates privileges, alters `linger`, or installs automatic macOS LaunchAgents).
- **Recovery & Controlled Restart**: Keep automatic LKG rollback on activation failure plus up to ten retained verified snapshots for `rollback diff` / `rollback previous`. On macOS, ordinary core topology edits use verified controlled Mihomo restart + LKG rollback (same-PID reload deferred), while Ring capability toggles remain zero-restart on both OSes via the daemon's stable local TLS bridge. Offline telemetry check/backup/restore preserves the breaker ledger, gap records, and v1→v2 upgrade backups.

See [setup and migration](LINUX-SSH.md), [recovery](RECOVERY.md), and the [v1.0 Ring contracts](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md).

---

## 5. Technology Stack, Repository Layout & Cross-Platform Strategy

### Technology Decision: Dual-Module Go 1.27.4 (`github.com/poryatlas/hoopa`)
- **Why Go `1.27.4`**: Single static binary per platform with ~5–15ms CLI startup (critical when shells and wrappers spawn routed commands frequently), low-overhead concurrency for daemon streaming/probes, zero-CGO pure-Go SQLite (`modernc.org/sqlite`), native alignment with the Mihomo ecosystem, and straightforward `go:embed` if an optional Web UI is added later.
- **Why strict dual-module separation (`GOWORK=off`, no `go.work`)**: Keeping Mihomo as an official external binary and isolating `tailscale.com/tsnet` + `feature/relayserver` inside the optional companion module (`plugins/hoopa-ring/`) keeps the core `hoopa` binary lean (`0` `tailscale.com` packages, `<= 10%` stripped size budget), fast, and free of runtime Tailnet overhead for users who do not install `hoopa-ring`, while still providing deep single-identity netstack control, instant revocation, and rich diagnostics when installed.
- **Why all-lowercase module & repo slug**: `github.com/poryatlas/hoopa` avoids Go module proxy case-encoding pitfalls across case-insensitive filesystems on macOS and Windows.

### Target Repository & Go Package Blueprint (`v1.0`)
Following official Go module layout conventions, all Go domain packages remain private under `internal/` (Hoopa's public contract is its CLI, config schemas, and Local Control API, not Go library imports — no top-level `pkg/`):

```text
hoopa/
├── cmd/hoopa/              # Thin binary entrypoint (CLI & daemon dispatch; zero Tailscale deps)
├── internal/
│   ├── buildinfo/          # Reproducible version, revision & toolchain metadata
│   ├── cli/                # Commands, --json output, pick/watch, env/run/doctor/ring UX
│   ├── daemon/             # User-level daemon, /v1/* & /v2/ring/* Control API & Ring coordinator
│   ├── compiler/           # Layered Mihomo config compiler, namespace isolation & Ring guard prefix
│   ├── core/               # Official Mihomo process lifecycle, reload/controlled restart & rollback
│   ├── deps/               # Checksum-verified official Mihomo & hoopa-ring dependency manager
│   ├── envfmt/             # Shell integrations, copyable snippets & extensible env profiles
│   ├── route/              # External / rule-routed / pinned route domain model
│   ├── sub/                # Multi-subscription cache, parser & refresh journal
│   ├── policy/             # Persistent local whitelist, reject, blacklist, GFWList & rule-sets
│   ├── readiness/          # Per-route & pool readiness aggregation
│   ├── ring/               # Ring v2 config, schedule, IPC client, bridge, diagnostics & migration
│   ├── store/              # Atomic config/state I/O, locking & permissions enforcement
│   ├── meter/              # Cumulative core byte counter deltas, SQLite v2 store & quota calc
│   ├── health/             # Subscription/pool health & anti-false-positive outage detection
│   ├── doctor/             # Layered diagnostics, TCP path attribution & anti-leak self-check
│   ├── notify/             # Async deduplicated event bus, redaction & DingTalk/Webhook sinks
│   └── platform/           # OS-specific Linux (pidfd/procfs) & macOS (libproc/kqueue/APFS) adapters
├── plugins/hoopa-ring/     # Separate Go 1.27.4 module (GOWORK=off): optional tsnet + Peer Relay plugin
├── contracts/ring/v2/      # Shared cross-module IPC golden fixtures
├── clients/                # Optional thin API frontends (e.g., hoopa.nvim, added on demand)
├── docs/                   # PRD, ROADMAP, setup/migration & recovery docs
├── testdata/               # Sanitized deterministic test fixtures
└── go.mod
```

### Cross-Platform Support Matrix

**Linux (`amd64`, `arm64`)** and **macOS (`darwin/arm64`, `darwin/amd64`)** are Hoopa's first-class target platforms for `v1.0` (with stable support claimed only for OS/architectures verified natively under Tier 3). Native Windows support remains [optional future work](ROADMAP.md#future--optional-extensions) with no scheduled release.

| Capability Layer | Linux (`amd64`, `arm64`) — `v1.0` | macOS (`arm64`, `amd64`) — `v1.0` | Windows (Future / Optional) |
| --- | --- | --- | --- |
| Core routes, pools, compiler, rollback, CLI/API, SQLite v2 metering, `doctor`, alerts | First-class (`v0.1`–`v1.0`) | First-class (`v1.0`) | Unscheduled |
| Optional `hoopa-ring` (Peer TCP, Gates, Peer Relay, diagnostics, lockdown) | First-class (`v1.0`) | First-class (`v1.0`, coexists with macOS Tailscale app) | Unscheduled |
| Official Mihomo verification & topology updates | `debug/elf` + FD launch + hot reload / rollback | Thin `debug/macho` + FD launch + controlled restart / LKG rollback (zero-restart Ring toggles) | Unscheduled |
| Process execution (`run` / stdio / cancel / exit codes) | `exec` replacement | `exec` replacement | Child process + signal/exit-code forwarding |
| Config, SQLite & secret storage permissions | XDG dirs (`0700`/`0600`) | macOS User dirs + APFS no-follow (`0700`/`0600`) | AppData + Windows ACLs |
| Control API & plugin IPC transport | Loopback auth HTTP + short-path `0600` UDS (`SO_PEERCRED`) | Loopback auth HTTP + short-path `0600` UDS (`LOCAL_PEERCRED` / `<= 103B`) | Loopback auth HTTP + Named pipe |
| Listener ownership, daemon supervision & sleep guard | `procfs` / `pidfd`, foreground or opt-in `systemd --user`, `CLOCK_BOOTTIME` | Zero-CGO `libproc` / `kqueue`, foreground `hoopa daemon run` (no auto LaunchAgent), `mach_continuous_time` | Windows service / Task Scheduler (staged) |

---

## 6. Ecosystem Boundaries

- **Hoopa**: Sole source of truth for proxy core lifecycle, subscriptions, local routing policies, logical routes, usage/health/notifications, optional `hoopa-ring` private Tailnet Peer egress / temporary Gates and approved services / opt-in Peer Relay, and generic client proxy injection.
- **Thin Frontends (`hoopa.nvim`, TUI, Web) & External Orchestrators**: Own UI presentation, application runtimes, plugins, skills, and application credentials; integrate cleanly with Hoopa via `hoopa env resolve`, `hoopa run <route> [--target <profile>] -- <cmd>`, user-configured `env.profiles`, or Hoopa's authenticated local Control API (`/v1/*` and `/v2/ring/*`) without duplicating port mappings, embedding business logic, or touching private plugin sockets.
