# Feature Specification: Unified Userspace & Host Tailscale Egress, Temporary Gate, and Diagnostics (v0.3)

**Feature Branch**: `feat/004-userspace-tailscale`

**Created**: 2026-12-26

**Status**: Draft

**Input**: User description: "Hoopa v0.3 Tailscale integration supporting unified single-identity outbound egress and single-node multi-port time-bounded ingress Gate across host-reused (`host`), managed userspace (`userspace`), and optional extra Mihomo-native (`extra_mihomo_outbounds`) topologies, with NAT/DERP stabilization, anti-loop protection, layered connectivity diagnostics, event/notification integration, and strict security boundaries."

## Clarifications

### Session 2026-12-26

- Q: When `config/tailscale.yaml` is edited while a managed `userspace` daemon or active Gate leases are running, how should those changes take effect? → A: Option A — `hoopa apply` reconciles the managed `userspace` `tailscaled` process (starting it when `outbound.enabled: true`, restarting it on launch-setting changes and reapplying active Gate mappings if `mode` stays `userspace`), and rejects switching `mode` away from a provider that still has active Gate leases until `hoopa gate close --all` is run.
- Q: When a published Hoopa route exposed by an active Gate lease is removed, unpublished, changes listen port, or trips a Fail-Closed circuit breaker, how should Hoopa handle that active lease? → A: Option A — daemon automatically revokes the affected Gate lease, tears down its `serve` mapping, and emits `gate_closed` with typed reason (`route_unavailable`, `route_port_changed`, or `circuit_breaker`).
- Q: When `coexistence` is enabled alongside a `rule-routed` route using `rule_mode: rules`, what precedence should coexistence `DIRECT` rules have relative to user-authored `routing.yaml` `rules:`? → A: Option A — prepend coexistence `DIRECT` rules at the top of `custom`/`hybrid`/`subscription` modes, and place them after user-authored `rules:` and immediately before terminal `MATCH` in `rule_mode: rules` so explicit user rules win while unmatched Tailnet traffic still bypasses `default_target`.
- Q: In `mode: userspace` without `auth_key_file`, how should `hoopa gate open` behave when the node is in `NeedsLogin` state? → A: Option A — fail fast with `tailscale_auth_required` (HTTP 409 / exit 6), register no lease, stop any newly launched unauthenticated Gate-only `tailscaled` process so no orphan remains, and direct the user to run `hoopa gate login` (which owns interactive `AuthURL` display, wait timeout, and `SIGINT`/`SIGTERM` cancellation).
- Q: For optional `extra_mihomo_outbounds`, how should Hoopa validate and diagnose entries that omit `auth_key_file`? → A: Option A — allow omitting `auth_key_file` (supporting already-enrolled persistent `state-dir`s after rotating/removing one-time auth keys and interactive enrollment via Mihomo logs on hosts without `tailscaled`), never scrape unstable Mihomo text logs, and emit a clear `hoopa doctor --tailscale` advisory whenever `auth_key_file` is omitted and `<StateDir>/tailscale/egress/<name>` is empty/uninitialized.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Single-Identity Tailscale Outbound & Host Coexistence (Priority: P1)

A developer running Hoopa on a Linux SSH workstation wants to access Tailnet peers, MagicDNS hostnames, advertised subnet routes, or a Tailscale Exit Node through Hoopa's logical routes and outbound pools **without creating duplicate Tailnet identities** on the same machine and without breaking existing proxy workflows.

- On a **non-root or headless machine** without a system Tailscale daemon, the developer configures `mode: userspace` with outbound enabled. One Hoopa-managed userspace Tailscale node joins the Tailnet once, provides a loopback outbound proxy consumed by Hoopa's routing core, and can be assigned to named outbound pools (for single-port multi-target `rule_mode: rules` dispatch alongside commercial subscriptions) or pinned Fail-Closed routes (for a dedicated Exit Node or Tailnet port).
- On a **host already running native system Tailscale**, the developer configures `mode: host` with coexistence enabled. Zero additional Tailnet devices are registered; everyday `rule-routed` traffic automatically passes Tailnet CIDRs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and `*.ts.net` directly to the host's native interface while `pinned` routes remain strictly Fail-Closed.

**Why this priority**: Unified single-identity outbound and clean host coexistence eliminate the primary friction of combining Hoopa's multi-route proxy control plane with private Tailnets, while directly reusing Hoopa's existing pools, rules, offline policy simulator, and metering.

**Independent Test**: Can be fully tested offline and in local isolation by compiling configurations in `disabled` (absent), `host`, and `userspace` modes, verifying byte-identical output when absent, verifying coexistence direct rules and `hoopa policy test` results in `host` mode, verifying pool/pinned compilation and loopback proxy wiring in `userspace` mode, and verifying that non-exit-node Tailscale outbounds do not trigger false public-internet outage alerts or pollute subscription quotas.

**Acceptance Scenarios**:

1. **Given** a Hoopa home with no `tailscale.yaml`, **When** the user compiles or runs `apply --dry-run`, **Then** the compiled runtime configuration, status payload, and diagnostic report are identical to pre-Tailscale v0.2.2 outputs with zero unsolicited rules or DNS blocks.
2. **Given** `mode: host` with coexistence enabled and both a `rule-routed` route and a `pinned` route, **When** the user evaluates `100.64.0.10`, `fd7a:115c:a1e0::1`, and `devbox.ts.net` via `hoopa policy test`, **Then** the `rule-routed` route resolves them to `DIRECT` via Tailscale coexistence while the `pinned` route keeps them strictly bound to its pinned target (Fail-Closed).
3. **Given** `mode: userspace` with `outbound.enabled: true` bound to a loopback port and referenced by a named pool and a `rule_mode: rules` route (or a `pinned` route), **When** `hoopa apply` runs, **Then** the managed userspace node provides outbound forwarding on the declared loopback port, traffic matching the Tailnet rules flows through that single node with MagicDNS resolution, and if the userspace node stops, forwarding fails closed rather than falling back to `DIRECT`.
4. **Given** a Tailscale outbound without an `exit_node`, **When** periodic or manual public-internet outage probing runs, **Then** that outbound (and any pool or route containing only non-exit-node Tailscale outbounds) is marked ineligible for public-internet outage probes and never emits a false outage incident.

---

### User Story 2 - Time-Bounded Single-Node Multi-Port Tailnet Gate (Priority: P1)

A developer on a headless workstation needs to temporarily expose one or more local loopback services (such as a dev web server, a local dashboard, or a published Hoopa proxy route) to their own Tailnet devices (laptop or phone) with automatic expiration so temporary exposures never turn into forgotten permanent openings.

- In `mode: userspace`, the Hoopa daemon manages a single non-root userspace Tailscale node in an isolated private directory and socket, sharing that exact identity with userspace outbound when enabled (or starting and stopping the node on demand when Gate-only).
- In `mode: host`, the Hoopa daemon reuses the host's existing Tailscale node (when authorized via operator privileges) to manage only Hoopa-owned temporary serve mappings without disturbing any pre-existing host serve rules or shutting down the host daemon.
- Every mapping has a mandatory time-to-live (TTL) bounded by a configurable maximum, supports `open`, `list`, `status`, `extend`, and `close`, forbids public Funnel, static files/directories, Unix sockets, non-loopback targets, and Hoopa's own control ports, and cleans up reliably on expiry, graceful daemon stop, or post-crash daemon restart.

**Why this priority**: Safe, time-bounded private ingress without root or ad-hoc tunnels is the flagship new workflow of v0.3 and enforces four non-negotiable security red lines.

**Independent Test**: Can be fully tested in isolation using local stub binaries for the official Tailscale executables across both `userspace` and `host` modes: opening multiple HTTPS/HTTP/TCP mappings (including a published Hoopa route), verifying target rejection rules, extending leases within `max_ttl`, letting leases expire automatically, stopping the daemon cleanly, and simulating an abrupt daemon crash followed by restart reconciliation.

**Acceptance Scenarios**:

1. **Given** `mode: userspace` (Gate-only) and a local HTTP service on `127.0.0.1:3000` plus a published Hoopa route `overseas-us`, **When** the user opens two mappings on the same Gate node (one HTTPS mapping for `127.0.0.1:3000` with TTL `1h`, and one `--route overseas-us` mapping defaulting to TCP passthrough), **Then** a single userspace node starts in an isolated `0700` state directory and private Unix socket, both mappings become active with independent expiry timestamps, and closing or expiring the last mapping resets all serve rules and shuts down the Gate process.
2. **Given** `mode: userspace` with both `outbound.enabled: true` and an active Gate mapping, **When** the last Gate mapping closes or expires while the daemon continues running, **Then** Hoopa immediately resets all inbound serve rules (zero remaining inbound exposure) while keeping the outbound process running; **When** `hoopa daemon stop` (or `SIGTERM`) runs, **Then** Hoopa resets all inbound serve rules and stops the managed userspace process cleanly (whereas in `mode: host`, the system-level daemon is never stopped).
3. **Given** `mode: host` where a non-Hoopa serve rule already exists on port `443`, **When** the user opens a Hoopa Gate mapping on port `8443` and later closes it (or it expires), **Then** Hoopa rejects any attempt to overwrite port `443`, removes only port `8443` on close/expiry without calling blanket `serve reset`, and never executes `down`, `logout`, or termination against the host daemon.
4. **Given** an active Gate lease when the Hoopa daemon terminates abruptly (crash or host reboot), **When** the Hoopa daemon starts again after the lease deadline has passed, **Then** startup reconciliation verifies the managed process identity before signaling, clears the expired serve rule(s), stops a Gate-only userspace process, and records the expiry cleanup.
5. **Given** any Gate open request targeting a non-loopback address, a filesystem path or directory, a Unix domain socket, Hoopa's daemon control port, Mihomo's controller port, Hoopa's userspace outbound proxy port, or requesting public Funnel, **Then** Hoopa rejects the request before mutating any state or invoking Tailscale commands.

---

### User Story 3 - NAT/DERP Stabilization, Anti-Loop Guards & Connectivity Diagnostics (Priority: P2)

A developer operating in constrained corporate or domestic NAT environments (where Tailscale nodes frequently fall back to high-latency overseas DERP relays or clash with terminal proxy variables) wants deterministic control over the managed userspace node's network environment and first-class diagnostics showing why a connection is direct or relayed.

- By default, Hoopa launches the managed userspace node with a strict allowlist environment that strips ambient `HTTP(S)_PROXY` and `ALL_PROXY` variables so UDP hole punching and domestic custom DERPs are never silently sabotaged.
- Users can optionally bind a fixed UDP port (`udp_port`) and persist node identity (`state-dir`), or explicitly opt into `control_proxy` routing control-plane and DERP TCP/443 traffic through a healthy non-Tailscale Hoopa route with automatic anti-loop validation.
- `hoopa gate status [--netcheck]` and `hoopa doctor [--tailscale]` report structured connectivity telemetry (`direct` vs `DERP(region)` and latency in ms, IPv4/IPv6/UDP reachability, symmetric NAT indicator, proxy/NO_PROXY conflict warnings, and host coexistence status).

**Why this priority**: In real China/complex-NAT SSH environments, silent proxy conflicts and blind DERP fallbacks are the #1 cause of unusable Tailscale tunnels; explicit environment isolation and honest diagnostics turn guesswork into one command.

**Independent Test**: Can be verified offline and in isolated integration by launching the stub userspace daemon with poisoned ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` variables to prove stripping in `direct` mode and exact single-route injection in `route` mode, asserting anti-loop validation failures, and verifying structured diagnostic parsing and conflict advisories against sanitized `status --json` and `netcheck --format=json` fixtures.

**Acceptance Scenarios**:

1. **Given** ambient shell variables `HTTP_PROXY=http://127.0.0.1:9999` and `ALL_PROXY=socks5://127.0.0.1:9999` and `control_proxy.mode: direct`, **When** the daemon launches the managed userspace Tailscale daemon, **Then** none of the ambient proxy variables appear in the child environment.
2. **Given** `control_proxy: { mode: route, route: overseas }`, **When** the daemon starts the managed userspace daemon, **Then** it injects only the resolved loopback HTTP proxy URL of `overseas` (`HTTP_PROXY`/`HTTPS_PROXY` with loopback `NO_PROXY`), rejects any configuration where `overseas` is backed solely by Tailscale, and forbids opening a Gate mapping that exposes `overseas` back through the same Gate.
3. **Given** an active Gate (or configured host Tailscale node) and `--netcheck` requested, **When** the user runs `hoopa gate status --netcheck` or `hoopa doctor --tailscale`, **Then** Hoopa outputs structured peer path mode (`direct` vs `DERP(<region>)`), DERP latencies in ms, IPv4/IPv6/UDP/symmetric-NAT indicators, and explicit warnings if the caller's `HTTP_PROXY`/`NO_PROXY` would hijack `100.64.0.0/10` or `*.ts.net` or if host Tailscale runs without coexistence enabled.
4. **Given** `--offline` passed to `hoopa doctor`, **When** Tailscale diagnostics run, **Then** zero live network probes (`netcheck`) are executed and offline configuration/coexistence checks still report accurately.

---

### User Story 4 - Gate Lifecycle Events & Deduplicated Notifications (Priority: P2)

A developer running temporary Tailnet Gates wants visibility and auditability through Hoopa's existing event history (`hoopa events`) and async notification channels (`notify.yaml` — Terminal/Log, DingTalk, Generic Webhooks) whenever a Gate opens, approaches expiration, closes, expires automatically, or fails cleanup.

**Why this priority**: Time-bounded ingress is a security-sensitive operational action; wiring it into the existing event/notification bus gives operators immediate alerts before expiry and audit proof of closure without introducing a second notification system.

**Independent Test**: Can be tested offline and in isolated integration by upgrading an existing pre-v0.3 SQLite telemetry database without losing rows, triggering Gate open, expiring-warning, close, expiry, and forced cleanup failure transitions, and verifying `hoopa events --scope-kind gate` and mocked webhook deliveries with zero credential leakage.

**Acceptance Scenarios**:

1. **Given** an existing v0.2.2 `telemetry.db` containing historical route, subscription, pool, and core events, **When** the updated Hoopa daemon opens the database, **Then** schema migration widens `scope_kind` losslessly to include `gate` while preserving all existing rows and passing offline read-only snapshot publication.
2. **Given** a `notify.yaml` rule subscribing to Gate events (`gate_opened`, `gate_expiring`, `gate_closed`, `gate_expired`, `gate_cleanup_failed`), **When** a Gate mapping opens, enters its pre-expiry warning window, and subsequently expires, **Then** each transition records a structured `scope_kind: gate` event with safe diagnostic commands and dispatches asynchronously to matching enabled channels without containing auth keys or private tokens.
3. **Given** a Gate teardown failure (for example, the Tailscale CLI returns an error during `serve` cleanup), **When** expiry or close reconciliation finishes, **Then** Hoopa records a `warning`/`critical` `gate_cleanup_failed` event and surfaces remediation guidance rather than silently dropping the lease record.

---

### User Story 5 - Optional Extra Mihomo-Native Multi-Tailnet & Isolated Exit-Node Outbounds (Priority: P3)

An advanced developer who either lacks a `tailscaled` binary on a host or already uses their primary identity for one Tailnet (e.g., corporate `host` Tailscale) wants to declare one or more additional isolated Tailscale/Headscale outbounds compiled directly into official Mihomo (`type: tailscale`), each with its own `0700` state directory, optional Exit Node, and optional internal `ts://` MagicDNS resolution, while ensuring untrusted third-party subscriptions can never inject `type: tailscale` or filesystem paths.

**Why this priority**: Preserves full multi-Tailnet and single-binary-Mihomo flexibility as a strictly opt-in extension without forcing extra Tailnet identities on everyday single-Tailnet users.

**Independent Test**: Can be tested offline by compiling `extra_mihomo_outbounds` into named pools and pinned routes, verifying isolated `0700` writable `state-dir` placement outside read-only `mihomo-home`, verifying compiler-owned internal `dns:` (`ts://`) without port binding and overlap rejection for conflicting domains, verifying cold-restart selection on apply, verifying dry-run scratch `state-dir` substitution, verifying full redaction of `auth_key_file` contents, and verifying that remote subscription parsing rejects `type: tailscale`.

**Acceptance Scenarios**:

1. **Given** an untrusted subscription YAML containing a proxy with `type: tailscale` or any `state-dir` / path field, **When** the user runs `hoopa sub add` or `sub validate`, **Then** Hoopa rejects the subscription with a validation error.
2. **Given** an `extra_mihomo_outbounds` entry named `home-exit` with `auth_key_file` (`0600`), `exit_node: "100.64.0.5"`, and `magic_dns: true`, **When** `hoopa apply --dry-run` and `hoopa apply` execute, **Then** dry-run stages a scratch `state-dir` under `TmpDir` (scoped via `SAFE_PATHS`) without touching `<StateDir>/tailscale/egress/home-exit`, live apply creates `<StateDir>/tailscale/egress/home-exit` with `0700` outside read-only `mihomo-home` (scoped via `SAFE_PATHS`), emits an internal portless `dns:` block mapping `+.ts.net` to `ts://hoopa-ts-home-exit`, redacts the auth key from logs and errors, and forces a core restart when Tailscale outbound definitions change.
3. **Given** two `extra_mihomo_outbounds` entries both setting `magic_dns: true` without disjoint `dns_domains`, **When** compilation runs, **Then** Hoopa fails fast with a clear validation error identifying the overlapping MagicDNS domain suffix.

---

### Edge Cases

- **Unprivileged host mode**: In `mode: host`, if the system socket `/var/run/tailscale/tailscaled.sock` is absent or the current user lacks `--operator` permission, `gate open`/`login` fails fast with an actionable error suggesting either `sudo tailscale set --operator=$USER` or switching to `mode: userspace`.
- **Pre-existing host serve conflict**: In `mode: host`, if a non-Hoopa serve rule already occupies the requested `(proto, port, path)` (or protocol conflict on the same port, e.g., existing HTTPS on `8443` vs requested TCP on `8443`), Hoopa refuses the open request without modifying existing host serve state.
- **Interactive login & cancellation**: In `mode: userspace` without `auth_key_file` when the node state is `NeedsLogin`, `hoopa gate open` fails fast with `tailscale_auth_required` (HTTP `409` / exit `6`), registers no lease, cleanly stops any newly launched unauthenticated Gate-only `tailscaled` process so no orphan remains, and directs the user to run `hoopa gate login`. Interactive authentication belongs exclusively to `hoopa gate login`, which surfaces the structured `AuthURL` from `status --json` (not raw log scraping), honors command timeout and `SIGINT`/`SIGTERM` cancellation, and stops an unauthenticated Gate-only `tailscaled` on timeout or cancellation.
- **HTTPS Certificates disabled on Tailnet**: When a Gate HTTP target defaults to `--proto https` and Tailscale reports that HTTPS Certificates are not enabled for the tailnet, Hoopa returns a clear, actionable hint suggesting `--proto http` (still WireGuard-encrypted over Tailnet) or enabling HTTPS Certificates in the Tailnet Admin Console.
- **Disabled by default & fault isolation**: Tailscale functionality MUST remain disabled by default unless explicitly configured; when disabled it has zero effect on compilation, daemon startup, or routing. When enabled with incomplete configuration or an unauthenticated node, Hoopa MUST report actionable Tailscale errors/warnings without blocking or breaking unrelated routes, subscriptions, or core operations (Tailscale-bound routes stay Fail-Closed until ready).
- **Port reservation & self-exposure guard**: `userspace.outbound.listen` participates in global loopback port conflict checks alongside `daemon.listen`, `core.controller_listen`, and managed route listen ports; Gate target validation explicitly rejects `daemon.listen`, `core.controller_listen`, and `userspace.outbound.listen`.
- **PID reuse on crash recovery**: Startup reconciliation always validates the recorded `tailscaled` `ProcessIdentity` (`boot_id`, `pid`, `starttime`, `uid`, executable `dev`/`ino`) before sending any termination signal so a recycled PID is never harmed.
- **Credential file hygiene**: Any `auth_key_file` that is non-absolute, a symlink, world/group-readable (`mode & 0077 != 0`), empty, or oversized is rejected before reading; its contents and any `tskey-*` pattern are redacted from all logs, CLI errors, event payloads, and `--json` outputs.
- **Route removal / port change / circuit breaker interaction**: `gate open --route <name>` rejects unavailable or breaker-tripped routes. If a published Hoopa route exposed by an active Gate lease is later removed, unpublished, changes its listen port, or trips a Fail-Closed circuit breaker, the daemon automatically revokes that Gate lease, removes its `serve` mapping, and records `gate_closed` with the typed cause (`route_unavailable`, `route_port_changed`, or `circuit_breaker`) so stale ports can never expose another route.
- **Config lock & lock-order discipline**: Live Gate operations and `tailscale` subprocess calls execute under a dedicated `gateMu` strictly outside Mihomo's `runtimeMu`, `probeBudgetMu`, and `.config.lock` so slow network handshakes or `netcheck` probes never stall Mihomo route switching or metering.

## Requirements *(mandatory)*

### Functional Requirements

#### Topology, Configuration & Security Boundaries

- **FR-001**: System MUST support a dedicated configuration file (`config/tailscale.yaml`, `0600`, `schema_version: v1`) with primary `mode` enum `disabled | host | userspace`, optional `coexistence` settings, `userspace` node settings, `gate` lease/preset settings, and optional `extra_mihomo_outbounds`.
- **FR-002**: Tailscale MUST be disabled by default unless explicitly configured. When `config/tailscale.yaml` is absent or `mode: disabled` with no `coexistence` rules and no `extra_mihomo_outbounds`, config compilation, `/v1/status`, and `doctor` outputs MUST remain byte-compatible with pre-feature `v1`/`v2`/`v3` contracts. When Tailscale is enabled with incomplete or unauthenticated runtime state (for example, `NeedsLogin` in `mode: userspace`), Hoopa MUST report clear errors/warnings on Tailscale operations and diagnostics without blocking unrelated routes, subscriptions, or `apply` activation (Tailscale-bound routes remain Fail-Closed).
- **FR-003**: System MUST orchestrate only official, unmodified `tailscaled`, `tailscale`, and `mihomo` external binaries and MUST NOT embed or fork custom VPN or proxy forwarding cores.
- **FR-004**: Untrusted third-party subscriptions (`hoopa sub add/update/validate`) MUST continue to reject `type: tailscale` and any local filesystem path/state-dir options.
- **FR-005**: All Tailscale credentials MUST be supplied exclusively via owner-only `0600` regular files (`auth_key_file`, clean absolute path, no symlinks); inline plaintext auth keys in YAML or CLI flags MUST be rejected. For `tailscale up`, Hoopa MUST pass `--auth-key=file:<path>` so secrets never appear in process argv.
- **FR-006**: System MUST redact `auth-key` / `auth_key` fields and `tskey-(?:auth|client|api)-[A-Za-z0-9-]+` tokens across all error messages, core/gate logs, events, notifications, and `--json` responses.
- **FR-007**: All Hoopa-managed Tailscale state directories (`<StateDir>/tailscale/gate`, `<StateDir>/tailscale/egress/<name>`) and private Unix sockets (`<RuntimeDir>/tailscale-gate.sock`) MUST enforce `0700` permissions, honor `--home` / `HOOPA_HOME` redirection, and never touch `/var/run/tailscale` unless the user explicitly selected `mode: host`.

#### Outbound Egress & Host Coexistence

- **FR-008**: When `coexistence` is enabled (default `true` in `mode: host`), the compiler MUST emit Tailnet `DIRECT` rules (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, and/or `*.ts.net` as configured) into `rule-routed` sub-rules: prepended ahead of all other rules in `custom`, `hybrid`, and `subscription` modes, and placed immediately after user-authored `routing.yaml` `rules:` and before terminal `MATCH` in `rule_mode: rules` (so explicit user rules take precedence while unmatched Tailnet traffic never falls into a proxy `default_target`). The compiler MUST reflect this exact ordering in `hoopa policy test`, and MUST NEVER inject `DIRECT` bypasses into `pinned` routes.
- **FR-009**: In `mode: userspace` with `outbound.enabled: true`, the single managed `tailscaled --tun=userspace-networking` node MUST expose a loopback-only proxy listener (`userspace.outbound.listen`, validated against global port collisions) and the compiler MUST emit a corresponding internal proxy node (`hoopa-ts-default`) consumable by named pools (`pools.yaml`) and `pinned` routes (`routes.yaml`) without requiring any third-party subscription. `hoopa apply` MUST reconcile the managed `userspace` `tailscaled` process to match `tailscale.yaml` (starting it when `outbound.enabled: true`, restarting it when launch flags or `control_proxy` env change and reapplying active Gate mappings when `mode` remains `userspace`), and MUST reject switching `mode` away from a provider that currently has active Gate leases until `hoopa gate close --all` is executed.
- **FR-010**: System MUST support optional `extra_mihomo_outbounds` compiled into Mihomo `type: tailscale` proxies (`hoopa-ts-<name>`) with isolated `0700` writable `state-dir` outside read-only `mihomo-home` (explicitly authorized via Mihomo's `SAFE_PATHS` child env without inheriting ambient `SAFE_PATHS`), optional `auth_key_file`, optional `control_url`, `exit_node`, `exit_node_allow_lan_access`, `accept_routes`, `ephemeral`, and `magic_dns`. Omitting `auth_key_file` MUST be allowed (so persistent already-enrolled `state-dir`s continue working after one-time keys are removed and no-`tailscaled` hosts can complete interactive login via Mihomo logs); Hoopa MUST NOT scrape Mihomo text logs for auth URLs and MUST instead surface a clear `hoopa doctor --tailscale` advisory whenever `auth_key_file` is omitted and `<StateDir>/tailscale/egress/<name>` is empty or uninitialized.
- **FR-011**: When one or more `extra_mihomo_outbounds` enable `magic_dns: true`, the compiler MUST emit a portless, non-`fake-ip` internal `dns:` block (`nameserver: [system]`, `nameserver-policy` targeting `ts://hoopa-ts-<name>`), and MUST reject overlapping `dns_domains` across multiple MagicDNS outbounds at compile time.
- **FR-012**: Dry-run and pre-apply `mihomo -t` validation MUST stage a scratch `state-dir` under `TmpDir` for every `extra_mihomo_outbounds` entry so validation never mutates `<StateDir>/tailscale/egress/<name>`. Live `apply` MUST force a core restart (not hot reload) whenever `extra_mihomo_outbounds` definitions change.
- **FR-013**: Named pools (`hoopa pool add/update`) and `pinned` routes (`hoopa route add/update`) MUST accept declared Tailscale outbound references (`--tailscale <name>`), preserve Fail-Closed behavior when the backing outbound is unavailable, integrate with `hoopa groups`/`nodes`/`select`/`usage by-pool`/`conns`, and exempt non-`exit_node` Tailscale outbounds from public-internet `health.outage` probing and subscription quota accumulation.

#### Single-Node Multi-Port Time-Bounded Gate (Ingress)

- **FR-014**: System MUST provide CLI commands `hoopa gate <open|list|status|extend|close|login|logout|logs>` and corresponding authenticated loopback Control API endpoints under `/v1/gate/*`, plus `hoopa tailscale <show|mode|coexistence|userspace|outbound ...>` for declarative config management. In `mode: userspace`, `hoopa gate open` MUST fail fast with `tailscale_auth_required` (registering no lease and stopping any newly launched unauthenticated Gate-only `tailscaled` process) whenever the node is in `NeedsLogin` state without `auth_key_file`, directing the operator to `hoopa gate login` (which owns interactive `AuthURL` retrieval, bounded waiting, and cancellation cleanup).
- **FR-015**: Gate MUST default to private Tailnet `serve` only and MUST forbid public `funnel` unconditionally in v0.3 (no config or CLI opt-in).
- **FR-016**: Gate target validation MUST allow ONLY literal loopback endpoints (`127.0.0.1:<port>`, `[::1]:<port>`, with optional `http://` or `https+insecure://` for HTTP/HTTPS protocols) or published, healthy, non-tripped Hoopa routes (`--route <name>`, defaulting to `--proto tcp` with configurable exposed Tailnet port `--port <1..65535>` or preset port, defaulting to the route's published `listen_port` when omitted). Gate MUST reject filesystem paths, directories, Unix sockets, non-loopback hosts, `daemon.listen`, `core.controller_listen`, and `userspace.outbound.listen`. Whenever a route exposed by an active Gate lease is removed, unpublished, changes its listen port, or trips a Fail-Closed circuit breaker, the daemon MUST automatically revoke that lease, tear down its `serve` mapping, and emit `gate_closed` (`route_unavailable` / `route_port_changed` / `circuit_breaker`).
- **FR-017**: Every Gate mapping MUST have an explicit or defaulted TTL (`gate.default_ttl`, default `2h`) strictly capped by `gate.max_ttl` (default `12h`). Extensions (`hoopa gate extend`) MUST recalculate `expires_at` within `now + max_ttl`.
- **FR-018**: In `mode: userspace`, Hoopa MUST support multiple concurrent mappings (distinct ports or distinct `--set-path` prefixes on a shared HTTP/HTTPS port, rejecting conflicting protocol/port/path combinations) on the single managed node via declarative reconciliation; when active mappings drop to zero, Hoopa MUST execute `tailscale serve reset`, and if `outbound.enabled` is false, MUST execute `down` (for `persistent`) or `logout` (for `ephemeral`) and stop `tailscaled`.
- **FR-019**: In `mode: host`, Gate MUST inspect existing `tailscale serve status --json` before opening to avoid overwriting pre-existing non-Hoopa rules, MUST remove only Hoopa-owned mappings individually (`serve ... off`) on close/expiry, and MUST NEVER execute `serve reset`, `down`, `logout`, or process termination against the host daemon.
- **FR-020**: On graceful daemon stop (`hoopa daemon stop` or `SIGTERM`), Hoopa MUST perform Fail-Closed teardown: in `mode: host`, clear all Hoopa-owned serve mappings (`serve ... off`) without stopping the system daemon; in `mode: userspace`, clear all serve mappings (`serve reset`) AND stop the Hoopa-managed userspace `tailscaled` process (both Gate-only and shared-outbound) and clean up its private socket. On daemon startup, Hoopa MUST reconcile persisted `state/gate-state.json` using verified process identity (`pidfd` + executable/starttime/boot_id): cleaning up expired leases immediately and resuming timers for unexpired leases.

#### Stabilization, Observability, Diagnostics & Events

- **FR-021**: Hoopa MUST launch managed `tailscaled` and `tailscale` subprocesses using an allowlisted environment stripped of ambient `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, and `NO_PROXY`.
- **FR-022**: When `userspace.network.control_proxy.mode == "route"`, Hoopa MUST validate that the referenced route exists, is not backed exclusively by Tailscale, and is not exposed by the same Gate (anti-loop), and MUST inject only that route's resolved loopback HTTP proxy URL (`HTTPS_PROXY`/`HTTP_PROXY` + loopback `NO_PROXY`) into the managed `tailscaled` child environment.
- **FR-023**: Managed `userspace` node MUST support configurable fixed UDP port (`userspace.network.udp_port` → `--port=<N>`), `--no-logs-no-support` (default `true`), and `identity_mode` (`persistent` default | `ephemeral`).
- **FR-024**: `hoopa gate status [--netcheck]` and `hoopa doctor [--tailscale]` MUST surface structured connectivity diagnostics parsed from `status --json` and `netcheck --format=json` (`direct` vs `DERP(region)` + latency ms, IPv4/IPv6/UDP reachability, symmetric NAT warning, active leases & remaining TTL, control-proxy health, host native socket coexistence status, ambient proxy/NO_PROXY conflict advisories, and uninitialized-`state-dir` advisories for `extra_mihomo_outbounds` omitting `auth_key_file`). `--offline` MUST skip live network probes.
- **FR-025**: Gate lifecycle transitions (`gate_opened`, `gate_expiring`, `gate_closed`, `gate_expired`, `gate_cleanup_failed`) MUST record durable events in SQLite under `scope_kind: "gate"` (with lossless schema migration for existing v0.2.2 databases) and integrate with `notify.yaml` async deduplicated delivery and `hoopa events --scope-kind gate`.

### Key Entities

- **TailscaleConfig (`config/tailscale.yaml`)**: Declarative user configuration defining the primary mode (`disabled | host | userspace`), host coexistence rules, single-node `userspace` parameters (identity, optional outbound loopback listener, network stabilization), `gate` lease limits and reusable presets, and optional `extra_mihomo_outbounds`.
- **TailscaleOutbound**: A trusted local Tailscale outbound source — either the primary `userspace` node's loopback proxy (`default`, compiled as `hoopa-ts-default`) or an optional `extra_mihomo_outbounds` entry (`hoopa-ts-<name>`) — consumable by pools and pinned routes, carrying an `exit_node` flag that governs public-internet outage probe eligibility.
- **GateLease**: A single active inbound exposure entry persisted in `state/gate-state.json`, uniquely named, recording target kind (`loopback | route`), target address or route name, exposed protocol (`https | http | tcp`), serve port, optional HTTP path prefix, creation timestamp, expiry timestamp (`expires_at`), and warning-emitted state.
- **GateRuntimeState (`state/gate-state.json`)**: Daemon-owned persistent runtime record tracking active provider mode (`host | userspace`), managed `tailscaled` process identity (`boot_id`, `pid`, `starttime`, `uid`, `exe_dev`, `exe_ino`), socket path, outbound listener status, and the map of active `GateLease` entries for crash/restart reconciliation.
- **TailscaleDiagnosticReport**: Transient structured health and connectivity projection combining provider/node identity (`BackendState`, `DNSName`, `TailscaleIPs`), peer path mode (`direct` vs `DERP`), `netcheck` summary (UDP, IPv4, IPv6, symmetric NAT, preferred DERP & latencies), coexistence/proxy conflict advisories, and outbound readiness.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001 (Single-Identity Ergonomics)**: On both a host-Tailscale workstation (`mode: host`) and a non-root headless server (`mode: userspace`), a user achieves full Tailnet outbound routing plus multi-port temporary inbound Gate exposure while registering at most **1** Hoopa-managed Tailnet node (0 new nodes in `host` mode; 1 node in `userspace` mode).
- **SC-002 (Zero-Regression Compatibility)**: With `tailscale.yaml` absent, 100% of existing `v1`, `v2`, and `v3` contract regression tests, compiler golden digests, and offline CLI/daemon tests pass unchanged.
- **SC-003 (Mandatory TTL & Fail-Closed Teardown)**: In isolated integration tests, 100% of expired Gate leases are torn down within 2 seconds of their TTL deadline, 100% of active Gates are revoked before `hoopa daemon stop` completes, and 100% of pre-crash expired leases are cleaned up during daemon startup reconciliation without mis-signaling recycled PIDs.
- **SC-004 (Four Security Red Lines — Zero Bypass)**: 100% of test cases attempting public Funnel, static file/directory serving, Unix socket targets, non-loopback targets, control-port exposure (`daemon.listen`, `core.controller_listen`, `userspace.outbound.listen`), proxy routing loops, remote subscription `type: tailscale` injection, or plaintext/leaked auth keys are rejected or fully redacted with zero leakage in logs, state files, events, or `--json` output.
- **SC-005 (Stabilization & Diagnostic Clarity)**: Under simulated poisoned ambient proxy variables and DERP/symmetric-NAT fixture conditions, child environment isolation achieves 100% ambient proxy stripping in `direct` mode, exact single-route injection in `route` mode, and `hoopa gate status --netcheck` / `hoopa doctor` surface `direct` vs `DERP` latency and proxy/coexistence conflict findings within the bounded command timeout (default 10s).
- **SC-006 (Three-Tier Honest Verification)**: Tier 1 offline unit/contract tests (`go test -race ./...`) and Tier 2 isolated local integration tests (stub `tailscaled`/`tailscale` + local Mihomo where present) pass deterministically with zero external network access; Tier 3 live Tailnet/Headscale verification is tracked separately with explicit opt-in criteria.

## Assumptions

- Official unmodified `tailscaled` and `tailscale` binaries (v1.56+ supporting `serve --bg`, `serve status --json`, `serve ... off`, `up --auth-key=file:`, and `netcheck --format=json`; verified locally on v1.104.7) are installed independently by the user when using `mode: userspace` or `mode: host` Gate features.
- Official unmodified Mihomo (`v1.19.36`, verified offline on `PATH`) with native `type: tailscale` and `ts://` DNS support is installed independently by the user when using optional `extra_mihomo_outbounds`.
- Linux SSH is the Tier-1 target platform for v0.3; macOS and Windows parity remains scoped to v1.0 per the project Roadmap and Constitution.
- `tailscaled`'s userspace `--socks5-server` / `--outbound-http-proxy-listen` forwards TCP streams (matching Hoopa's existing `udp: false` Mihomo listeners) and resolves MagicDNS hostnames natively inside `tailscaled` when given domain targets.
