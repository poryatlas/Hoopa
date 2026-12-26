# Phase 0 Research: Unified Userspace & Host Tailscale (v0.3)

**Feature**: [spec.md](spec.md) · **Date**: 2026-12-26 · **Base Commit**: `a5b3f02` (`v0.2.2`)

This document resolves all architectural, binary-interface, security, and compatibility decisions prior to Phase 1 contract and data-model design.

---

## R1. Unified Single-Identity Provider Model (`disabled | host | userspace` + optional `extra_mihomo_outbounds`)

- **Decision**: Model Tailscale around a single primary host topology (`tailscale.yaml` `mode: disabled | host | userspace`) so every workstation requires at most one Hoopa-managed Tailnet node identity (0 new nodes in `host` mode; 1 shared node in `userspace` mode), while supporting optional `extra_mihomo_outbounds` for multi-Tailnet, isolated per-route Exit Node, or `tailscaled`-less deployments.
- **Rationale**:
  - Forcing separate identities for host Tailscale, Mihomo outbound, and Gate ingress creates 2–3 device entries per workstation in the Tailscale Admin Console, fragments MagicDNS/ACLs, and multiplies login/key-expiry friction.
  - In `mode: userspace`, one official `tailscaled --tun=userspace-networking` process can serve both temporary `tailscale serve` Gate ingress and loopback outbound forwarding (`--socks5-server=127.0.0.1:<port>`) simultaneously. Mihomo consumes that loopback listener as a standard local `type: socks5` proxy (`hoopa-ts-default`), which automatically resolves MagicDNS hostnames inside `tailscaled` (no Mihomo `dns:` edits required), bypasses upstream Mihomo `type: tailscale` + `dialer-proxy` UDP incompatibilities, and inherits `tailscaled`'s `control_proxy` / `--port` stabilization and `netcheck` diagnostics.
  - In `mode: host`, Hoopa adds zero new Tailnet nodes: outbound reuses the host's native `tailscale0` via compiler-injected `DIRECT` coexistence rules on `rule-routed` routes, and Gate optionally reuses `/var/run/tailscale/tailscaled.sock` when authorized via official `sudo tailscale set --operator=$USER`.
- **Alternatives considered**:
  - *Always separate Mihomo `type: tailscale` egress and `tailscaled` Gate*: Rejected as mandatory default due to multi-identity friction and upstream Mihomo `dialer-proxy` limitations; retained as strictly opt-in `extra_mihomo_outbounds`.
  - *Embed `tailscale.com/tsnet` in `hoopa` binary*: Rejected; violates Constitution Principle I (prohibits embedding VPN forwarding cores) and inflates binary size/dependency surface.

---

## R2. Official `tailscaled` / `tailscale` CLI Interfaces & Non-Root Userspace Serve Boundaries

Verified directly against local official Tailscale `1.104.7` (`tailscaled --help`, `tailscale up --help`, `tailscale serve --help`, `tailscale status --help`, `tailscale netcheck --help`):

- **Decision**:
  - Launch managed userspace daemon with:
    `tailscaled --tun=userspace-networking --statedir=<StateDir>/tailscale/gate --socket=<RuntimeDir>/tailscale-gate.sock [--state=mem:] [--port=<udp_port>] [--socks5-server=<outbound_listen>] [--no-logs-no-support]` (passing `--state=mem:` when `identity_mode: ephemeral` so node credentials never persist on disk while `--statedir` still confines TLS/temp artifacts inside `0700`; see R3 below).
  - Pass auth-key files via `--auth-key=file:<abs-path>` to `tailscale --socket=<sock> up` so secret bytes never enter `/proc/<pid>/cmdline`.
  - Read interactive login URLs structurally from `tailscale --socket=<sock> status --json` (`BackendState == "NeedsLogin"`, `AuthURL`) rather than scraping stderr.
  - Query connectivity diagnostics structurally via `tailscale --socket=<sock> status --json` and `tailscale --socket=<sock> netcheck --format=json`.
  - Manage `serve` mappings strictly via allowlisted flags: `--bg --yes` with `--https=<port>` (optional `--set-path`), `--http=<port>` (optional `--set-path`), or `--tcp=<port>`. Never invoke `tailscale funnel`.
  - Remove individual mappings (mandatory in `mode: host`) via `tailscale --socket=<sock> serve --https=<port> [--set-path=<p>] off`, `--http=<port> [--set-path=<p>] off`, or `--tcp=<port> off`; use `serve reset` only in isolated `mode: userspace`.
- **Non-root port & HTTPS findings**:
  - Under `--tun=userspace-networking`, `tailscale serve` intercepts TCP/HTTPS on gVisor's virtual netstack Tailnet IP, not host kernel sockets, so non-root users can serve on port `443` / `80` / arbitrary ports.
  - `--https=<port>` requires Tailnet MagicDNS + HTTPS Certificates enabled in the Admin Console; `--http=<port>` and `--tcp=<port>` work without HTTPS Certificates enabled and remain WireGuard-encrypted in transit over the Tailnet.
  - Exposing a published Hoopa route (`--route <name>`) MUST default to `--proto tcp` because Mihomo `mixed` listeners carry HTTP `CONNECT` and SOCKS5 streams that L7 HTTP reverse proxying breaks.
- **Alternatives considered**:
  - *`tailscale serve set-config <file>`*: Available in newer Tailscale versions for Services; sticking to explicit `serve --bg --yes` + `serve ... off` / `serve reset` + `serve status --json` inspection supports wider official Tailscale versions (v1.56+) and cleanly isolates Hoopa-owned entries in `mode: host`.

---

## R3. Identity Persistence (`persistent` vs `ephemeral`) & Shared vs Gate-Only Lifecycles

- **Decision**:
  - Default `userspace.identity_mode` to `persistent` (state persisted in `<StateDir>/tailscale/gate/tailscaled.state` under `0700`), preserving node key, stable hostname, peer endpoint cache, and Let's Encrypt `.ts.net` certificate cache across Gate cycles. On Gate-only teardown: `serve reset` → `tailscale down` → verified `pidfd` stop.
  - Support opt-in `userspace.identity_mode: ephemeral` (recommended with an ephemeral `auth_key_file`): launches with `--statedir=<StateDir>/tailscale/gate` (confining TLS/temp artifacts in `0700`) AND `--state=mem:` (so node credentials never persist on disk), and executes `tailscale logout` on clean teardown so the ephemeral device deregisters immediately from the Tailnet console.
  - **Shared Node (`outbound.enabled: true`) vs Gate-Only (`outbound.enabled: false`)**:
    - Gate-only: `tailscaled` starts lazily on `gate open` / `gate login` and stops completely when active leases reach zero or on `hoopa daemon stop` / `SIGTERM`.
    - Shared (`outbound.enabled: true`): while the daemon runs, `tailscaled` stays running to serve the loopback `--socks5-server` for Mihomo (with zero `serve` rules when idle); closing/expiring the last Gate runs `serve reset` (zero inbound exposure) without disrupting active outbound connections. When `hoopa daemon stop` or `SIGTERM` runs, Hoopa executes `serve reset` AND stops its managed userspace `tailscaled` process cleanly (only system-level `mode: host` `tailscaled` remains running when Hoopa stops).
  - **Host Mode (`mode: host`)**: Hoopa NEVER runs `down`, `logout`, `serve reset`, or process termination against `/var/run/tailscale/tailscaled.sock`. It checks `serve status --json` before `open` to reject collisions with pre-existing non-Hoopa rules, and tears down only Hoopa-registered mappings via per-mapping `serve ... off` on close, TTL expiry, graceful daemon stop, and startup reconciliation.
- **Rationale**: Balances Fail-Closed inbound security (zero lingering open ports after TTL or daemon stop) with zero disruption to host SSH or persistent outbound Tailnet sessions.

---

## R4. NAT/DERP Stabilization & Anti-Loop Design

- **Decision**:
  - Build a dedicated child environment allowlist (`BuildTailscaleChildEnv`) matching [`internal/core/env.go`](../../internal/core/env.go) (`HOME`, `PATH`, `TZ`, `LANG`, `LC_ALL`, `SSL_CERT_FILE`, `SSL_CERT_DIR`) — stripping all `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (upper and lower case).
  - When `userspace.network.control_proxy.mode == "route"`, resolve the target Hoopa route's loopback HTTP proxy URL and inject ONLY `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, and `NO_PROXY=127.0.0.1,::1,localhost` into `tailscaled`.
  - Enforce **anti-loop guards** at both config validation and runtime:
    1. `control_proxy.route` MUST exist in `routes.yaml` and MUST NOT be a route backed exclusively by Tailscale (either `pinned` with Tailscale target or `rule-routed` whose sole outbound is Tailscale).
    2. `gate open --route <name>` MUST reject opening the route currently configured as `control_proxy.route`.
    3. `gate open --target` MUST reject `daemon.listen`, `core.controller_listen`, and `userspace.outbound.listen`.
  - Document honestly in CLI/docs that `HTTPS_PROXY` accelerates control-plane and DERP TCP/443 connections only; direct WireGuard UDP hole punching remains direct via `--port=<udp_port>`.
- **Alternatives considered**:
  - *Allowing Mihomo `type: tailscale` `dialer-proxy`*: Deferred / not exposed in v0.3 because upstream MetaCubeX/mihomo exhibits `magicsock` UDP binding failures when `dialer-proxy` is configured on `type: tailscale`. Users needing proxied Tailscale control/DERP use `mode: userspace` with `control_proxy`.

---

## R5. Integration with v0.2.2 Compiler, Pools, Rules, Metering, Health & Mihomo Core

- **Decision**:
  - **Zero-regression gate**: When `config/tailscale.yaml` is absent (or `mode: disabled` with no coexistence and no `extra_mihomo_outbounds`), compiler emits byte-identical YAML and manifest digests to v0.2.2; `/v1/status` and `doctor.Report` omit optional `gate`/`tailscale` JSON keys via `omitempty`.
  - **Namespace (Empirically Verified with Mihomo `v1.19.36`)**: Compiler-owned Tailscale proxies MUST NOT contain `::` colons in their name because official Mihomo parses `ts://<proxy-name>` with Go `net/url.Parse`, rejecting `ts://hoopa-ts::home` with `invalid port ":home" after host`. Instead, compiled Tailscale proxies use **`hoopa-ts-default`** (for `userspace.outbound`) and **`hoopa-ts-<name>`** (for `extra_mihomo_outbounds`, with `<name>` restricted to lowercase DNS-label characters `a-z`, `0-9`, `-`). Because subscription nodes always contain `::` (`<sub >:: <node>`) and forbid the `hoopa-` prefix ([`internal/route/validate.go`](../../internal/route/validate.go)), `hoopa-ts-<name>` is both URL-host-safe for `ts://` and guaranteed collision-free. Extend node-reference validation (`ValidateNamespacedNode` / helper) to recognize `hoopa-ts-<valid-name>` cleanly.
  - **Pool & Pinned Route integration**:
    - Extend `store.PoolDeclaration` with optional `Tailscale []string` (`yaml:"tailscale,omitempty"`) so a leaf pool can select declared Tailscale outbounds (alone or alongside subscriptions).
    - Extend `store.RouteDeclaration` with optional `Tailscale []string` (`yaml:"tailscale,omitempty"`) so a `pinned` route can bind directly to one or more Tailscale outbounds with zero subscriptions required (strict Fail-Closed).
    - Because `rule_mode: rules` dispatches to named pools, Tailnet split-routing (`100.64.0.0/10`, `*.ts.net`, private CIDRs → Tailscale pool) works automatically in `compiler/rules.go`, `hoopa policy test`, `hoopa groups`, `hoopa usage by-pool`, `hoopa conns --pool`, and `hoopa breaker`.
  - **Host coexistence**: When `coexistence` is enabled, emit `IP-CIDR,100.64.0.0/10,DIRECT,no-resolve`, `IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve`, and/or `DOMAIN-SUFFIX,ts.net,DIRECT` into `rule-routed` sub-rules: prepended ahead of all other rules in `custom`, `hybrid`, and `subscription` modes, and placed immediately after user-authored `routing.yaml` `rules:` and before terminal `MATCH` in `rule_mode: rules` (so explicit user rules take precedence while unmatched Tailnet traffic bypasses `default_target`). Never inject `DIRECT` bypasses into `pinned` routes.
  - **Mihomo read-only `mihomo-home`, `SAFE_PATHS` & `extra_mihomo_outbounds` (Empirically Verified with Mihomo `v1.19.36`)**:
    - `mihomo-home` stays strictly `0500` read-only (`GeoData` + `rulesets/*.mrs`).
    - Official Mihomo `v1.19.36` enforces path confinement on `type: tailscale` `state-dir`, rejecting any path outside `-d <home>` unless explicitly listed in the `SAFE_PATHS` environment variable.
    - Verified empirically with official `mihomo -t -d /proc/self/fd/3`: passing `SAFE_PATHS=<StateDir>/tailscale/egress` (and `SAFE_PATHS=<TmpDir-stage>/ts-egress` during `ValidateConfigFD` / dry-run) via `BuildMihomoChildEnv` / `RunLaunchHelper` (NEVER inheriting ambient `SAFE_PATHS`) validates both single and multi-outbound `type: tailscale` + portless `ts://hoopa-ts-<name>` DNS configs in ~12–14 ms with **zero writes to `state-dir` and zero network access**, while preserving `0500` read-only `mihomo-home`.
    - Every `extra_mihomo_outbounds` entry receives a dedicated `0700` writable directory at `<StateDir>/tailscale/egress/<name>`, created/verified by `core.Start` before launch.
    - During `ValidateConfigFD` (`mihomo -t` for dry-run and pre-apply), rewrite `extra_mihomo_outbounds` `state-dir` fields to scratch subdirectories inside the validation temp stage under `TmpDir` (with `SAFE_PATHS` scoped exclusively to that temp dir) so dry-run never touches live Tailscale state.
    - When `extra_mihomo_outbounds` definitions change between snapshots, `hotCompatible()` returns `false` so activation performs a clean restart (avoiding `tsnet` `state-dir` lock contention during hot reload).
    - When `magic_dns: true`, emit a compiler-owned portless internal `dns:` block (`enable: true`, `enhanced-mode: redir-host`, `nameserver: [system]`, `nameserver-policy: { '+.<domain>': ['ts://hoopa-ts-<name>'] }`) without any `listen:` address; reject overlapping `dns_domains` across multiple MagicDNS outbounds.
  - **Health & Quota exemption**:
    - Mark any Tailscale outbound with empty `exit_node` as `public_probe_eligible = false`. In `internal/daemon/health_outage.go` / `internal/meter/health_eval.go`, pools or routes whose eligible candidates are exclusively non-exit-node Tailscale outbounds are marked `ineligible` (reason `private_tailscale_outbound`) for public-internet outage probes rather than triggering false outages.
    - Local `hoopa-ts-*` nodes carry no subscription `registration_id`, so metering attributes bytes by route/pool/node/domain cleanly without polluting third-party subscription quota accumulators.
  - **Phase 0 Binary Verification**: Official MetaCubeX/mihomo `v1.19.36` (SHA256-verified against GitHub release digest, installed locally on `PATH` outside the repository) passed offline `mihomo -t -d /proc/self/fd/3` checks for `type: socks5` + multi-outbound `type: tailscale` + `SAFE_PATHS` + portless `ts://` DNS.

---

## R6. Secret Redaction, Lock Ordering & SQLite Event Migration

- **Decision**:
  - **Redaction**: Extend [`internal/store/redact.go`](../../internal/store/redact.go) (`credentialKeys` + token regex) and [`internal/core/process.go`](../../internal/core/process.go) (`logSensitiveValues`) to redact `auth[-_]key` assignments and bare `tskey-(?:auth|client|api)-[A-Za-z0-9-]+` tokens everywhere.
  - **Lock ordering**: Add `gateMu` strictly outside `runtimeMu`, `.config.lock`, and `probeBudgetMu`. Never hold `.config.lock` or `runtimeMu` while executing `tailscale` CLI subprocesses or waiting on `netcheck`/login handshakes.
  - **SQLite `scope_kind: gate` migration**: Generalize [`ensurePoolScopeKinds`](../../internal/meter/db.go) into `ensureExtendedScopeKinds` to losslessly widen `incidents.scope_kind` and `events.scope_kind` `CHECK` constraints to `('route', 'subscription', 'pool', 'core', 'gate')` while keeping `TelemetrySchemaVersion = 1` and preserving all existing rows.
  - **Notify events**: Extend [`internal/notify/config.go`](../../internal/notify/config.go) `isOperationalEvent` with `gate_opened`, `gate_expiring`, `gate_closed`, `gate_expired`, `gate_cleanup_failed` and extend `RuleConfig` with optional `gates: []string` scope filter matching `scope_kind == "gate"`.
