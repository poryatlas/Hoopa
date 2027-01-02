<!-- Sync impact 2.0.0 → 2.1.0. Principles I and III and the default-off security gate
expand for finite inbound services. No sections added or removed. No placeholders.
Review with PRD, ROADMAP, AGENTS and migration guidance for 007 before ratification. -->
# Hoopa Constitution

## Core Principles

### I. Official Data Plane, Thin Frontends & Exclusive Runtime Ownership

Hoopa MUST continue to orchestrate official, unmodified Mihomo binaries (installed and upgraded
independently) alongside pre-existing external proxies. The Hoopa control plane MUST ship as a
single self-contained Go binary (`github.com/poryatlas/hoopa`) with all domain logic private under
`internal/` (no top-level `pkg/`) and MUST NOT link `tailscale.com` packages into its dependency
closure.

For optional private Tailnet connectivity, Hoopa MAY orchestrate an optional, independently
installed, release-matched companion plugin binary (`hoopa-ring`, maintained in a separate Go
module under `plugins/hoopa-ring`) that links official, unmodified `tailscale.com/tsnet` and
`tailscale.com/feature/relayserver`. `hoopa-ring` MUST be restricted strictly to single-identity
Tailnet Peer TCP egress, finite TCP or HTTPS loopback ingress, opt-in private Peer Relay, and
diagnostic telemetry. Forking, patching, or embedding custom proxy or VPN forwarding cores, as well
as providing default-route Exit Nodes, subnet routers, or general public internet egress via Ring,
is strictly prohibited.

Hoopa's public stability contracts are strictly its CLI, exit codes, configuration schemas, and
authenticated local Control API. Internal daemon-to-plugin IPC is private and MUST NOT be treated
as a public API contract.

Ownership of runtime state MUST follow a strict writer boundary:
- Desired-state configuration edits (such as `route add`, `sub add`, `ring.yaml`, and local routing
  policy edits) MAY execute while the daemon is offline, using serialized read-modify-write locking
  per configuration directory so concurrent invocations never lose updates.
- `apply --dry-run` MAY compile and validate against cached inputs without mutating persisted
  runtime state.
- The user-level daemon EXCLUSIVELY owns live config publication (`apply` / `rollback`), Mihomo and
  `hoopa-ring` process lifecycle management, authorization generations, persistent lockdown state,
  and persistent metering/audit writes. Invoking live `apply` while the daemon is offline MUST fail
  with a documented non-zero exit code.
- `hoopa-ring` MUST autonomously fail closed and shrink privileges (closing listeners, active
  streams, and Relay UDP sockets) upon parent death, heartbeat loss, lease expiry, or sleep/clock
  anomalies, and MUST NEVER self-expand authorization without a fresh daemon-issued generation.
- High-frequency route consumers (`env`, `run`) MUST resolve routes from the last verified active
  snapshot (or declared external routes) without requiring the daemon to be running.

Business logic MUST NOT reside in interactive UI layers. Built-in CLI commands (with `--json` on
all query/control paths) MUST remain self-sufficient; optional thin frontends (such as
`hoopa.nvim`, a standalone TUI, or a Web console) MUST consume the same local Control API or
structured CLI contracts. Built-in terminal interactions (`pick`, `watch`) MUST stay non-blocking,
preserve terminal copy selection, and allow canceling slow probes. Optional notifications and
transfer-threshold alerts MUST run asynchronously outside core forwarding.

### II. Logical Routes, Fail-Closed Pinned Exits & Atomic Verified Rollback

Every consumer MUST address exits solely by logical route name across three strictly distinct
route semantics:
- **External**: references a pre-existing external proxy for route mapping, environment injection,
  and basic reachability/exit probing without managing its upstream process.
- **Rule-Routed**: applies local routing policy (whitelist direct, blacklist proxy, optional
  GFWList, optional automatic Ring dispatch for protected Tailnet destinations, unmatched traffic
  direct) so everyday split-tunnel traffic stays intact.
- **Pinned**: forces all non-loopback traffic entering that route's dedicated listener through its
  bound subscription/group or dedicated `ring` target.

Pinned routes and protected Ring matches MUST enforce Fail-Closed semantics:
- If a subscription refresh or filter leaves zero eligible nodes, compilation MUST block
  publication (default) or bind explicitly to `REJECT` when configured — NEVER silently fall back
  to `DIRECT` or another exit route.
- Protected Ring matches (`rule-routed` `ring: auto` / `ring_domains`, selector `ring`, and
  pinned `ring` routes) MUST route exclusively over verified netstack-only Peer TCP paths and MUST
  NEVER silently fall back to `DIRECT`, host networking, subscription proxies, or alternate exits
  when `outbound` is disabled, `stopped`, locked down, revoked, or unready.
- Authorization transitions MUST follow revocation-first semantics: revoking an outbound policy,
  Peer allowlist entry, Gate lease, or Relay capability MUST proactively terminate affected active
  connections and in-flight dials; enabling capabilities MUST complete full preparation and
  confirmation before exposing traffic.

Config compilation and activation MUST be deterministic, idempotent, and runtime-verified:
- Given the same compiler version and fixed inputs, compilation MUST emit byte-identical runtime
  configurations; persisted snapshots MUST keep `hoopa-ring-default` bound to `type: reject` until
  runtime activation binds the daemon's stable local TLS-pinned bridge.
- Repeating `apply` when the currently verified active snapshot is healthy and unchanged MUST
  trigger zero Mihomo reloads.
- Failure during `mihomo -t` validation or semantic pre-checks (empty pinned groups, port
  collisions, invalid targets) MUST leave the active running state untouched.
- Post-activation verification MUST confirm both that the managed Mihomo controller API responds
  and that every expected listener port is bound by that managed instance before updating
  `last-known-good`.
- Any activation or post-check failure MUST automatically roll back to `last-known-good` and
  re-verify prior listeners; if no prior verified snapshot exists or recovery fails, Hoopa MUST
  close unverified listeners and return a documented non-zero exit code.
- Rolling back or recovering a prior Mihomo core snapshot MUST NEVER resurrect revoked Ring
  authorizations, expired Gates, legacy `DIRECT` coexistence snapshots, or clear persistent
  `lockdown`.
- Routine single-route node switching MUST use the Mihomo selector API, and Ring capability toggles
  (`stopped`, `outbound`, `inbound`, `relay`, `lockdown`, or plugin restarts) MUST execute over the
  daemon's stable local bridge without triggering Mihomo reloads or restarts that interrupt active
  streaming connections on unrelated routes.

### III. Non-Destructive Layering, Single Source of Truth & Reversible Terminal State

User-authored routing intent (local whitelist, blacklist, optional GFWList, logical routes, and
validated overrides), declarative Ring policy (`ring.yaml`), volatile upstream subscription caches,
bounded temporary runtime leases (`--for` / `--ttl`), and persistent security locks (`lockdown`)
MUST remain cleanly separated in storage and MUST survive refreshes without unintended data loss or
privilege escalation. Temporary runtime overrides MUST NOT rewrite declarative configuration files,
and multi-subscription compilation MUST apply deterministic per-subscription node namespaces so
distinct subscriptions coexist concurrently without name collisions.

Terminal session proxy toggling (`env on` / `switch` / `off` / `status`) MUST affect only the
invoking shell and subsequent child processes, leaving other terminals and already-running agent
connections untouched. After any sequence of `on` and `switch` invocations, `env off` MUST restore
each managed variable to its exact pre-activation state — accurately distinguishing previously
unset variables, empty-string (`""`) values, and original non-empty values.

Hoopa MUST remain a general-purpose single source of truth for proxy routes, client proxy
injection, and optional `hoopa-ring` private Tailnet Peer egress, bounded TCP or HTTPS ingress, and opt-in
Peer Relay. Hoopa MUST NOT hardcode personal or vendor-specific tool integrations, implement AI
provider APIs, or own third-party application runtimes, plugins, skills, or credentials. External
launchers and environment managers integrate via generic profiles, user-configured `env.profiles`,
or the local Control API rather than duplicating proxy port mappings.

### IV. Honest Telemetry, Evidence-Tiered Diagnostics & Anti-False-Positive Alerting

Plan quota, subscription refresh health, live proxy node availability, and Ring transport health
MUST be modeled and reported as distinct signals. When a subscription refresh fails, Hoopa MUST
preserve the last valid cached subscription for forwarding while explicitly reporting the refresh
failure and snapshot age.

Persistent local usage totals MUST anchor on persisted cumulative core byte counters (segmented
across core restarts, with explicit gap markers whenever telemetry collection is interrupted) —
NEVER solely on low-frequency `/connections` polling that drops short-lived requests. Ring
observability counters (Peer bytes, Gate bytes, Relay sessions) MUST remain strictly separated from
Mihomo subscription metering and MUST NEVER double-count traffic traversing both components.

Every telemetry and diagnostic boundary MUST be disclosed honestly:
- Local byte deltas for multi-device shared plans MUST be labeled as lower bounds on new usage.
- Unknown upstream node traffic multipliers MUST NOT be fabricated; raw local transferred bytes
  MUST be reported separately.
- Missing telemetry (external proxies, unattributed processes/nodes, unexposed external binary
  internals) MUST be labeled `unknown` or explicitly unmeasured.
- Diagnostics (`doctor` and `ring doctor`) MUST separate ingress probe evidence, client path
  attribution, and invalid-port anti-leak self-checks, reporting `client path unknown` whenever
  telemetry cannot prove the path.
- Ring path assessments (`direct`, `peer_relay`, `derp`, `derp_likely`, `idle`, `unknown`) MUST
  attach observation timestamp, evidence source, and confidence; configured Relay preference,
  Home DERP, actual active peer path, and local Peer Relay service sessions MUST be reported
  separately, and active relay usage MUST NOT be inferred solely from `PeerStatus.Relay`.
- Diagnostics MUST honor Ring security states: when `stopped`, locked down, outside schedule
  windows, or lacking outbound authorization (`inbound-only`, `relay-only`, `inbound+relay`),
  diagnostics MUST NOT implicitly launch `hoopa-ring` or emit active outbound probes, and cached
  status MUST be explicitly timestamped.

Outage alerting MUST prevent false positives: before firing an outage alert, Hoopa MUST rule out
local host network loss and single probe-target failures, then confirm consecutive failure of all
candidates within a window via rate-limited batched re-probes. Alerts MUST scope accurately to
route outage, subscription outage, or Ring path/node degradation, coalesce repeated failures,
include a suggested `doctor` entry point, strip sensitive endpoints/credentials from outbound
notifications, and emit a single recovery notification upon restoration.

## Technical, Security & Compatibility Constraints

- **Loopback-Only Authenticated Control API**: The HTTP Control API MUST bind exclusively to
  loopback addresses (`127.0.0.1` / `::1`). Verification MUST prove that binding to non-loopback
  addresses or IPv4/IPv6 wildcard addresses (`0.0.0.0`, `::`) fails, and that requests with
  missing or invalid bearer tokens are rejected.
- **Private Authenticated Plugin Transport & Lifecycle Isolation**: Daemon-to-plugin IPC MUST use
  private `0600` Unix Domain Sockets inside `0700` short-path runtime directories (`<= 103` UTF-8
  bytes for macOS `sun_path` compatibility), rejecting path truncation, symlinks, or TCP fallback.
  Bootstrapping MUST pass one-time secrets exclusively via inherited file descriptors (never argv,
  environment variables, temp files, or logs), enforce bidirectional HMAC authentication with
  monotonic anti-replay sequences and kernel parent/child PID verification, and bind plugin
  lifetime to an exclusive daemon-held parent-death pipe plus short renewal heartbeats.
- **Three Default-Off Ring Security Switches & Sleep/Migration Safety**:
  - `outbound`, `inbound`, and `relay` MUST default to disabled (`stopped`, plugin exited).
  - `outbound` MUST enforce explicit 3-state allowlists (omitted = visible peers, explicit empty
    `[]` = deny all, non-empty = allowlist) and netstack-only dialing with zero host fallback.
  - `inbound` Gates MUST require bounded TTLs, `WhoIs`-verified source allowlists, and loopback
    target validation that strictly excludes Hoopa Control API, Mihomo proxy/controller ports, and
    plugin endpoints.
  - Temporary Gates MUST retain their original hard lifetime (at most 12 hours). A declared
    long-lived service MUST have separate, explicit approval. Only the daemon may roll finite
    grants under a committed policy. Every grant MUST remain revocable, bound to the verified
    target and identity, and limited by all enclosing deadlines. Stops, manual limits and
    pauses MUST survive crashes. Uncertain identity, time or permission MUST block admission.
  - HTTPS MUST terminate exclusively in the companion for one fixed HTTP loopback target.
    Public issuance MUST require explicit confirmation of the bound node's exact eligible
    name and a live permit. Cache recovery and renewal MUST protect key ownership. No private
    CA, Serve, path rewriting, Funnel, plaintext fallback or application credential management
    is allowed. Revocation MUST also close upgraded streams and pending work.
  - `relay` MUST require an explicit UDP port, 3-way revocation confirmation (zero sessions,
    `RelayServerPort == nil` preference readback, and OS-level UDP release), and proven pre-sleep
    3-way revocation prior to system suspend (otherwise refusing activation with
    `relay_suspend_guard_unavailable`).
  - Persistent `lockdown` MUST override scheduled windows and restarts until explicitly unlocked;
    activating v2 Ring MUST enforce a legacy `tailscaled`/Serve migration interlock rather than
    silently ignoring unverified legacy exposure.
- **Complete Path Redirection & Secret Permissions**: `--home` MUST take precedence over
  `HOOPA_HOME` and redirect all Hoopa-managed config, cache, snapshot, state, and log paths.
  Writable private directories and secret-bearing files (subscriptions, tokens, controller secrets,
  Ring node identity state, databases) MUST enforce `0700`/`0600` on Unix and equivalent user-only
  ACLs on Windows; immutable read-only staged working directories and staged read-only data files
  handed to the external proxy core (such as `state/mihomo-home` while running and ephemeral
  validation `-d` directories with staged GeoData copies) MAY tighten permissions further to
  user-only read-only modes (`0500` directories / `0400` files) with zero group/other bits
  (`mode & 0077 == 0`).
- **Zero Secret or Prototype Leakage**: Subscription URLs/YAMLs, proxy credentials, webhook
  tokens/secrets, private keys, Tailnet auth keys, runtime SQLite files, machine-local paths, and
  temporary exploration prototypes MUST NEVER be committed to Git or shipped in releases.
- **Dual-Module & Storage Stack**: Two independent Go `1.27.4` modules built with `GOWORK=off` —
  main control plane (`github.com/poryatlas/hoopa`, all-lowercase module path, `-mod=vendor`, zero
  `tailscale.com` dependencies) and optional companion plugin
  (`github.com/poryatlas/hoopa/plugins/hoopa-ring`, verified pre-warmed `GOMODCACHE` with
  `go mod verify` and `-mod=readonly`) — zero-CGO pure-Go SQLite (`modernc.org/sqlite`), official
  unmodified Mihomo external binaries, sanitized offline fixtures under `testdata/` and
  `contracts/ring/v1/` and `contracts/ring/v2/`, and optional thin API frontends under `clients/`.
- **Platform Scope & Contract Stability**: Linux (`amd64`, `arm64`) and macOS (`darwin/arm64`,
  `darwin/amd64`) are the target deployment platforms through `v1.0`; native platform support MUST
  NOT be claimed for any OS/architecture until verified on that platform. Native Windows support
  remains optional future work with no target release. `hoopa run` MUST propagate child exit codes
  verbatim. Supported CLI exit codes, `--json` schemas, config schemas, and Control API contracts
  MUST be regression-tested against prior-version fixtures; breaking changes MUST declare a version
  bump and provide verifiable migration tooling and instructions.

## Development Workflow & Quality Gates

- **Spec Kit Constitution Check Gate**:
  - Before Phase 0 research (`$speckit-plan`), every feature plan MUST declare its target roadmap
    milestone, exact verification commands, and expected pass criteria for each applicable
    constitution gate.
  - After Phase 1 design, every applicable gate MUST link to its concrete design or contract
    artifact. Non-applicable gates MUST record explicit rationale; any unjustified violation MUST
    be flagged as `ERROR` and block progression unless explicitly justified in `Complexity Tracking`
    (including second-module build cost, unstable `s.Sys()` netstack adapter confinement, UDS IPC,
    optional Relay UDP exposure, and macOS platform differences) or formally amended under
    Governance.
- **Offline-First & Four-Tier Evidence Verification**:
  - Once Go dependencies are prepared, `gofmt`, `go vet ./...`, and `go test -race ./...` MUST
    pass completely offline and deterministically across both modules (`GOWORK=off`) using
    sanitized fixtures under `testdata/` and `contracts/ring/v1/` and `contracts/ring/v2/`.
  - Pull requests and verification summaries MUST separate four evidence tiers: (1) offline
    unit/fixture checks, (2) isolated local Mihomo and `hoopa-ring` process integration tests,
    (3) native per-OS/arch platform verification (Linux `amd64`/`arm64`, macOS `arm64`/`amd64`),
    and (4) explicitly opted-in live external network, real Tailnet (including 3-node Peer Relay),
    or real AI agent tests. Unexecuted tiers MUST be marked unverified.
- **Milestone-Scoped Acceptance Gates**:
  - `v0.1` (Historical, Linux SSH): concurrent Route A node switching with zero interruption to
    active streaming on Route B; multi-switch `env off` restoring unset, empty-string (`""`), and
    original values; distinct rule-routed vs. pinned Fail-Closed verification; automatic verified
    rollback on failed activation.
  - `v0.2` (Historical): short-connection cumulative metering accuracy; zero false outage alerts
    under local network loss and single probe-target failure; deduplicated outage + single recovery
    notice.
  - `v0.3` (Historical): extensible generic and user-defined launch profiles (`env.profiles`),
    layered `doctor`, and initial external userspace Tailscale egress + TTL-bounded Gate.
  - `v1.0` (`006` + Release): MUST verify Linux (`amd64`/`arm64`) and macOS (`arm64`/`amd64`) core
    workflows, process execution, private file permissions, `hoopa-ring` (three independent
    switches, dynamic routing, zero-reload Ring transitions, revocation-first termination,
    lockdown/schedule/sleep enforcement, layered diagnostics), reversible legacy migration from
    prior Mihomo and v0.3 Tailscale setups, and clean removal of legacy external `tailscaled`
    orchestration once migration gates pass.
- **Verification for Optional Platforms**: Before claiming native support for any additional
  operating system (such as Windows), Hoopa MUST verify process execution, secret permissions,
  local control transports, child-process standard streams, cancellation, exit-code propagation,
  and supported routing and Ring workflows natively on that system.
- **Trunk-Safe Delivery & Documentation Sync**:
  - Never develop directly on `main`; use short-lived branches or isolated `git worktree`
    checkouts, Conventional Commits 1.0 (`<= 100` chars enforced, `<= 72` recommended), valid
    contributor identity honoring local `hoopa.allowedEmailPattern`, and passing `.githooks` plus
    `.github/workflows/ci.yml`.
  - Keep entry-point and governance docs (`README`, `docs/PRD`, `docs/ROADMAP`, `CONTRIBUTING`)
    synchronized in English and Simplified Chinese; internal engineering specs and ADRs MAY use a
    single primary language.

## Governance

This Constitution supersedes ad-hoc development habits, convenience shortcuts, and feature-level
assumptions. Every `$speckit-plan` Constitution Check, `$speckit-analyze` pass, and Pull Request
review MUST verify compliance against these rules. Any necessary deviation or added structural
complexity MUST be explicitly justified in the feature plan's `Complexity Tracking` table before
implementation begins.

Amendments require a Pull Request modifying `.specify/memory/constitution.md` with clear rationale,
consistency review against `docs/PRD.md`, `docs/ROADMAP.md`, and `AGENTS.md`, and migration
guidance whenever existing CLI, config, or Control API contracts are impacted.

Constitution versioning follows Semantic Versioning:
- **MAJOR**: Backward-incompatible governance or principle removals or redefinitions.
- **MINOR**: New principles, sections, or materially expanded compliance gates.
- **PATCH**: Clarifications, wording improvements, or non-semantic refinements.

For day-to-day repository and contributor operations, follow `AGENTS.md` and `CONTRIBUTING.md`.

**Version**: 2.1.0 | **Ratified**: 2026-11-30 | **Last Amended**: 2027-01-01
