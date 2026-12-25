<!--
Sync Impact Report (Constitution v1.1.0 — 2026-12-25):
- Version change: 1.0.1 -> 1.1.0 (MINOR: tightened general-purpose open-source network control-plane boundaries; removed application-layer AI diff, idle-agent guardrails, and vendor-specific profile coupling; added official non-root userspace tailscaled orchestration alongside Mihomo).
- Modified sections: Core Principles I, III, IV; Technical, Security & Compatibility Constraints; Development Workflow & Quality Gates.
- Consistency verified against: docs/PRD.md, docs/PRD.zh-CN.md, docs/ROADMAP.md, docs/ROADMAP.zh-CN.md, README.md, README.zh-CN.md, and AGENTS.md.
- Migration impact: Pre-release profile generalization (generic/node/exec + config.yaml env.profiles) replacing hardcoded tool-specific names.
-->

# Hoopa Constitution

## Core Principles

### I. Official Data Plane, Thin Frontends & Exclusive Runtime Ownership

Hoopa MUST orchestrate official, unmodified Mihomo binaries (installed and upgraded
independently) alongside pre-existing external proxies and optional official, unmodified
`tailscaled` binaries in non-root userspace networking mode (`--tun=userspace-networking`).
Forking, patching, or embedding custom proxy or VPN forwarding cores is strictly prohibited.

The control plane MUST ship as a single self-contained Go binary (`github.com/poryatlas/hoopa`)
with all domain logic private under `internal/` (no top-level `pkg/`). Hoopa's public stability
contracts are strictly its CLI, exit codes, configuration schemas, and authenticated local Control
API.

Ownership of runtime state MUST follow a strict writer boundary:
- Desired-state configuration edits (such as `route add`, `sub add`, and local routing policy
  edits) MAY execute while the daemon is offline, using serialized read-modify-write locking per
  configuration directory so concurrent invocations never lose updates.
- `apply --dry-run` MAY compile and validate against cached inputs without mutating persisted
  runtime state.
- The user-level daemon EXCLUSIVELY owns live config publication (`apply` / `rollback`), Mihomo
  process lifecycle management, and persistent usage metering writes. Invoking live `apply` while
  the daemon is offline MUST fail with a documented non-zero exit code.
- High-frequency route consumers (`env`, `run`) MUST resolve routes from the last verified active
  snapshot (or declared external routes) without requiring the daemon to be running.

Business logic MUST NOT reside in interactive UI layers. Built-in CLI commands (with `--json` on
all query/control paths) MUST remain self-sufficient; optional thin frontends (such as
`hoopa-ring.nvim`, a standalone TUI, or a Web console) MUST consume the same local Control API
or structured CLI contracts. Built-in terminal interactions (`pick`, `watch`) MUST stay
non-blocking, preserve terminal copy selection, and allow canceling slow probes. Optional
notifications and transfer-threshold alerts MUST run asynchronously outside core forwarding.

### II. Logical Routes, Fail-Closed Pinned Exits & Atomic Verified Rollback

Every consumer MUST address exits solely by logical route name across three strictly distinct
route semantics:
- **External**: references a pre-existing external proxy for route mapping, environment injection,
  and basic reachability/exit probing without managing its upstream process.
- **Rule-Routed**: applies local routing policy (whitelist direct, blacklist proxy, optional
  GFWList, unmatched traffic direct) so everyday split-tunnel traffic stays intact.
- **Pinned**: forces all non-loopback traffic entering that route's dedicated listener through its
  bound subscription/group.

Pinned routes MUST enforce Fail-Closed semantics: if a subscription refresh or filter leaves zero
eligible nodes, compilation MUST block publication (default) or bind explicitly to `REJECT` when
configured — NEVER silently fall back to `DIRECT` or another exit route.

Config compilation and activation MUST be deterministic, idempotent, and runtime-verified:
- Given the same compiler version and fixed inputs, compilation MUST emit byte-identical runtime
  configurations.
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
- Routine single-route node switching MUST use the Mihomo selector API without triggering a global
  core reload that interrupts active streaming connections on other routes.

### III. Non-Destructive Layering, Single Source of Truth & Reversible Terminal State

User-authored routing intent (local whitelist, blacklist, optional GFWList, logical routes, and
validated overrides) MUST remain decoupled from volatile upstream subscription caches and MUST
survive subscription refreshes without data loss. Multi-subscription compilation MUST apply
deterministic per-subscription node namespaces so distinct subscriptions coexist concurrently
without name collisions.

Terminal session proxy toggling (`env on` / `switch` / `off` / `status`) MUST affect only the
invoking shell and subsequent child processes, leaving other terminals and already-running agent
connections untouched. After any sequence of `on` and `switch` invocations, `env off` MUST restore
each managed variable to its exact pre-activation state — accurately distinguishing previously
unset variables, empty-string (`""`) values, and original non-empty values.

Hoopa MUST remain a general-purpose single source of truth for proxy routes, client proxy
injection, and optional userspace Tailscale egress/gates. Hoopa MUST NOT hardcode personal or
vendor-specific tool integrations, implement AI provider APIs, or own application runtimes,
plugins, skills, or credentials. External launchers and environment managers integrate via
generic profiles, user-configured `env.profiles`, or the local Control API rather than
duplicating proxy port mappings.

### IV. Honest Telemetry, Evidence-Tiered Diagnostics & Anti-False-Positive Alerting

Plan quota, subscription refresh health, and live node availability MUST be modeled and reported
as three distinct signals. When a subscription refresh fails, Hoopa MUST preserve the last valid
cached subscription for forwarding while explicitly reporting the refresh failure and snapshot age.

Persistent local usage totals MUST anchor on persisted cumulative core byte counters (segmented
across core restarts, with explicit gap markers whenever telemetry collection is interrupted) —
NEVER solely on low-frequency `/connections` polling that drops short-lived requests.

Every telemetry and diagnostic boundary MUST be disclosed honestly:
- Local byte deltas for multi-device shared plans MUST be labeled as lower bounds on new usage.
- Unknown upstream node traffic multipliers MUST NOT be fabricated; raw local transferred bytes
  MUST be reported separately.
- Missing telemetry (external proxies, unattributed processes/nodes) MUST be labeled `unknown`.
- Diagnostics (`doctor`) MUST separate ingress probe evidence, client path attribution, and
  invalid-port anti-leak self-checks, reporting `client path unknown` whenever telemetry cannot
  prove the path.

Outage alerting MUST prevent false positives: before firing an outage alert, Hoopa MUST rule out
local host network loss and single probe-target failures, then confirm consecutive failure of all
candidates within a window via rate-limited batched re-probes. Alerts MUST scope accurately to
route outage vs. subscription outage, coalesce repeated failures, include a suggested `doctor`
entry point, and emit a single recovery notification upon restoration.

## Technical, Security & Compatibility Constraints

- **Loopback-Only Authenticated Control API**: The HTTP Control API MUST bind exclusively to
  loopback addresses (`127.0.0.1` / `::1`). Verification MUST prove that binding to non-loopback
  addresses or IPv4/IPv6 wildcard addresses (`0.0.0.0`, `::`) fails, and that requests with
  missing or invalid bearer tokens are rejected.
- **Complete Path Redirection & Secret Permissions**: `--home` MUST take precedence over
  `HOOPA_HOME` and redirect all Hoopa-managed config, cache, snapshot, state, and log paths.
  Writable private directories and secret-bearing files (subscriptions, tokens, controller secrets,
  databases) MUST enforce `0700`/`0600` on Unix and equivalent user-only ACLs on Windows; immutable
  read-only staged working directories and staged read-only data files handed to the external proxy
  core (such as `state/mihomo-home` while running and ephemeral validation `-d` directories with
  staged GeoData copies) MAY tighten permissions further to user-only read-only modes (`0500`
  directories / `0400` files) with zero group/other bits (`mode & 0077 == 0`).
- **Zero Secret or Prototype Leakage**: Subscription URLs/YAMLs, proxy credentials, webhook
  tokens/secrets, private keys, runtime SQLite files, machine-local paths, and temporary
  exploration prototypes MUST NEVER be committed to Git or shipped in releases.
- **Module & Storage Stack**: Go (`github.com/poryatlas/hoopa`, all-lowercase module path),
  zero-CGO pure-Go SQLite (`modernc.org/sqlite`), official Mihomo and optional official userspace
  `tailscaled` external binaries, sanitized offline fixtures under `testdata/`, and optional thin
  API frontends under `clients/`.
- **Cross-Platform & Contract Stability**: Linux SSH is Tier-1 (`v0.1`–`v0.3`); macOS and Windows
  achieve native parity in `v1.0` with platform-verified process execution (`exec` on Unix;
  child-process stdio, cancellation, and exit-code passthrough on Windows) and platform IPC
  transports. `hoopa run` MUST propagate child exit codes verbatim. Supported CLI exit codes,
  `--json` schemas, config schemas, and Control API contracts MUST be regression-tested against
  prior-version fixtures; breaking changes MUST declare a version bump and migration instructions.

## Development Workflow & Quality Gates

- **Spec Kit Constitution Check Gate**:
  - Before Phase 0 research (`$speckit-plan`), every feature plan MUST declare its target roadmap
    milestone, exact verification commands, and expected pass criteria for each applicable
    constitution gate.
  - After Phase 1 design, every applicable gate MUST link to its concrete design or contract
    artifact. Non-applicable gates MUST record explicit rationale; any unjustified violation MUST
    be flagged as `ERROR` and block progression unless explicitly justified in `Complexity Tracking`
    or formally amended under Governance.
- **Offline-First & Evidence-Tiered Verification**:
  - Once Go dependencies are prepared, `gofmt`, `go vet ./...`, and `go test -race ./...` MUST
    pass completely offline and deterministically using sanitized fixtures under `testdata/`.
  - Pull requests and verification summaries MUST separate three evidence tiers: (1) offline
    unit/fixture checks, (2) isolated local Mihomo integration tests, and (3) explicitly opted-in
    live external network or real AI agent tests. Unexecuted tiers MUST be marked unverified.
- **Milestone-Scoped Acceptance Gates**:
  - `v0.1` (Linux SSH): concurrent Route A node switching with zero interruption to active
    streaming on Route B; multi-switch `env off` restoring unset, empty-string (`""`), and original
    values; distinct rule-routed vs. pinned Fail-Closed verification; automatic verified rollback
    on failed activation.
  - `v0.2`: short-connection cumulative metering accuracy; zero false outage alerts under local
    network loss and single probe-target failure; deduplicated outage + single recovery notice.
  - `v0.3`: extensible generic and user-defined launch profiles (`env.profiles`), layered `doctor`,
    and non-root userspace Tailscale egress + TTL-bounded Tailnet Gate via official `tailscaled`.
  - `v1.0`: native Linux/macOS/Windows process, permission/ACL, and Tailscale verification plus
    smooth Mihomo configuration migration.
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

**Version**: 1.1.0 | **Ratified**: 2026-11-30 | **Last Amended**: 2026-12-25
