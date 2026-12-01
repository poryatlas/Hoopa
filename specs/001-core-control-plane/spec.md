# Feature Specification: Core Control Plane & Daily Terminal Proxy Workflow (v0.1)

**Feature Branch**: `feat/v0.1-core-control-plane`

**Created**: 2026-11-30

**Status**: Draft

**Input**: User description: "Hoopa v0.1 Core Control Plane & Daily Terminal Workflow per docs/PRD.md, docs/ROADMAP.md, and .specify/memory/constitution.md — multi-route control plane for Linux SSH with official unmodified proxy core lifecycle, multi-subscription layered compilation & atomic runtime rollback, three distinct logical route types (external, rule-routed, pinned Fail-Closed), daily node/connection operations, and full terminal session proxy toggling & copyable environment reference."

## Clarifications

### Session 2026-11-30

- Q: When the Hoopa background control service stops or restarts (e.g., during a control-plane upgrade), should the managed proxy core keep forwarding and be re-adopted on restart, or stop together with the control service? → A: Decoupled lifecycles — stopping or restarting the control service leaves the managed proxy core forwarding uninterrupted, and a restarted control service verifies and re-adopts the running core by recorded process identity and controller credentials; the core stops only when explicitly stopped by the user.
- Q: When a subscription refresh or filter leaves a `rule-routed` exit's bound proxy group with zero eligible nodes, how should publication handle it? → A: Same Fail-Closed baseline as `pinned` routes — block publication by default (retaining the previous healthy snapshot), with an explicit `reject` option that rejects proxy-matched (blacklist/GFWList) traffic while keeping whitelisted and unmatched traffic direct, and never silently degrading proxy-matched traffic to direct.
- Q: When a user manually selects a node inside a route's group and later republishes or restarts the proxy core, what should happen to that selection? → A: Persist per-route manual selections across republishes and core restarts; automatically restore the chosen node whenever it still exists in the route's candidate group, and if that specific node disappears while other candidates remain, fall back to the group's first candidate with an explicit notice (while an empty group or single-node pinned route still enforces Fail-Closed).
- Q: When Hoopa performs remote fetches (subscription URL refreshes, GFWList updates, or geo-database downloads), how should it select its outbound network path? → A: Explicit path selection with direct connection by default — ignore ambient shell proxy environment variables, allow per-source configuration or explicit per-command proxy route or direct overrides so users can fetch via a chosen proxy route when needed, and never silently fall back between proxy and direct.
- Q: When a user runs `env on` without specifying a route name, how should the system choose which route to enable? → A: Use an explicitly configured default route only — if no default route is configured or the configured default route is unavailable/unpublished, fail clearly and list available routes without guessing.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Concurrent Multi-Route Isolation & Uninterrupted Switching (Priority: P1)

A developer working on a Linux SSH workstation wants to define three kinds of named proxy routes — an external local proxy route (e.g., domestic traffic), a rule-routed exit (preserving local direct/proxy split rules), and a pinned exit (forcing traffic through a specific subscription or region group) — and run multiple concurrent terminal sessions on different routes without cross-talk, even while running side by side with an existing proxy setup on independent ports.

**Why this priority**: Multi-exit concurrency with strict route semantics is the primary value proposition separating Hoopa from single-port desktop clients and ad-hoc shell scripts.

**Independent Test**: Using pre-populated sanitized subscriptions, local split rules, and isolated local mock upstream endpoints on independent ports, verify that two concurrent sessions use different routes simultaneously, rule-routed traffic obeys local whitelist/blacklist/default-direct behavior, pinned traffic enforces Fail-Closed on empty candidates, and switching the selected node on Route A produces zero disconnects and zero reconnects on an active stream running over Route B.

**Acceptance Scenarios**:

1. **Given** an active publication containing a rule-routed exit (with local whitelist, blacklist, and default-direct policy) and a pinned exit bound to a distinct node group on independent local ports, **When** Session A sends requests through the rule-routed exit and Session B sends requests through the pinned exit concurrently, **Then** whitelisted and unmatched destinations on Session A go direct, blacklisted destinations on Session A traverse the rule-routed proxy group, and all non-loopback requests on Session B traverse only the pinned exit's bound group.
2. **Given** an active long-lived streaming session running through Route B and an active pinned Route A with multiple candidate nodes, **When** the user switches the selected node on Route A, **Then** subsequent requests on Route A use the newly selected node while the ongoing stream on Route B completes with zero disconnects and zero reconnects.
3. **Given** a pinned route whose bound filter matches zero available nodes after a subscription change under default Fail-Closed policy, **When** publication is attempted, **Then** publication is blocked with a clear report naming the affected pinned route, the previously active snapshot stays serving, and traffic is never silently sent direct or to another exit.
4. **Given** a pinned route explicitly configured for reject-on-empty behavior whose bound filter matches zero nodes, **When** publication succeeds, **Then** requests entering that pinned route are explicitly rejected (never sent direct or to another exit) while unaffected routes continue forwarding normally.
5. **Given** an existing external proxy already listening on its own ports, **When** Hoopa is configured with an isolated home directory and independent listening ports, **Then** Hoopa operates alongside the existing setup without disrupting its processes or ports.

---

### User Story 2 - Safe Config Publication, Idempotent Re-Apply & Automatic Runtime Rollback (Priority: P1)

A developer modifying subscriptions, local rules, or route definitions wants to preview compiled changes before activation, avoid unnecessary restarts when nothing changed on a healthy deployment, and trust that any invalid candidate, missing candidate node, or port conflict automatically leaves the last verified configuration running without manual repair.

**Why this priority**: Unattended or long-running terminal and AI coding sessions cannot tolerate broken proxy configs leaving the workstation cut off or partially applied.

**Independent Test**: Run offline dry-run previews, publish a verified baseline, repeat publication on an unchanged healthy state to verify zero reloads, then inject syntax errors, empty pinned groups, and externally occupied listener ports to verify automatic rollback and safe failure handling.

**Acceptance Scenarios**:

1. **Given** valid cached subscriptions and route definitions, **When** the user runs a dry-run preview (whether the background control service is online or offline), **Then** the system validates the candidate against both managed core checks and semantic route constraints, reports the planned route impact, and leaves all persisted runtime state unchanged.
2. **Given** a healthy verified active publication and unchanged configuration inputs, **When** the user repeats publication, **Then** the system detects that the active runtime is healthy and identical and performs zero core reloads.
3. **Given** a previously published configuration whose expected listener port is no longer healthy or listening despite unchanged input files, **When** the user runs publication again, **Then** the system does not treat the run as a no-op; it re-verifies and repairs or fails explicitly with rollback semantics.
4. **Given** a verified active publication and a new candidate whose expected listener port is already occupied by an unrelated external process (even if the proxy core controller itself still responds), **When** publication runs, **Then** activation is marked failed, the previous verified snapshot is automatically restored and re-verified across all prior ports, and the unrelated external process remains untouched.
5. **Given** a first-time publication with no prior verified snapshot (or a failure where rollback itself cannot restore prior listeners), **When** activation fails, **Then** Hoopa closes only its own unverified listeners and exits with a documented non-zero error code explaining the failure.
6. **Given** the background control service is stopped, **When** the user attempts live publication, **Then** the command refuses to publish, leaves disk snapshots untouched, and exits with a documented non-zero status explaining that the control service must be started.

---

### User Story 3 - Terminal Session Proxy Toggling, Copyable Snippets & Direct Routed Execution (Priority: P1)

A developer working across multiple SSH terminals, containers, editors, and coding agents wants one-command proxy toggling in the current shell with lossless restoration on disable, copy-ready environment templates tailored to different tools, and direct command execution through any chosen route without leaking proxy settings into the parent shell.

**Why this priority**: Session toggling, environment reference generation, and direct routed command execution are the highest-frequency daily terminal interactions and deliver immediate value even with a single declared external route.

**Independent Test**: Using only a declared external route (no running proxy core required), verify interactive shell `on` → `switch` → `off` restoration across unset, empty-string, and original non-empty baseline variables, verify copyable reference output for all supported target formats, and verify direct routed command execution preserves standard I/O, signals, and exact child exit codes.

**Acceptance Scenarios**:

1. **Given** a shell session where managed proxy variables contain a mix of unset variables, an explicitly empty variable (`""`), and a pre-existing non-empty value, **When** the user enables Route A, invokes enable a second time or switches to Route B, and then disables session proxying, **Then** every managed variable is restored to its exact pre-activation state (unset stays unset, `""` stays `""`, original non-empty value is restored) while other terminals remain unaffected.
2. **Given** an active shell session where the user enabled Route X, **When** Route X is subsequently removed from the configuration and the user disables session proxying in that shell, **Then** disable still succeeds and restores the shell's original pre-activation environment completely.
3. **Given** a declared external route validated and saved while the background service is offline, **When** the user selects that route for session proxying or direct command execution, **Then** the new address takes effect immediately on that next selection while already-open terminals retain their previous values.
4. **Given** a published managed route A, **When** the user edits A's definition and adds a new managed route B without running publication yet, **Then** selecting A continues resolving to A's last verified published endpoint, selecting B reports that B is not yet published, and direct command execution on B fails without launching the target child command.
5. **Given** any valid route, **When** the user requests copyable environment snippets for supported targets (`bash`, `zsh`, `fish`, `PowerShell`, Node/Cursor, Pi, Docker, IDE environment file, and Local ACP), **Then** the system emits properly escaped, target-appropriate settings (including container-reachable host guidance for Docker and runtime-specific variables where needed).
6. **Given** an active route and a target command with arbitrary arguments, standard input, standard output, standard error, and a non-zero exit code, **When** the user runs the command through that route, **Then** only the child process receives the route's proxy environment, streams and signals pass through intact, and the exact child exit code is returned verbatim.

---

### User Story 4 - Multi-Subscription Coexistence & Non-Destructive Local Policy (Priority: P2)

A developer relying on multiple proxy providers wants to cache and update several subscriptions side by side without node-name collisions, while keeping personal direct/proxy domain lists, optional GFWList domain rules, and validated custom overrides completely intact across every subscription refresh.

**Why this priority**: Real workstations combine multiple subscriptions with persistent corporate/local direct rules; losing local rules on refresh or suffering node-name collisions makes daily maintenance error-prone.

**Independent Test**: Import two sanitized subscriptions containing identically named nodes, configure local whitelist, blacklist, and optional GFWList rules, simulate both a failed refresh and a successful refresh, and verify deterministic namespace separation, intact local policy, and preserved caches on refresh failure.

**Acceptance Scenarios**:

1. **Given** two subscriptions that each define nodes with identical names (e.g., `HK-01`), **When** both subscriptions are cached and compiled into the same runtime configuration, **Then** nodes are deterministically namespaced per subscription with zero collisions and routes can independently target either subscription.
2. **Given** persisted local whitelist (direct), blacklist (proxy), optional GFWList rules, and an optional validated override, **When** any subscription is refreshed and republished, **Then** all local rules and overrides remain intact with whitelist taking precedence over blacklist and GFWList, and unmatched traffic remaining direct on rule-routed exits.
3. **Given** a previously cached valid subscription whose remote source becomes unreachable or returns malformed content on refresh, **When** refresh is attempted, **Then** the previous valid cached subscription is preserved for continued forwarding, and the user receives a clear failure report alongside the cached snapshot age.
4. **Given** a brand-new subscription with no prior valid cache whose initial fetch fails or contains zero valid nodes, **When** import or refresh runs, **Then** the system rejects the invalid input and explicitly states that no cached fallback exists.
5. **Given** a valid subscription imported from a local file or a URL file, **When** the subscription is stored on disk, **Then** raw subscription contents and URL references are stored with restrictive user-only permissions and sensitive tokens are never echoed in error output.

---

### User Story 5 - Live Node Selection, Cancelable Latency Probing & Connection Control (Priority: P2)

A developer operating over SSH wants fast, non-blocking visibility and control over proxy groups, nodes, latency probes, and active connections — including single-step fuzzy node picking, copy-friendly live monitoring, and machine-readable output for scripts — without fighting fragile fullscreen terminal layouts.

**Why this priority**: Replaces everyday interactive proxy picking and live troubleshooting workflows cleanly in SSH sessions while establishing the structured contract future frontends depend on.

**Independent Test**: Against a running isolated proxy core, verify group/node listing, single-route node switching, interrupting a slow latency probe mid-flight, listing/closing active connections, interactive single-step `pick`, copy-friendly `watch`, and structured machine-readable output on all query/control commands.

**Acceptance Scenarios**:

1. **Given** an active proxy core with multiple groups and nodes, **When** the user lists groups or nodes or launches single-step `pick` with keyword, pattern, or index filtering, **Then** matching candidates are displayed without hijacking fullscreen terminal copy selection and the chosen node takes effect immediately for that route group.
2. **Given** a route group where the user manually selected a specific node, **When** the user later republishes or restarts the managed proxy core, **Then** the previously selected node is automatically restored if it still exists in the group; if that specific node was removed while other candidates remain, the group selects its first remaining candidate and reports an explicit fallback notice.
3. **Given** a latency probe initiated against a group containing unresponsive or timing-out nodes, **When** the user sends an interrupt signal (e.g., Ctrl-C), **Then** probing stops promptly, terminal state remains clean and usable, and the control service stays healthy.
4. **Given** active connections flowing through the proxy core, **When** the user inspects connections in one-shot or `watch` mode and closes a specific connection or all connections, **Then** active connections are displayed in a copy-friendly table without mouse-selection capture and targeted connections terminate cleanly.
5. **Given** any query or control command invoked with machine-readable output enabled, **When** the command completes or fails, **Then** structured output is emitted predictably to standard output (or structured error details with a documented non-zero exit code on failure) suitable for scripting and automation.

---

### User Story 6 - Managed Proxy Core Lifecycle, Logs & Offline/Online Control Boundaries (Priority: P3)

A developer wants straightforward lifecycle control over the external official proxy core binary — starting, stopping, restarting, checking status, reading logs, and verifying or downloading required geo-databases — with clear separation between offline configuration edits and daemon-owned runtime execution.

**Why this priority**: Consolidates day-to-day proxy core operation into one tool while preserving strict single-writer safety and loopback-only security.

**Independent Test**: Verify start/status/logs/restart/stop lifecycle on an isolated home directory, geo-database presence verification, safe concurrent offline configuration edits, rejection of non-loopback or wildcard control-service bind addresses, and rejection of unauthenticated control requests.

**Acceptance Scenarios**:

1. **Given** an isolated home directory with a valid official proxy core binary configured, **When** the user starts, checks status, views recent or followed logs, restarts, and stops the managed core, **Then** each lifecycle transition updates runtime state accurately and leaves no orphan processes or stale state on clean shutdown.
2. **Given** an active managed proxy core forwarding traffic under a running control service, **When** the control service is stopped or restarted (without explicitly stopping the proxy core), **Then** existing and new connections continue forwarding uninterrupted through the proxy core, and upon restart the control service verifies recorded process identity and controller credentials to re-adopt the running core without launching a duplicate core instance.
3. **Given** missing required geo-database files, **When** the user runs geo-database verification (and optionally requests download), **Then** missing files are clearly reported, and when download is requested, required databases are fetched into the managed data directory without affecting existing running state.
4. **Given** two concurrent offline configuration edit commands targeting the same configuration directory while the control service is stopped, **When** both execute simultaneously, **Then** directory-level serialization prevents lost updates and preserves valid configuration files.
5. **Given** a control service configured with a non-loopback address or an IPv4/IPv6 wildcard bind address, **When** service startup is attempted, **Then** startup fails immediately with an explicit security error.
6. **Given** a running local control service, **When** a request arrives without valid authentication credentials or with an incorrect token, **Then** the service rejects both read and write operations with an unauthorized error.

---

### Edge Cases

- **Cross-type route name collision**: Attempting to add an external route with the same name as an existing or published managed route (or vice versa) MUST be rejected so an external declaration can never shadow a published pinned route.
- **Duplicate listening port conflict**: Declaring two managed routes on the same listening port, or colliding with the control service or core controller port, MUST be caught during validation before activation.
- **Identical config on degraded runtime**: Re-applying an unchanged desired configuration when an expected listener port is dead or hijacked MUST NOT be treated as a healthy no-op; it MUST re-verify and attempt recovery or fail cleanly.
- **Partial port hijack during activation**: If the proxy core controller responds after reload, yet one expected listener port is actually bound by an unrelated external process, activation MUST fail, trigger rollback, and never kill or disturb the external process.
- **Unapplied managed route changes**: Editing an already-published managed route A or adding a new managed route B without running publication MUST keep A resolving to its last verified endpoint and reject B as unpublished without launching child processes.
- **Deleting an active shell's route**: If a terminal enabled Route X and Route X is later deleted, running `env off` in that terminal MUST still succeed and restore the original environment baseline.
- **Repeated `env on` calls**: Calling `env on` twice in the same shell (with the same or a different route) MUST NOT overwrite the original pre-activation snapshot captured on the first `env on`.
- **Route URL credential leakage**: Route declarations containing embedded userinfo credentials (e.g., `http://user:pass@host:port`) MUST be rejected without echoing credentials in error messages.
- **Subscription refresh returns valid document with zero matching nodes for a managed route**: Refresh succeeds for the raw cache, while publication enforces the route's Fail-Closed policy (`block` default retains prior snapshot; explicit `reject` blocks all traffic on a `pinned` route or blocks proxy-matched blacklist/GFWList traffic while preserving direct whitelist/unmatched traffic on a `rule-routed` exit, never silently falling back proxy-matched traffic to direct).
- **Non-existent or unexecutable child command in `run`**: Running an unavailable or non-executable program MUST report a clear error and follow standard command-not-found / not-executable exit conventions.
- **Invoking `env on` without a route argument**: When no route name is supplied to `env on`, the system MUST use the explicitly configured default route; if no default route is configured or if the default route is deleted or unpublished, the command MUST fail cleanly and list available routes without guessing.
- **Remote fetch via broken proxy route**: When a user explicitly requests a subscription refresh, GFWList update, or geo-database download via a named proxy route and that route is unreachable or unpublished, the fetch MUST fail explicitly without silently falling back to direct or inheriting ambient shell proxy variables.
- **Home directory redirection precedence**: When both explicit `--home` flag and `HOOPA_HOME` environment variable are supplied, `--home` MUST win for every Hoopa-managed config, cache, snapshot, state, and log path.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: System MUST allow users to create, list, inspect, update, and remove named logical routes across exactly three distinct route types: `external` (pre-existing external proxy address), `rule-routed` (managed listener enforcing local whitelist/blacklist/optional GFWList policy with unmatched traffic direct), and `pinned` (managed listener forcing all non-loopback traffic through its bound subscription/group).
- **FR-002**: System MUST enforce globally unique route names across all three route types and MUST reject duplicate route names, duplicate managed listening ports, malformed proxy addresses, and proxy addresses containing embedded credentials without echoing sensitive values in error output.
- **FR-003**: System MUST treat validated and persisted `external` route declarations as immediately available for subsequent route selection (without guaranteeing upstream reachability), while resolving `rule-routed` and `pinned` routes exclusively from the last verified active publication; selecting an unpublished managed route MUST fail clearly and MUST NOT spawn child processes.
- **FR-004**: System MUST enforce Fail-Closed semantics for every managed route (`pinned` and `rule-routed`) when candidate filtering yields zero eligible nodes: publication MUST block activation and preserve the active runtime state by default (`block`), or when explicitly configured as `reject`, MUST reject all traffic on a `pinned` route and reject proxy-matched (blacklist/GFWList) traffic while keeping whitelisted and unmatched traffic direct on a `rule-routed` exit — NEVER silently routing proxy-intended traffic direct or to another exit.
- **FR-005**: System MUST support caching, listing, inspecting, validating, updating, and removing multiple subscriptions from local files or URL-file sources, isolating node names deterministically per subscription so multiple subscriptions coexist concurrently with zero name collisions. All Hoopa-initiated remote fetches (subscription URL updates, GFWList refreshes, and geo-database downloads) MUST ignore ambient shell proxy variables, default to direct connection, support explicit per-source or per-command proxy-route vs. direct selection, and NEVER silently fall back between proxy and direct on failure.
- **FR-006**: System MUST preserve the last valid cached subscription whenever a subsequent subscription refresh fails (due to network error, invalid format, or empty node set) and MUST report both the refresh failure and the cached snapshot age; if an initial import fails with no prior cache, the system MUST explicitly report that no cached subscription is available.
- **FR-007**: System MUST allow users to manage persistent local routing policies — whitelist (direct), blacklist (proxy), optional GFWList domain rules, and an optional validated custom override — independently of subscription caches so local policies survive subscription updates intact, with precedence order: whitelist direct > blacklist proxy > optional GFWList proxy > unmatched direct (on rule-routed exits).
- **FR-008**: System MUST compile desired subscriptions, local policies, routes, and runtime settings deterministically so identical compiler versions and fixed inputs produce byte-identical candidate configurations.
- **FR-009**: System MUST support offline-capable dry-run publication preview that runs full managed core validation and semantic route-constraint validation without mutating any persisted active runtime state.
- **FR-010**: System MUST validate every candidate configuration through both managed core checks and semantic route constraints prior to activation; if validation fails, the currently active runtime state and all existing routes MUST remain undisturbed.
- **FR-011**: System MUST perform zero core reloads when publication is invoked against an already healthy, verified active snapshot whose compiled output is unchanged, and MUST re-verify and fail/recover rather than reporting a no-op if any expected active listener is degraded or absent.
- **FR-012**: System MUST verify after every activation that both the managed proxy core control interface responds and every expected managed listener port is bound by that managed core instance before advancing the last-known-good snapshot.
- **FR-013**: System MUST automatically roll back to the last-known-good snapshot and re-verify all prior listeners whenever activation or post-activation verification fails; if no prior verified snapshot exists or recovery fails, the system MUST close only its own unverified listeners (leaving unrelated external processes untouched) and exit with a documented non-zero status.
- **FR-014**: System MUST allow desired-state configuration edits (routes, subscriptions, local policies) while the background control service is offline using serialized directory-level read-modify-write protection, while restricting live publication, rollback, and core lifecycle mutations exclusively to the running control service (returning a documented non-zero exit status if live publication is attempted offline).
- **FR-015**: System MUST bind its local control service exclusively to loopback addresses; attempting to bind to any non-loopback address or IPv4/IPv6 wildcard address MUST fail startup, and all read or write requests missing or presenting invalid authentication credentials MUST be rejected.
- **FR-016**: System MUST provide current-terminal session proxy toggling (`on`, `switch`, `off`, `status`) via shell integration for `bash`, `zsh`, `fish`, and `PowerShell` that affects only the invoking terminal and its subsequent child processes, preserves the original baseline across repeated `on` or `switch` calls, and restores exact pre-activation state (unset, empty string `""`, or original non-empty value) on `off` — even if the previously selected route was deleted. When `on` is invoked without a route name, the system MUST use an explicitly configured default route and MUST fail clearly while listing available routes if no valid published/declared default route is configured (never guessing implicitly).
- **FR-017**: System MUST generate copyable, properly escaped environment parameter references (`env show`) for `bash`, `zsh`, `fish`, `PowerShell`, Node/Cursor, Pi, Docker (container-reachable host guidance), IDE/`.env`, and Local ACP targets from the single route table.
- **FR-018**: System MUST provide direct routed command execution (`run`) that injects only the selected route's proxy environment into the target child process, preserves standard input/output/error streams and signals, and propagates the exact child process exit code verbatim.
- **FR-019**: System MUST support listing proxy groups and nodes, switching the active node of a single route's group without triggering a global core reload or interrupting active streams on other routes, persisting manual per-route node selections across republishes and core restarts (restoring the selected node when still present, or falling back to the group's first remaining candidate with an explicit notice when that single node disappears while other candidates remain), running cancelable latency probes that terminate cleanly on user interrupt, and inspecting or closing active connections.
- **FR-020**: System MUST provide a non-fullscreen single-step interactive node selector (`pick` with keyword, pattern, and numeric filtering) and a copy-friendly live status/connections table view (`watch`) that never hijacks terminal text selection, plus predictable machine-readable structured output across all query and control commands.
- **FR-021**: System MUST provide managed proxy core lifecycle operations (`start`, `stop`, `restart`, `status`, recent and followed `logs`) and geo-database verification/download into the managed data directory using an external, unmodified official proxy core binary; stopping or restarting the background control service MUST leave the managed proxy core forwarding uninterrupted unless the user explicitly stops the core, and restarting the control service MUST verify recorded process identity and controller credentials to re-adopt the running core without launching a duplicate instance.
- **FR-022**: System MUST support full path redirection via `--home` (taking precedence over `HOOPA_HOME`) for all managed configuration, cache, snapshot, state, and log locations, and MUST enforce restrictive user-only permissions on private directories and secret-bearing files.

### Key Entities

- **Route**: A uniquely named logical exit with type (`external`, `rule-routed`, or `pinned`), target endpoint or dedicated listening port, optional bound subscription/group filter, and Fail-Closed behavior (`block` default or explicit `reject` for managed routes).
- **Subscription**: A named cached upstream node source with raw node payload, source metadata (file or URL-file reference), namespace prefix, fetch timestamp, and last-valid status/cache age.
- **Routing Policy**: User-owned persistent split-tunnel intent comprising direct whitelist entries, proxy blacklist entries, optional GFWList domain base settings, and optional custom override rules.
- **Runtime Snapshot**: A deterministically compiled, immutable candidate or verified active configuration bundle linking compiled core configuration, resolved route-to-port bindings, content digest, and verification state (`staged`, `active`, `last-known-good`).
- **Session Environment Baseline**: Per-terminal state capturing which route is active and the exact pre-activation presence (`set` vs `unset`) and value (including `""`) of every managed proxy environment variable.
- **Core Instance**: The managed external official proxy core process together with its process identity, bound controller endpoint, log stream, and verified listener set.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two concurrent terminal sessions operating on distinct routes complete independent requests without cross-contamination, and switching the selected node on Route A produces **0 disconnects and 0 reconnects** on an active streaming session running over Route B.
- **SC-002**: Repeated offline dry-run compilation with the same version and fixed inputs produces **100% byte-identical** candidate outputs, and re-running publication against an unchanged healthy active deployment triggers **0 core reloads**.
- **SC-003**: In 100% of injected pre-activation failure scenarios (invalid candidate syntax, empty `pinned` or `rule-routed` group under default `block` policy, forbidden override, or missing required GeoData), publication is rejected pre-activation with **0 core starts, 0 core reloads, unchanged active/LKG pointers, and 0 leakage**. In 100% of injected post-activation failure scenarios (externally occupied listener port or failed verification), previously active routes remain operational after automatic verified rollback (or unverified Hoopa listeners are isolated when no prior LKG exists or recovery fails) with **0 leakage** of pinned traffic to direct or alternate exits and **0 disruption** to unrelated external processes.
- **SC-004**: Across multi-step shell sequences (`on` → repeated `on` → `switch` → route deletion → `off`), **100% of managed environment variables** return to their exact pre-activation baseline across all three states (unset, empty string `""`, and original non-empty value), verified natively in Linux `bash` and `zsh` (and in `fish` and `pwsh 7.5+` when installed on the test host, while PowerShell `< 7.5` when tested verifies pre-mutation refusal with non-zero exit and `0` variable changes whenever any managed variable starts as `""`; deterministic script-generation verification covers all four shells).
- **SC-005**: `run` executes wrapped commands with no running background control service required, meets its measured startup latency target over direct `/bin/true` (`p50 <= 15ms` across 100 completed samples — threshold strictly enforced by default on `linux/amd64` and whenever `HOOPA_ENFORCE_LATENCY=1` is set; report-only mode allowed solely when explicitly opting out via `HOOPA_ENFORCE_LATENCY=0` on contended/non-`linux/amd64` runners, always reporting `GOOS`/`GOARCH`, host CPU, `p50`/`p95`, and `threshold_enforced=true|false`), and preserves **100% fidelity** for standard I/O streams, argument boundaries, and non-zero child exit codes.
- **SC-006**: Control-service security tests prove **100% rejection** of non-loopback and IPv4/IPv6 wildcard bind addresses at startup and **100% rejection** of unauthenticated or invalid-credential requests across all read and write control operations.
- **SC-007**: Interrupting a latency probe against unresponsive nodes returns terminal control promptly (under 1 second) while leaving terminal rendering clean and the control service responsive to subsequent commands.
- **SC-008**: All private directories and secret-bearing files created under an isolated `--home` / `HOOPA_HOME` enforce restrictive user-only permissions (`0700` writable private directories / `0600` files on Linux, tightening immutable read-only staged proxy-core working directories and staged read-only data copies to `0500` / `0400`, with zero group/other bits across the entire home tree) with **0 files written outside** the redirected home path.
- **SC-009**: Running Hoopa on independent ports under a dedicated `--home` operates in parallel with an existing proxy setup with **0 port conflicts and 0 disruption** to existing sessions.

## Assumptions

- **Primary Platform Scope (`v0.1`)**: Linux SSH workstations are the Tier-1 runtime verification target for `v0.1`. Shell integration and snippet generation cover `bash`, `zsh`, `fish`, and `PowerShell` text generation in `v0.1` (with live session execution verified on Linux `bash`/`zsh`, plus `fish`/`pwsh` where present on Linux); native macOS and Windows runtime execution, ACL verification, and OS service hooks are explicitly deferred to `v1.0`.
- **External Official Proxy Core**: An unmodified official Mihomo binary is provided externally on the host (on `PATH` or configured via runtime settings) and upgraded independently of Hoopa; Hoopa does not bundle or patch the proxy core.
- **Out-of-Scope Capabilities (Deferred to Later Milestones)**: Persistent usage metering, dual-source quota estimation, subscription expiry/outage notifications, and DingTalk/Webhook sinks belong to `v0.2`; `hoopa-ring.nvim`, dedicated multi-agent adapters, layered `doctor`, and cross-route model `diff` belong to `v0.3`; macOS/Windows native parity and workstation guardrails (large-download audit, scheduled hours, idle-agent guard) belong to `v1.0`.
- **Route Naming & Precedence**: Route names are globally unique across `external`, `rule-routed`, and `pinned` types to prevent external declarations from shadowing published managed routes.
- **Offline Verification Default**: All default automated verification runs offline using sanitized local fixtures and isolated local mock servers without requiring real subscription URLs, real external internet access, or real AI agent credentials.
