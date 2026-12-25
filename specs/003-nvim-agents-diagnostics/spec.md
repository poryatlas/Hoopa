# Feature Specification: hoopa-ring.nvim, Multi-Agent Integration & Deep Diagnostics (v0.3)

**Feature Branch**: `feat/003-doctor-agent-routing`

**Created**: 2026-12-02 | **Revised**: 2026-12-25 | **Status**: M1 implemented; superseded scope updated (profiles generalized to `generic`/`node`/`exec` + `env.profiles`; US4 `diff` removed from Hoopa; US3 UI decoupled to Future).

**Input**: [PRD §4.4](../../docs/PRD.md#44-layered-diagnostics-doctor), [Roadmap](../../docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale) and [Constitution v1.1.0](../../.specify/memory/constitution.md). This continues `03f9f102b0436bbf040618817d87af01265966f6` from `feat/v0.3-nvim-agents-diagnostics` on the merged v0.2 baseline `7d1b8b6`. Historical story, requirement and success criterion numbers are retained for traceability.

## Delivery boundary

| Milestone | Scope | Exit evidence |
| --- | --- | --- |
| M1, Linux SSH | US2 first, then US1 and the combined checks. FR-001–007, FR-014–015 | The exact alert command runs, controlled client tests separate all three layers, and all six launch paths follow one route. SC-001, SC-003, SC-005 |
| Later v0.3 work | US4, FR-012–013 | Two-route catalog and streaming checks, SC-004. Both execution mechanisms in FR-013 are settled |
| Later v0.3 work | US3, FR-008–011 | Responsive editor and cancellation tests, SC-002. FR-010 needs a separate UI decision before scoping the implementation |

FR-014 and FR-015 apply to **every** increment. M1 can be accepted independently. Full v0.3 acceptance still requires both later stories. This review covers specifications and plans only.

## Clarifications

### Session 2026-12-19

- Q: How soon must `hoopa doctor` return control after Ctrl+C? → A: Within 1 second of receiving cancellation, including cleanup of its own test processes, without extending the original command deadline.
- Q: How far apart may the two route requests start for a valid `diff` comparison? → A: At most 30 seconds for each pair. Assess catalog and streaming requests separately. Keep both route results and mark only an out-of-window pair as `not comparable`.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Multi-Agent Adapters & Single-Source Route Convergence (Priority: P1)

As a developer sharing an SSH host across shells, an orchestrator and an agent manager, I want to save a route name once and have new launches follow its current binding.

**Why this priority**: A copied proxy URL becomes stale after a port change. A resident client can also keep using its old connection after a successful launch.

**Independent Test**: Save one launch definition per consumer. Use local stand-ins that record only safe proxy settings and which fake listener received a request. Change the route twice and replay the unchanged definitions. No installed agent or provider account is required.

**Acceptance Scenarios**:

1. **Given** Cursor CLI, T3 Local ACP, Pi managed by Rotom, Codex, Claude and generic commands, **When** I generate launch definitions, **Then** they identify Hoopa, the route and the child command, carry no proxy port or credential, and select the appropriate client environment. A saved launch uses the same Hoopa home, including when a manager runs it from another directory. If Hoopa uses the system's default directory settings (XDG), the manager must preserve them. Existing copyable environment values remain point-in-time references.
2. **Given** managed Route A, **When** I edit its port or upstream but have yet to apply, **Then** the previous verified binding remains in use. **When** publication succeeds, **Then** the next launch of each saved definition reaches the new fixture with zero edits. A failed activation with verified rollback keeps the previous binding. An external declaration changes at the next resolution without an apply.
3. **Given** a stopped daemon, **When** an agent launches, **Then** a declared external route or a verified managed route with a surviving owned listener still resolves. Missing ownership, publication conflicts and a stopped core prevent unsafe managed launches. No other exit is substituted.
4. **Given** an agent launched through ordinary `run`, **When** it exchanges messages over standard input and output, receives Ctrl+C or exits with code 37, **Then** its arguments, messages, cancellation signal and exit status pass through unchanged. The 1-second cleanup rule applies only to `doctor`. A host using the Agent Client Protocol (ACP) can launch Cursor or Pi with a single definition and no nested wrapper. Agent installation, credentials and parent-shell state remain outside Hoopa's control.
5. **Given** a target that may use a resident service, **When** I inspect or launch it, **Then** I get an actionable reuse advisory without contaminating protocol output. A fresh reply during the invalid-port trial raises a stronger bypass warning. A matching process name alone never identifies the cause.

---

### User Story 2 - Evidence-Tiered `doctor` Diagnostics & Anti-Leak Self-Check (Priority: P1)

As an operator following an outage, refresh or rollback alert, I want to know what is reachable, what traffic was actually observed and what remains unproven.

**Why this priority**: v0.2 events already suggest `hoopa doctor`. Reaching an IP echo service says nothing about a particular agent session.

**Independent Test**: Open a stored v0.2 event and invoke its literal suggestion in the same home. Exercise a managed listener, a rule-routed exit and an external proxy with local echo and client fixtures. Repeat with absent telemetry, conflicting sessions and a deliberately bypassing client.

**Acceptance Scenarios**:

1. **Given** a v0.2 event with `doctor_command` equal to `hoopa doctor`, **When** I run it unchanged, **Then** I see unavailable routes and a separate subscription list with evidence times, sources and next steps. A refresh warning remains visible even when no route uses that subscription or no routes exist. The existing `diagnostic_command` still works. No event ID, default route, external request, client launch, refresh or repair is required.
2. **Given** a selected route, **When** checking Layer 1, **Then** I can tell whether the route is configured, whether its changes are active, whether the expected core owns the managed port and whether it accepts a connection. A listening pinned route bound to `REJECT` remains unavailable. An external declaration alone proves neither reachability nor upstream health. Unavailable routes suppress active tests. A failed route in an overview exits 1 even when it is the only row. Explicitly selecting that same unavailable route exits 6. A home without routes or subscription evidence, or a lone offline external declaration, reports unknown and exits 0. A refresh failure alone still produces a warning with exit 0.
3. **Given** a failed refresh with cached forwarding, a newer unapplied download or a re-registered subscription of the same name, **When** I inspect a route, **Then** I can distinguish the active snapshot and its age from cache freshness, quota age and last verification. Unknown age stays unknown. Plan quota, refresh health and node availability remain independent for each attributable subscription. I see the route's own node status separately. For a shared plan the report labels local usage as a lower bound and discloses incomplete coverage independently. A same-name replacement cannot supply the old binding's health or age.
4. **Given** explicit permission to probe one route, **When** its echo service returns an IP and optionally a region, **Then** only the probe is credited. Missing region stays unknown. A timeout, malformed result or redirect yields no guessed location or outage declaration. The client line still reads `client path unknown`.
5. **Given** a new client request during a bounded Layer 2 observation, **When** the exact client session, destination, open TCP connection, receiving port and live proxy record agree, **Then** the report identifies the observed path and distinguishes a rule-routed `DIRECT` decision from a proxied one. This proves neither a provider response nor model usability. A connection that closes before sampling, competing sessions that cannot be distinguished, a changed publication, a resident handoff or an external route yields `client path unknown` with a reason. A verified direct path to a non-loopback address on a pinned route is a conflict.
6. **Given** an explicitly requested, repeatable test session, **When** a fresh baseline reply succeeds and a second request demonstrably fails at the intentionally closed local proxy, **Then** Layer 3 passes for that trial only. A fresh reply with a verified invalid port and unchanged test command fails the check and names `NO_PROXY`, ambient overrides and resident reuse as possible causes. A missing baseline prevents a second run. A refusal at the provider or a different proxy, a stale reply, an arbitrary nonzero exit, timeout, auth failure or an unverifiable closed port is inconclusive. A trusted test command must distinguish the injected proxy's refusal from unrelated failures. If only the active route changes during the trial, a verified reply still signals bypass risk while a refusal becomes inconclusive. If the port or command cannot be verified, either outcome is inconclusive. No result upgrades Layer 2.
7. **Given** an offline, interrupted or failed check, **When** I inspect the result, **Then** text and structured output agree on the outcome, reason and next action. Verify each case independently.

   | Case | Given | When | Then |
   | --- | --- | --- | --- |
   | 7a | A valid disk snapshot | I request offline inspection | Show the source and observation time. Make no network requests |
   | 7b | The daemon is absent at discovery | I run the bare command | Label disk evidence and leave the client path unknown |
   | 7c | A live daemon | Authentication or daemon identity verification fails | Stop with exit 5 and no switch to disk |
   | 7d | A test request is in progress | The active route changes | Invalidate attribution and never replay the request |
   | 7e | A diagnostic request or test process is stuck | I press Ctrl+C | Stop dispatch, clean up only Hoopa's test processes and return control with exit 130 within 1 second of receiving cancellation or by the original deadline, whichever comes first. Leave resident services running |

---

### User Story 3 - Thin Neovim Route-Control Client (`hoopa-ring.nvim`) (Priority: P2)

A developer who spends most of their SSH workday inside Neovim wants a fast, keyboard-first route-control plugin (`hoopa-ring.nvim`) bundled in the repository under `clients/nvim/` (ready for `lazy.nvim` subdirectory installation) so they can inspect routes, switch proxy nodes, run and cancel latency tests, inspect/close active connections, review usage/quota/health/events/logs, fuzzy-search entries, and yank environment snippets or `doctor` reports into Neovim registers — without leaving Neovim or freezing the editor when proxy nodes time out.

**Why this priority**: An optional editor client lets developers operate routes over SSH using the same control surface as the CLI. The delivery option depends on FR-010.

**Independent Test**: Load `clients/nvim/` inside headless/isolated Neovim connected to a test Hoopa instance (including mock slow/hanging proxy nodes that time out), exercise opening each view (routes, groups/nodes, active connections, usage/quota/health summaries, logs/events), trigger a slow latency probe and verify Neovim remains immediately responsive to input and cancels the in-flight probe cleanly on user request, fuzzy-filter entries, switch a node, close a connection, and yank both an environment snippet and a diagnostic report into a Neovim register.

**Acceptance Scenarios**:

1. **Given** a Neovim user installing `hoopa-ring.nvim` directly from `clients/nvim/` (including `lazy.nvim` subdirectory configuration) with a running Hoopa control plane, **When** the user opens the control console, **Then** the plugin displays clean split/panel views for routes, proxy groups and nodes, active connections, usage/quota and health summaries, and recent logs/events sourced exclusively from Hoopa's local control surface with zero duplicated routing or metering business logic inside the plugin.
2. **Given** the user triggers latency probes in the groups/nodes view while one or more upstream nodes hang or time out, **When** the user navigates buffers, switches splits, scrolls, or invokes probe cancellation, **Then** Neovim's UI remains completely responsive without blocking, and canceling the probe aborts the pending probe cleanly and reflects the canceled state promptly.
3. **Given** a view containing many routes, proxy nodes, active connections, or events, **When** the user invokes fuzzy search/filtering and selects a node or closes an active connection, **Then** the list narrows interactively, selecting a node updates the proxy group through Hoopa without reloading unrelated routes, and closing a connection refreshes the connection view accurately.
4. **Given** the user selects a route or diagnostic result inside `hoopa-ring.nvim`, **When** the user triggers the register-yank action for an environment snippet (choosing a target format such as shell, Cursor, Pi, Docker, or T3 ACP) or a `doctor` diagnostic report, **Then** the exact copy-ready text is written to the designated Neovim register (and confirmed via non-intrusive feedback) with zero secret values exposed.
5. **Given** the Hoopa daemon is stopped, unreachable, or returns an authentication/validation error, **When** the user opens or refreshes a view in `hoopa-ring.nvim`, **Then** the plugin displays a clear, non-crashing status message (falling back gracefully to offline-capable views where Hoopa supports disk-only reads) and recovers seamlessly once the control service returns.

---

### User Story 4 - Cross-Route Model Catalog & Minimal Streaming `diff` (Priority: P2)

A developer comparing two proxy routes (such as `overseas-us` vs. `overseas-jp` or `domestic` vs. `overseas`) for an AI coding workflow wants a `diff` command that, under the same user account and client version, compares which models are visible on each route and optionally runs a minimal real streaming request against a chosen model on both routes — so they can tell immediately whether a model is genuinely blocked/missing on one route, merely not enumerable by that client, or listed in the catalog yet failing when streamed.

**Why this priority**: A provider may list the same model on two routes yet accept a stream on only one. Comparing both outcomes helps identify the affected route.

**Independent Test**: Use two logical routes with local mock providers and command hooks. Exercise different catalogs, empty lists, unsupported enumeration and a listed model that streams on only one route. In both renderings, test start gaps of 29, 30 and 31 seconds for each operation. Include a slow response that finishes after the window and a run where only one pair qualifies. Check redaction of synthetic credentials.

**Acceptance Scenarios**:

1. **Given** two available logical routes (Route A and Route B) and a target provider/client configuration under the same account and client version, **When** the user runs a cross-route model catalog `diff`, **Then** both catalogs are queried through their respective routes. If both are enumerated and the requests start at most 30 seconds apart, Hoopa presents a clear side-by-side comparison showing common models, models unique to Route A, models unique to Route B, and the observed metadata (routes compared, timestamps, client/target identity, and exit observation where available).
2. **Given** a target client or provider endpoint that does not expose a model-listing interface (or declines enumeration), **When** `diff` runs across Route A and Route B, **Then** Hoopa explicitly reports `"not enumerable"` with reason context rather than displaying a misleading empty model list (`0 models`), and still allows targeted minimal streaming verification against a user-specified model identifier.
3. **Given** the user specifies a target model for minimal real streaming verification across Route A and Route B, **When** `diff` executes the minimal streaming probe on each route, **Then** Hoopa distinguishes *"listed in catalog"* from *"actually usable for streaming"* for each route — reporting stream outcome (`usable`, `failed`, `timeout`, or `skipped`), time-to-first-chunk and total duration, error classification (e.g., auth error, region/permission denial, network/proxy error, stream stall), and route attribution.
4. **Given** credentials required by the user's client or provider endpoint during a `diff` run, **When** `diff` executes, fails, or writes structured output, **Then** Hoopa never stores, caches, or persists model API keys, OAuth tokens, or sensitive response bodies in Hoopa config/state files, and strictly redacts all authorization headers, tokens, and secrets from stdout, stderr, logs, and diagnostic exports.
5. **Given** two catalog requests starting exactly 30 seconds apart and two streaming requests starting 31 seconds apart, **When** I read the results, **Then** I can compare the enumerated catalogs and see each route's streaming result. The streaming pair alone is marked `not comparable` with its start gap. Reversing the gaps suppresses catalog differences and preserves the streaming comparison.

---

### Edge Cases

- An empty home returns an explicit empty inventory. A missing route, managed route without a matching publication, stopped listener, blocking transaction or empty pinned group yields its own reason, never fallback. A conflicting type for the same name cannot inherit the previous route's endpoint, snapshot or health. One bad route does not hide the remaining overview.
- A port may belong to another process. Hoopa verifies the managed peer before sending its own probe. A diagnostic client launch requires successful preflight. A subsequent ownership change invalidates attribution. Offline mode performs no network activity, including DNS. Opening the editor, upgrading or following the bare suggestion never initiates an external probe or model request.
- Do not conflate a port change with a selector change. Test a new launch after a successful port change and a continuous Route B stream during a routine Route A selection separately. A global restart cannot guarantee existing sessions survive.
- Multiple same-name clients, short-lived sockets, cached replies, lost permissions, a resident launcher, generation changes and process ID reuse can defeat attribution. Preserve uncertainty even on a successful request.
- Canceling a slow editor test, closing its view or quitting must stop further dispatch and release local work. Disclose already-dispatched upstream requests that may time out after cancellation.
- Identical or unavailable routes fail before any `diff` traffic. Show common and exclusive models only when both catalogs were enumerated and their requests started at most 30 seconds apart. Completion time, including a slow first response, never determines whether the start gap qualifies. A truncated stream after a valid first chunk, HTML, rate limits, auth and proxy failures cannot count as successful completion.
- Two homes with identical route names must remain isolated. Child options after the command boundary belong to the child. Never include private paths, raw command output, subscription payloads or credentials in diagnostics.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Support first-class launch and copyable configuration for Cursor CLI, T3 Local ACP, Pi/Rotom, Codex, Claude and generic `run`. Reusable definitions MUST resolve the logical route afresh on each launch. Label static exports as point-in-time values in guidance.
- **FR-002**: Reuse the daemon-independent route table and export interface. Respect verified managed publication and listener ownership, current external declarations, active bypass settings and Fail-Closed guards. Never edit agent configuration or assume runtime or credential ownership.
- **FR-003**: Explicitly warn of possible resident reuse when inspecting or launching a reuse-capable profile. Detect conflicting behavior during self-check and recommend corrective action without guessing the process responsible. For ordinary `run` preserve child argument boundaries, standard streams, signals and exit status.
- **FR-004**: Support the literal bare `hoopa doctor` suggestion and targeted route/client checks, with a common human/JSON report, per-check `pass`, `warn`, `fail`, `unknown` or `skipped`, reasons and actionable guidance. Include unbound subscription warnings in the overview and retain v0.2 event and notification fields. The whole command has a 10-second default deadline, adjustable from 1 to 60 seconds. On interruption stop new work immediately and return control within 1 second, including cleanup, without extending the deadline.
- **FR-005**: Layer 1 MUST distinguish route availability, local port reachability, active subscription identity and age, and the three health signals. Report probe-observed IP and region only from an explicitly requested probe through the selected route. The probe shares the remaining command time in FR-004. On timeout report unknown and no exit IP or region. No implicit external target.
- **FR-006**: Layer 2 MUST require a unique contemporaneous client-to-listener and proxy-record match for verified attribution. Otherwise display `client path unknown`, including on external routes. Probe results, process names, aggregate traffic, child exit and self-check outcomes cannot substitute.
- **FR-007**: Layer 3 MUST require an explicit repeatable session, a successful control request and a guaranteed non-listening local proxy for the negative trial. A fresh reply under a verified invalid setting from the unchanged test command fails with bypass guidance. Only a demonstrated proxy refusal passes. Handle unrelated errors as unknown.
- **FR-008**: System MUST ship `hoopa-ring.nvim` as a thin, optional Neovim route-control client under `clients/nvim/` (compatible with `lazy.nvim` subdirectory installation) consuming solely Hoopa's local authenticated control surface and structured CLI contracts, with zero proxy compilation, metering, or outage business logic embedded in the plugin.
- **FR-009**: `hoopa-ring.nvim` MUST provide interactive views for routes, proxy groups and nodes (including non-blocking cancelable latency probes and single-route node switching), active connections (inspect and close), usage/quota and health summaries, and recent logs/events.
- **FR-010**: `hoopa-ring.nvim` MUST provide interactive fuzzy search/filtering across its views and direct register yanking for both copy-ready environment snippets and `doctor` diagnostic reports, with `[NEEDS CLARIFICATION: User plans to build the Neovim frontend UI with a self-built UI library — should 003 (1) defer clients/nvim/ UI to a follow-up feature and keep 003 focused on the Go control plane + client-ready contracts, (2) ship only a headless Lua control-client layer in 003, or (3) integrate the self-built UI library directly in 003?]`.
- **FR-011**: `hoopa-ring.nvim` MUST remain responsive to user input during slow or timed-out node probes and MUST allow canceling in-flight latency probes cleanly without freezing Neovim or leaving orphaned background requests.
- **FR-012**: System MUST provide a cross-route `diff` capability that compares two distinct logical routes under the same account and client version. For catalog and streaming operations separately, measure the absolute difference between the two request start times. A gap of **30 seconds or less** qualifies. If the gap exceeds 30 seconds or either start time is unverified, keep each route's result, show the gap when known and mark that pair `not comparable` with the reason. Draw no cross-route conclusion for that pair. Report common and route-exclusive models only for two comparable enumerated catalogs. Distinguish `not enumerable` from a successful empty list.
- **FR-013**: Cross-route `diff` MUST support running a minimal real streaming request against a user-specified model on each route to separate *"listed in catalog"* from *"actually usable for streaming"*, reporting per-route stream verdict, timing, error classification, and comparison window metadata, executed via a generic OpenAI/Anthropic-compatible HTTP endpoint probe (using ephemeral runtime credentials, never persisted) plus a user-extensible custom command hook for arbitrary CLIs or private providers.
- **FR-014**: System MUST strictly preserve Hoopa's security and non-ownership boundaries across all `v0.3` capabilities: never store, persist, or log model API keys, OAuth tokens, or sensitive agent credentials; redact secrets across all `doctor`, `diff`, and `hoopa-ring.nvim` outputs; restrict all local control connections to authenticated loopback endpoints; honor `--home` > `HOOPA_HOME`; and enforce user-only access. Writable private directories require `0700` and private files require `0600`. Preserve existing owner-only read-only roots (`0500`) and immutable staged core data (`0400`) without changing permissions.
- **FR-015**: System MUST preserve full backward compatibility with all `v0.1` and `v0.2` CLI commands, exit codes, configuration schemas, structured output contracts, Fail-Closed pinned route guarantees, and zero-unsolicited-external-request defaults on upgraded homes.

### Key Entities *(include if feature involves data)*

- **Agent Target Profile**: Declarative definition of an AI coding agent or tool integration (target name, required proxy/client environment variables, dynamic route-resolution invocation form, resident-process conflict indicators, and supported snippet formats).
- **Diagnostic Report (`DoctorReport`)**: Layered, evidence-tiered snapshot produced by `doctor` containing scope, source, route and subscription inventories, evidence times, overall verdict, Layer 1 ingress/probe/health checks (including snapshot age and optional exit IP/region), Layer 2 client path attribution result (`verified` vs. `unknown` with reason), Layer 3 anti-leak invalid-port self-check outcome, and actionable remediation hints.
- **Cross-Route Diff Report (`DiffReport`)**: Side-by-side comparison record capturing the two logical routes, start times, gap and comparison eligibility for each operation, target client/provider identity, per-route model catalog result (`enumerated` with model set, `not_enumerable` with reason, or `failed`), set differences (common / Route A only / Route B only), and optional per-route minimal streaming probe outcomes (`usable`, `failed`, `timeout`, `skipped`, latency, and error classification).
- **Control Client View State (`hoopa-ring.nvim`)**: Ephemeral in-editor view state tracking the active Hoopa home/endpoint connection, currently displayed panel (routes, groups/nodes, connections, usage/quota/health, logs/events), active filter query, and handles to any cancelable in-flight latency probes (never persisted as authoritative proxy state).

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: All six saved launch definitions follow a changed managed port or upstream on the first launch after successful publication, with **0** edits to agent configuration. Before publication and after a verified rollback they keep the previous binding. A valid external declaration takes effect on the next resolution. Existing sessions are outside the relaunch guarantee.
- **SC-002**: During node timeouts lasting at least 10 seconds, `hoopa-ring.nvim` keeps editor navigation and user commands responsive within **200 ms** and cancels an in-flight latency probe cleanly within **1 second** of user cancellation without freezing or leaking background processes.
- **SC-003**: `doctor` correctly separates all three diagnostic layers in **100%** of the controlled scenarios. Unproven and external paths report `client path unknown` with **0** fabricated attributions. Detect **100%** of fresh trial replies through `NO_PROXY` or resident reuse when both the closed port and the unchanged test command are verified. If either cannot be verified, report inconclusive with **0** false bypass claims. Unrelated failures yield **0** false passes. In every controlled cancellation case, measure from receipt of Ctrl+C to command exit. Require exit 130 within **1 second** and within the original command deadline, **0** surviving Hoopa test processes and **0** interrupted resident services.
- **SC-004**: Cross-route `diff` accepts a **30-second** start gap and rejects larger gaps for comparison in **100%** of controlled cases, retaining both results. For eligible pairs it accurately classifies common vs. route-exclusive models, distinguishes `"not enumerable"` from empty model lists with **0** misclassifications, and separates *"listed in catalog"* from *"actually usable for streaming"* across both routes in **100%** of deterministic test scenarios while persisting **0** model credentials to disk or logs.
- **SC-005**: Route-resolution and agent-wrapping commands retain fast interactive startup suitable for frequent agent spawning (median startup overhead under **15 ms** on Linux SSH when daemon-independent), and upgrading an existing `v0.2` configuration introduces **0** unsolicited external network requests and **0** regressions across all `v0.1` and `v0.2` acceptance checks.

## Assumptions

- **Baseline**. v0.2 is merged on `main` at `7d1b8b6` with passing CI per handoff. Live Tier 3 remains unexecuted. The existing alerts, route resolver, target snippets, launcher, control operations and telemetry are dependencies. The new capabilities are proposed.
- **Evidence**. Acceptance requires automated offline fixture tests and isolated official Mihomo integration. A client fixture can prove launch behavior and detection logic. Claims about a real client, subscription, provider, external echo or webhook require separately authorized, recorded Tier 3 runs.
- **Ownership**. Linux SSH is the target. Rotom and other managers own installation, agent configuration, skills and credentials. They can invoke Hoopa by route at launch. No third-party files are rewritten.
- **Later milestones**. Keep the editor in this repository. Standalone mirroring, platform parity and workstation guardrails belong to v1.0. FR-010 stays open for its own decision and does not constrain M1.
