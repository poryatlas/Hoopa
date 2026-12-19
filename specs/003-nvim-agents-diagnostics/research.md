# Phase 0 Research: Hoopa v0.3 M1

**Basis**: [003 specification](spec.md), [PRD](../../docs/PRD.md#44-multi-agent-integration-layered-diagnostics--cross-route-diff), [001](../001-core-control-plane/plan.md) and [002](../002-metering-health-alerts/plan.md). Reviewed the implementation at `7d1b8b6`. The original `03f9f10` draft was based on `30f8279`. Subsequent mainline changes include v0.2.0 version reporting, child-argument and PowerShell fixes, Linux identity tests and CI evidence checks. Treat draft behavior as a proposal until tested.

## D1. Close the alert-to-command gap

**Finding**. [Incident persistence](../../internal/notify/incident.go), [health events](../../internal/meter/health_eval.go) and [rollback import](../../internal/meter/provenance_import.go) already store `hoopa doctor`. [Notification rendering](../../internal/notify/render.go) and [event inspection](../../internal/cli/cmd_events.go) keep `diagnostic_command` separate. [Command dispatch](../../internal/cli/app.go) lacks `doctor`.

**Decision**. Add one CLI command with a safe no-argument overview. Read scopes as context through existing event commands. Select the same home explicitly when outside the original shell. The [health projection](../../internal/health/signals.go) builds route and subscription arrays independently. Enumerate both so a subscription-only incident survives even when the route list is empty. Reuse the v1 success envelope and [reportedExit](../../internal/cli/cmd_health.go) for completed reports with findings.

**Alternative considered**. Adding flags to persisted suggestions would leave old notifications unusable. Automatically executing event strings would make stored text executable. Neither is necessary.

## D2. Preserve a single launch path

**Finding**. [env resolve and show](../../internal/cli/cmd_env.go) and [run](../../internal/cli/cmd_run.go) share [Resolver.Resolve](../../internal/route/resolver.go). Managed endpoints come from published state with transaction, selector taint, ownership and generation checks. The daemon may be stopped while the core survives. External declarations have name reservation and type guards. Resolution alone does not test the network.

[envfmt](../../internal/envfmt/show.go) already emits Cursor/Node and Pi extras, Docker, shell, dotenv/IDE and an ACP command/args template. Only the ACP template already calls `run` on each launch. `ChildEnvironment` currently replaces the eight proxy variables and `HOOPA_ROUTE`. [Linux exec](../../internal/platform/exec_linux.go) preserves stdio and exit semantics.

**Decision**. Add explicit profiles to `run` and a reusable launch form to `env show`. Keep original targets and static output. Reuse the ACP invocation builder's absolute executable and optional home root. XDG callers must preserve their environment. ACP transport and agent-specific proxy settings can share one argv. Use standard proxy variables for Codex and Claude until client-specific behavior is demonstrated. Profile-specific extras are Hoopa's injection contract. Actual support by each installed client remains Tier 3 evidence.

**Alternative considered**. Separate agent subcommands, an agent registry, process-name heuristics and editing Rotom configuration would introduce duplicate sources of truth. A profile advisory is cheap and honest. A controlled negative trial provides stronger evidence.

## D3. Read the active publication and the correct clocks

**Finding**. [Runtime state](../../internal/store/runtime_state.go) records `verified_at` and the active snapshot/provenance IDs. An active endpoint can resolve while the [manifest](../../internal/daemon/handler_routes.go) marks it `empty_rejected`. [Compiler provenance](../../internal/compiler/compiler.go) binds eligible candidates to registration and payload identities, with no fetch timestamp. [Cache metadata](../../internal/sub/model.go) has the last valid time and digest. [Health](../../internal/meter/health_eval.go) distinguishes quota snapshot age, cache age and last probe time.

**Decision**. Join only a verified publication and matching registration/digest. Show verification time separately. Report unknown age after a payload mismatch. Compare the generation, runtime identity and provenance before accepting attribution. Preserve each v0.2 signal and its evidence time. Use the [health response](../../internal/meter/health_eval.go) registration ID to link a current health row to an active member. Display the route's own signal separately. One [snapshot verification](../../internal/store/snapshots.go) per attempt suffices when the publication guards remain stable.

**Alternative considered**. Treating the newest cache as active conflates refresh with apply. Trusting a snapshot ID alone fails on metadata-only rebinding. A port accepting TCP cannot establish pinned eligibility.

## D4. Reuse authenticated reads and isolate probe traffic

**Finding**. The [server](../../internal/daemon/server.go) already supplies status, health and connection projections. [Read-only discovery](../../internal/cli/client_v2.go) allows fallback only on daemon absence or death. The [health GET](../../internal/daemon/handler_health.go) can drain settlement handoffs, reconcile observations and wake the publisher. [Existing delivery](../../internal/daemon/telemetry_lifecycle.go) can wake separately. The shared [reply decoder](../../internal/cli/client.go) reads one JSON value without a diagnostic byte budget or EOF check. [Offline status](../../internal/daemon/status.go) uses a background context. [Shared locking](../../internal/store/lock.go) accepts a deadline but its normal root opener has stricter mode requirements than read-only discovery. The [default listener check](../../internal/platform/proc_linux.go) uses a background context.

**Decision**. Use the [one-second interruption rule](spec.md#clarifications), deadline-aware shared readers and [offline health](../../internal/cli/cmd_health.go). Pin one discovery result. Add a bounded complete response reader, read-only lock variant and context-aware listener check for doctor. A live daemon retains its normal bookkeeping. The CLI owns no writes. Only an explicit probe uses [NewZeroRedirectHTTPClient](../../internal/route/transport.go) with the resolved endpoint. Plain inspection does no external DNS or HTTP.

**Alternative considered**. A new daemon execution endpoint is unnecessary. `POST /v1/health/check` would refresh or dispatch probes and affect outage accounting. A default public echo service would disclose an exit without permission.

## D5. Prove a client connection conservatively

**Finding**. [GET /v1/connections](../../internal/daemon/handler_conns.go) projects route from inbound name or port and exposes source, destination, start, ID, counters, rule and chains. It omits the client PID and raw inbound endpoint, prefers a recognized inbound name over port, and prefers the host over destination IP. The [Linux helper](../../internal/platform/proc_linux.go) used for metering returns a process name or unknown. Sampling can miss a short connection.

**Decision**. Observe a newly launched, bounded test child. Join its live socket and pinned process identity to a new matching connection in the same verified publication. Check both child and core socket ownership across an unfiltered sample. A filtered response could hide source reuse on another listener. Require a known disposition and positive upload. Treat ambiguous chains and unverifiable non-loopback destinations conservatively. Fail to unknown on ambiguous ownership or an unobservable handoff. Keep raw records private. Keep the fixture socket open across several polls with a bounded local stream. Never wait on the final doctor report from inside the child.

**Alternative considered**. A recent request on the correct route, a matching process name, an IP echo and historical byte totals are all compatible with a different client. Continuous system-wide observation and guessing descendant ownership are outside M1.

## D6. Define a meaningful invalid-port control

**Decision**. Ask explicitly for a trusted, repeatable check command that can distinguish a fresh reply from a refused proxy connection. Run the valid baseline first. Hold a bound, non-listening loopback socket through the negative trial, with no address reuse. Preserve bypass lists. Require a fresh per-trial challenge and a structured result identifying the exact refused proxy address, port and error. Admit uncertainty if the adapter cannot establish the failure cause.

**Feasibility check**. On this Linux host a private TCP socket bound to `127.0.0.1:0` without listen or reuse prevented a second bind (`EADDRINUSE`). Two loopback connect attempts returned `ECONNREFUSED` while the reservation remained open. This checks only the OS primitive. Adapter behavior, races, cleanup and Mihomo integration still need tests.

**Rationale**. A user may pay for each real request. Never replay normal `run`, an interactive session or an event automatically. The client owns the request semantics. A check adapter is a trust boundary and can misreport results. A successful trial proves only the tested invocation's behavior.

**Alternative considered**. Picking an arbitrary unused port is racy. Counting any exit failure as success includes broken credentials, missing binaries and offline providers. Clearing `NO_PROXY` would erase the condition being tested.

## D7. Follow-up dependencies

| Story | Reuse | Work still needed | Excluded from M1 |
| --- | --- | --- | --- |
| US4 / FR-012–013 | Preflight both distinct routes, runtime credentials supplied by user tools, profiles, redaction, cancellation, independent path evidence | Record account equivalence without secrets, client version and both request starts for each operation. Apply the agreed ≤30 s gap independently to catalog and streaming. Keep separate results for unknown or excessive gaps. Exercise both OpenAI/Anthropic-compatible HTTP and a custom argv hook. Compute common/exclusive sets only for two enumerated catalogs. Keep `not_enumerable`, empty success and failure distinct. Classify first chunk, clean completion, timings, auth, denial, timeout and partial stream independently of listing | No provider SDK, real credential storage, model list, stream request or `diff` command in M1 |
| US3 / FR-008–011 | Authenticated groups, nodes, selection, delay, connections, logs, health, usage and events plus JSON snippets/reports | Confirm FR-010 delivery choice first. Then validate stale selection, async cancellation, offline/error recovery, filtering and safe register yanks. Test 10 s stalls, ≤200 ms input and ≤1 s cancellation | No dependency choice, UI code, headless client commitment or mirror in M1 |

**Alternative considered**. Coupling either story to the first operator-facing slice would delay testing an existing alert entry point. Neither follow-up is removed from v0.3.

## Evidence at design time

The [existing baseline](quickstart.md#existing-baseline) records the focused offline race run across six packages, vet, build and an isolated v0.2 CLI smoke test. It checks regression assumptions only. No new feature code, full-suite result, local Mihomo experiment, real agent run or external probe is claimed.
