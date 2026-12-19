# Tasks: Hoopa v0.3 M1 — layered doctor and multi-agent routing

**Input**: [Spec](spec.md) · [Plan](plan.md) · [Research](research.md) · [Model](data-model.md) · [CLI](contracts/cli-and-exit-codes-v3.md) · [Control API](contracts/control-api-v3.md) · [Config](contracts/config-schemas-v3.md) · [Validation](quickstart.md)

**Scope**: T001–T028 implement and verify M1. T029–T032 are later design and acceptance work, outside the M1 execution list. Progress is recorded by the checkboxes below. Register each new test group in `scripts/check-test-evidence.py` and `.github/workflows/ci.yml` when it lands. Serialize edits to those shared files at each batch boundary. US1 has seven tasks and US2 has fifteen. Six tasks cover shared inputs, verification and documentation. US3 and US4 each have two deferred planning references. Paths are repository-relative. `[P]` marks work on separate files that can proceed together once prerequisites are satisfied. Write the corresponding assertions before implementing each behavior.

## Phase 1 — Setup and first independent change

- [X] T001 Create the pure report reducer in `internal/doctor/report.go` and table test `TestV3DoctorReport` in `internal/doctor/report_test.go`. Implement the [16 named cases](quickstart.md#first-independent-implementation) with fixed synthetic facts. Return the ordered report and semantic outcome per [data-model.md](data-model.md#report-and-checks) `Check.status`, `Check.reason`, `Check.hint`, `DoctorReport.scope`, `DoctorReport.mode`, `DoctorReport.routes` and `DoctorReport.overall`. Keep the reducer free of I/O, CLI imports, command registration and new dependencies. Register all 16 case paths with the group in both CI evidence modes.

**Checkpoint**. Run the [standalone T001 command](quickstart.md#first-independent-implementation). A probe with an unknown client must never become verified. A confirmed bypass or pinned-path conflict wins over an unknown check. A missing named route yields `route_unavailable`. The same single failed row in an overview yields `finding`. T009 maps these to 6 and 1. Ship this as an independently reviewable change before wiring the CLI.

## Phase 2 — Shared inputs

- [X] T002 [P] Add sanitized alert, empty, mixed, external and blocked-route cases in `testdata/fixtures/v3/golden/doctor.json` and a fixture reader in `internal/cli/doctor_fixture_test.go`. Retain unmodified v1/v2 goldens.
- [X] T003 [P] Factor the local route reader in `internal/cli/cmd_route.go` and `internal/cli/cmd_env.go` around `internal/route/resolver.go`. Add deadline-aware read-only shared locking for owner-only roots in `internal/store/lock.go` and bounded listener verification in `internal/platform/proc_linux.go`. Use verified private reads from `internal/store/root_linux.go`. Add `TestV3DoctorRouteReader` in `internal/cli/cmd_env_run_test.go` and `TestV3DoctorLock` in `internal/store/lock_test.go` for 0500/0700 roots, unsafe inputs, first-lock absence, pending intent and cancellation. Preserve existing resolution, ownership, transaction and taint semantics. Expose a single consistent view for diagnostic preflight and profile execution. Release locks before I/O with a child or network peer.

**Checkpoint**. Existing `TestUnitRoute*` and `TestUS3EnvAndRun*` still pass. No additional control RPC on launch.

## Phase 3 — US2, bare and targeted inspection (P1)

**Goal**. Run the exact v0.2 suggestion without an external request. See [scenario A](quickstart.md#a-alert-entry-and-degraded-homes).

- [X] T004 [P] [US2] Add `TestV3ContractDoctorEntry` in `internal/cli/contract_regression_v3_test.go` for existing event fields, literal dispatch, help, invalid combinations, output envelopes and finding exits. Exercise bare, named, offline and empty homes, including the one-row exit pair, shared-plan lower bounds, a subscription-only alert, offline ingress precedence and [interruption during inspection](quickstart.md#e-cancellation-and-timeouts).
- [X] T005 [P] [US2] Add `TestV3DoctorInventory` in `internal/doctor/inventory_test.go` for missing, undeclared, type-conflicting, rejected, stopped, reserved and stale publications, ambiguous subscription mapping, unbound health warnings, re-registration, failed refresh, conflicting node signals and unknown ages. Assert no fallback, no external traffic and bounded waits.
- [X] T006 [US2] Implement eligibility and loopback preflight in `internal/doctor/inventory.go` using T003 and the active manifest. Follow [data-model.md](data-model.md#report-and-checks) `RouteReport.name`, `RouteReport.type`, `RouteReport.availability`, `RouteReport.ingress`, `RouteReport.port` and `RouteReport.snapshot`. Apply [preflight precedence](data-model.md#preflight-results) for offline and conflicting rows. Keep the offline path free of connects.
- [X] T007 [US2] Project validated publication membership and freshness in `internal/doctor/publication.go` per [data-model.md](data-model.md#publication-and-health) `Snapshot.id`, `Snapshot.generation`, `Snapshot.verified_at`, `Snapshot.membership`, `Snapshot.subscriptions`, `Subscription.name`, `Subscription.active_age_seconds` and `Subscription.age_reason`. Verify the full snapshot once per attempt. Check lightweight identity guards around collection. Limit retries to one for inspection.
- [X] T008 [US2] Pin one discovery result and add bounded authenticated reads and offline adapters in `internal/cli/doctor_read.go`. Project health in `internal/doctor/health.go` per [data-model.md](data-model.md#report-and-checks) `DoctorReport.source`, `DoctorReport.evidence_at`, `DoctorReport.published_at`, `DoctorReport.observed_at`, `DoctorReport.subscriptions`, `RouteReport.node_availability` and [data-model.md](data-model.md#publication-and-health) `Subscription.health_match`, `SubscriptionHealth.name`, `SubscriptionHealth.plan_quota`, `SubscriptionHealth.refresh_health`, `SubscriptionHealth.node_availability` and `SubscriptionHealth.hint`. Add `TestV3DoctorRead` in `internal/cli/doctor_read_test.go` for the [discovery error matrix](contracts/control-api-v3.md#discovery-and-errors), drift, limits, strict envelopes, deadlines before and after inventory, separate lower-bound and coverage flags, and no mid-command fallback.
- [X] T009 [US2] Wire `internal/cli/app.go`, `internal/cli/cmd_doctor.go` and `internal/cli/doctor_output.go` for help, parsing, timeout, signal handling, identical text/JSON findings and one reported exit. Map T001 outcomes to 0, 1 or 6 and keep fatal errors separate. Enforce the [1 s interruption bound](contracts/cli-and-exit-codes-v3.md#deadline-and-cancellation) and show lower bounds separately from incomplete coverage. Initialize [data-model.md](data-model.md#report-and-checks) `DoctorReport.mode`, `DoctorReport.target`, `DoctorReport.advisories`, `RouteReport.probe`, `RouteReport.client_path` and `RouteReport.self_check`. Expose only implemented modes.

**Checkpoint**. T001–T009 are the first user-visible increment. Run the offline smoke test and check v0.2 opening, recovery and rollback suggestions without rewriting any notification.

## Phase 4 — US1, six consumers (P1)

**Goal**. Save one launch definition per consumer and replay each unchanged across an endpoint update. See [scenario B](quickstart.md#b-six-consumers).

- [X] T010 [P] [US1] Add `TestV3AgentAssignments` in `internal/envfmt/profile_test.go` for all profiles, duplicate variables, retained unowned settings, static snippet goldens, exact argv and home handling.
- [X] T011 [P] [US1] Add `TestV3AgentLaunch` in `internal/cli/cmd_agent_test.go` with local proxy/child fixtures, saved definitions under explicit, environment and XDG homes, ACP duplex frames for generic and profiled commands, exit/signals, literal arguments after `--`, launch failures and clean stdout.
- [X] T012 [US1] Extract common profile assignments and warning policy into `internal/envfmt/profile.go` and reuse from `internal/envfmt/show.go` per [data-model.md](data-model.md#agent-target-profile) `AgentProfile.target`, `AgentProfile.assignments` and `AgentProfile.reuse_advisory`.
- [X] T013 [P] [US1] Extend `internal/cli/cmd_run.go` and `internal/cli/cmd_env.go` with explicit profile selection, launch templates and static additions. Reuse T003 and T012. Validate the route at export and resolve again on replay. Preserve the original T3 template, exec behavior and shell restoration.
- [X] T014 [P] [US1] Use T012 in `internal/cli/cmd_doctor.go` and `internal/cli/doctor_output.go` for profile inspection and safe reuse guidance per [data-model.md](data-model.md#report-and-checks) `DoctorReport.target` and `DoctorReport.advisories`.
- [X] T015 [US1] Add `TestV3StartupProfiles` in `internal/cli/run_bench_test.go` for paired per-profile and resolve startup. Record the SC-005 measurements and enforce the new median target while preserving the existing benchmark.

**Checkpoint**. The six local consumers reach the expected fixture with no duplicate mapping. A profile warning is visible without adding stdout bytes. This batch needs no model account.

## Phase 5 — US2, explicit evidence and self-check (P1)

**Goal**. Prove or decline attribution for a concrete test session and catch successful invalid-port requests. See [scenarios C and D](quickstart.md#c-probe-and-observation).

- [X] T016 [P] [US2] Add `TestV3DoctorProbe` in `internal/doctor/probe_test.go` for valid, malformed, redirected, hanging and oversized echo responses, managed peer swaps, bypass traps and publication changes.
- [X] T017 [P] [US2] Add `TestV3DoctorObserve` in `internal/doctor/observe_test.go` and `TestV3DoctorSocket` in `internal/platform/doctor_linux_test.go` for dual socket ownership, concurrent names, destination, source and ID reuse across routes, incomplete samples, lost permissions, TCP versus UDP, direct decisions and missing evidence.
- [X] T018 [P] [US2] Add `TestV3DoctorSelfCheck` in `internal/doctor/selfcheck_test.go` for the [zero, one and two start cases](quickstart.md#d-invalid-port-trial), challenge replay, exact refusal, bypass, simulated resident reuse, adapter drift, malformed replies, inherited pipes, post-trial publication drift with reply versus refusal, timeouts and timed cancellation in both runs.
- [X] T019 [P] [US2] Implement the explicit echo action in `internal/doctor/probe.go` with the existing zero-redirect transport and managed peer check per [data-model.md](data-model.md#probe-evidence) `Probe.check`, `Probe.ip` and `Probe.region`.
- [X] T020 [P] [US2] Implement a bounded Linux process-group runner, paired child/core socket identity checks and private non-listening port reservation with pre/post refusal checks in `internal/platform/doctor_linux.go`. Reuse `internal/platform/proc_linux.go` helpers. Interrupt waits, escalate within the 500 ms cleanup reserve and reap within the earlier of 1 s from cancellation and the original deadline. Keep ordinary exec independent.
- [X] T021 [P] [US2] Implement the unfiltered baseline, serial sampling budgets, observation window and final uniqueness check in `internal/doctor/observe.go` and authenticated TCP evidence, sample-limit handling and control-error separation in `internal/cli/doctor_connections.go` per [data-model.md](data-model.md#client-path-evidence) `ClientPath.verdict`, `ClientPath.disposition` and `ClientPath.check`.
- [X] T022 [P] [US2] Implement the trusted adapter protocol and two supervised trials in `internal/doctor/selfcheck.go` per [data-model.md](data-model.md#negative-control) `SelfCheck.baseline`, `SelfCheck.trial` and `SelfCheck.check`. Verify the same executable and operation, preserve effective bypass lists and validate bounded output through EOF. Apply the cited post-trial guard precedence separately to replies and refusals.
- [X] T023 [US2] Connect all three mutually exclusive actions to `internal/cli/cmd_doctor.go` and `internal/cli/doctor_output.go`. Add `TestV3DoctorActions` in `internal/cli/cmd_doctor_test.go` for invalid combinations, no action on failed preflight, advice, [timed interruption and deadline precedence](quickstart.md#e-cancellation-and-timeouts), malformed samples, 503 variants and complete single envelopes.

**Checkpoint**. A valid probe, successful command or successful self-check alone never changes the client verdict. Fresh replies via either bypass mechanism with trusted guards fail the negative trial. Unverified ports or changed adapters yield unknown with zero false bypass claims.

## Phase 6 — M1 integration and cross-cutting checks

- [X] T024 [P] [US1] Implement `TestV3US1AgentMihomo` in `internal/daemon/us1_agent_v3_test.go` using the existing isolated integration harness for port and binding changes, rollback, daemon absence, six unchanged launch definitions and stream isolation.
- [X] T025 [P] [US2] Implement `TestV3US2DoctorMihomo` in `internal/daemon/us2_doctor_v3_test.go` for alert replay, all route types, publication changes, route/subscription health, daemon re-adoption, bounded stream observations and controlled refusal versus bypass with local fixtures.
- [X] T026 [P] Add `TestV3ContractControl` in `internal/daemon/contract_regression_v3_test.go` and `TestV3DoctorSecurity` for home/redaction in `internal/cli/doctor_security_test.go`. Recheck all authenticated methods, [v0.2 home upgrade](quickstart.md#a-alert-entry-and-degraded-homes), zero added external traffic, wrong home, symlink, owner and permission rejection, and absence of canaries in output or state.
- [X] T027 Audit the complete [package/group matrix](quickstart.md#acceptance-gates) in `scripts/check-test-evidence.py` and `.github/workflows/ci.yml`, retaining all prior groups. Check exact package/group matches plus the 16 T001 subtests in both modes. Reject missing, skipped, wrong-package and failed evidence, including a passing parent with one absent child. Require independent Tier 1 and conditional full runs.
- [X] T028 Update `README.md` and `README.zh-CN.md` together when M1 ships. Run the [quality gates](plan.md#constitution-check) and record actual results and omitted tiers in `specs/003-nvim-agents-diagnostics/quickstart.md`. Do not claim real-client verification from stand-ins.

**M1 stop point**. T001–T028 define the work required to collect acceptance evidence for US1 and US2. Do not mark M1 accepted if Tier 2 is missing or unverified. Do not proceed into later design or claim v0.3 completion as part of this batch.

## Later v0.3 planning gates — outside M1

These identifiers preserve traceability only. They are deliberately outside the executable checklist. Each follow-up needs a separate plan and acceptance review.

| Reference | Dependency and deliverable | Independent verification |
| --- | --- | --- |
| T029 · US4 | After M1 route and evidence contracts stabilize, specify account/version checks, distinct-route preflight, set semantics and **both** FR-013 transports under the agreed per-operation ≤30 s start gap in a later `specs/003-nvim-agents-diagnostics/contracts/diff.md` | Mock both compatible HTTP and custom argv hooks. Distinguish empty, unsupported and failed catalog reads |
| T030 · US4 | After T029, extend [quickstart.md](quickstart.md) and split the approved implementation into a new batch | Test independent 29/30/31 s gaps, missing timestamps, retained out-of-window results, slow completion, first chunk, denial, truncation and redaction |
| T031 · US3 | Await the user's FR-010 decision. Record it in [spec.md](spec.md) and recheck [requirements](checklists/requirements.md) before UI planning | Revalidate the US3 scope without committing to any UI option here |
| T032 · US3 | After T031, map the approved optional `clients/nvim/` views and async actions to the existing control/CLI contracts and plan a separate batch | Headless tests for filtering, yanking, stale actions, recovery, ≤200 ms input and ≤1 s cancellation during a 10 s stall |

## Dependencies and implementation strategy

- T001 → T002 and T003 → T004 and T005 → T006–T009. The reducer is independently testable. The first CLI slice delivers the bare alert command.
- After T009, T010 and T011 may run together. T012 precedes T013 and T014. T015 measures the completed launch path.
- After T015, T016–T018 are independent test files. After the tests, T019 and T020 can run together. T021 and T022 depend on T020 and T012 and can run together. T023 joins the three actions.
- After T023, T024–T026 use separate files. Register new evidence groups as their tests land and verify the final selector in T027. T028 closes the M1 documentation and verification batch.
- Later US4 and US3 do not block M1 or each other. For US4, catalog and stream fixtures can be prepared in parallel once T029 fixes the contract. For US3, headless timing and view-data fixtures can be prepared independently after T031. Neither later story has implementation approval in this plan.

## Traceability

| Requirements | Tasks | Acceptance |
| --- | --- | --- |
| FR-001, FR-002, SC-001 | T003, T010–T013, T024 | Six launch paths and unchanged saved definitions |
| FR-003 | T011–T014, T018, T022–T023 | Advisory and demonstrated bypass remain distinct |
| FR-004 | T001–T004, T008–T009, T018, T020, T023, T025 | Bare alert command, report, exits and 1 s cancellation |
| FR-005 | T004–T009, T016, T019, T023, T025 | Ingress, publication, health and echo |
| FR-006 | T001, T017, T020–T021, T023, T025 | TCP joins and honest uncertainty |
| FR-007 | T001, T018, T020, T022–T023, T025 | Negative control and bypass guidance |
| SC-003 | T001, T004, T009, T016–T023, T025 | All three layers, zero false positives and 1 s cancellation |
| FR-014, FR-015, SC-005 | T003, T008, T011, T015, T023–T028 | Ownership, compatibility, startup and evidence gates |
| FR-012, FR-013, SC-004 | T029–T030 | Later US4 planning only |
| FR-008, FR-009, FR-010, FR-011, SC-002 | T031–T032 | Later US3 planning only, gated by FR-010 |

## Phase 7: Convergence

- [X] T033 CRITICAL Verify owner and private mode on every intermediate directory beneath diagnostic roots in `internal/store/root_linux.go`. Test 0755 rejection and unchanged 0500/0700 inputs per Constitution technical constraints on private permissions and FR-014 (partial)
- [X] T034 Bound blocked CLI report and error writes in `internal/cli/doctor_output.go` and the doctor dispatch path. Test interruption, timeout and single output with a full pipe per FR-004 and US2/AC7e (partial)
- [X] T035 Reject conflicting chains on repeated observation IDs even before the first socket join in `internal/doctor/observe.go`. Test pre-join drift per FR-006 and T021 (partial)
- [X] T036 Match the Go JSON decoder's key equivalence when rejecting duplicate control fields in `internal/doctor/json.go`. Test conflicting connection and envelope aliases per FR-006 and T008 (partial)
- [X] T037 Preserve malformed connection evidence received before a byte limit in `internal/cli/doctor_connections.go`. Test broken prefixes alongside valid truncated samples per T021 and T023 (partial)
- [X] T038 Reject missing, null or zero live listener ports on available managed routes in `internal/cli/doctor_read.go` before active work. Test external compatibility per FR-005 and T008 (partial)
- [X] T039 Disclose provable unapplied managed binding changes in `internal/doctor/inventory.go` without using desired endpoints or weakening preflight. Test changed and matching inputs in both renderings per US2/AC2 (partial)
- [X] T040 Share the effective bypass list validation for `run`, exports and doctor preflight. Test invalid external and published managed environments before launching per FR-002 and T003 (partial)
- [X] T041 Reject unrepresentable executable and home paths in `internal/envfmt/show.go` before launch JSON encoding. Test Unicode round trips and invalid byte sequences per US1/AC1 (partial)
- [X] T042 Name `NO_PROXY`, ambient overrides and possible resident reuse in `internal/doctor/selfcheck.go` bypass guidance. Verify text and JSON without exposing values per US2/AC6 (partial)

## Phase 8: Convergence

- [X] T043 Distinguish a pinned child exiting during the final socket capture from identity loss. Keep completed evidence only and reproduce the nonzero-exit race per FR-006 and T017 (partial)
- [X] T044 Invalidate a matched ID on counter regression between later complete control samples after normal socket closure. Cover increasing and decreasing counters per FR-006 and T021 (partial)
- [X] T045 Track observed socket identities before the first full join and reject source reuse across partial and complete samples per FR-006 and T020 (partial)
- [X] T046 Validate completed fields in a connection row cut short by the byte budget, retaining strict duplicate and type checks without rejecting a valid truncated prefix per T037 (partial)
- [X] T047 Keep doctor writes interruptible on Linux terminals as well as pipes, including cancellation between writable chunks, without changing shared shell flags per FR-004 and T034 (partial)
- [X] T048 Use the route candidate filtering rules to detect provable unapplied same-subscription filter and ordering changes without inferring missing candidates per US2/AC2 and T039 (partial)

## Phase 9: Convergence

- [X] T049 Retain already observed socket replacements and completed control contradictions when the child exits before the last observation interval closes. Never promote a partial interval per FR-006 and T043–T045 (partial)
- [X] T050 Detect active candidate namespaces excluded by the desired subscription list even on legacy snapshots without provenance. Preserve unknown membership, age and health per US2/AC2, T039 and T048 (partial)
