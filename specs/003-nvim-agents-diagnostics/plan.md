# Implementation Plan: Layered doctor and multi-agent routing (v0.3 M1)

**Branch**: `feat/003-doctor-agent-routing` | **Date**: 2026-12-19 | **Spec**: [003](spec.md)

**Input**: [US2 and US1](spec.md#delivery-boundary) on `7d1b8b6`. This plan covers the first Linux SSH milestone of [v0.3](../../docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale).

## Summary

First make the literal v0.2 alert suggestion useful even with the daemon stopped. Produce a report from existing route, active publication and health readers. Then reuse the same launch-time route and environment for six consumers. Add three separately requested actions to the report command, each limited to one route. A probe checks its own exit, observation correlates a specific child connection, and a negative control tests for bypass. Only observation can verify the client path.

Keep execution on the invoking host under the user's explicit command. Doctor sends no child arguments, echo URLs or model credentials to the daemon. M1 adds no public HTTP endpoint and no persisted schema. Structured CLI output is the shareable diagnostic contract.

## Technical Context

| Area | Choice |
| --- | --- |
| Project | Existing single Go CLI/daemon, `github.com/poryatlas/hoopa`, Go 1.24+ as pinned in [go.mod](../../go.mod), Linux SSH |
| Dependencies | Standard library, vendored `golang.org/x/sys/unix`, current YAML and pure-Go SQLite readers, official unmodified Mihomo. No new dependencies or provider SDK |
| Storage | Only existing config, runtime state, verified snapshots, provenance, subscription metadata and telemetry. Reports, test challenges and process observations are transient |
| Performance | Paired launch overhead p50 <15 ms for daemon-independent profiles. Default 10 s overall doctor deadline. On cancellation return within 1 s and inside the original deadline, including cleanup. No background monitoring |
| Scope | Multiple homes, three route types, six launch profiles, only one explicit diagnostic child at a time. No automatic repair, cross-route requests, UI implementation or client installation |
| Evidence | Go unit, CLI, contract, mock control and local process tests. Isolated Mihomo integration in a separate suite. Real clients and external traffic require separate authorization |

## Constitution Check

The [constitution](../../.specify/memory/constitution.md) applies before research and after design. The following commands are implementation acceptance gates. A missing group, zero matching tests or an unexpected skip is insufficient evidence. Run from the repository root with Bash.

```bash
(
  set -euo pipefail
  export GOTOOLCHAIN=local GOPROXY=off
  fmt_out=$(gofmt -l cmd internal)
  test -z "$fmt_out"
  go vet -mod=vendor ./...
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  mkdir "$work/cache"
  GOMODCACHE="$work/cache" CGO_ENABLED=0 go build -mod=vendor -o "$work/hoopa" ./cmd/hoopa
  go test -mod=vendor -count=1 -race ./... -run '^(TestUnitControlAPISecurity$|TestUnitHomeRedirectionAndPermissions$|TestContractRegression|TestV2ContractRegression|TestV2UnitCLIFallbackCausesMatrix$|TestV3Contract)'
  go test -mod=vendor -count=1 -race ./... -run '^(TestUnitRoute|TestUS3EnvAndRun|TestRunStartupLatencySC005$|TestV3Agent|TestV3Startup)'
  go test -mod=vendor -count=1 -race ./... -run '^(TestV2UnitHealth|TestV2UnitMeter|TestV2UnitNotify|TestV3Doctor)'
  git diff --check
  git diff --cached --check
)
```

Additionally run [the evidence-checked standalone and full suites](quickstart.md#acceptance-gates) as the corresponding groups land. Each increment registers its tests in CI and the evidence verifier. Check both the named top-level tests and all 16 T001 cases in each evidence mode. M1 acceptance requires Tier 1 and Tier 2. A missing local core leaves Tier 2 unverified and M1 acceptance pending. Preserve the original package/group assertions even when the focused commands pass.

| Gate | Pass criteria | Phase 1 design |
| --- | --- | --- |
| I. Official data plane, private Go logic and daemon-only writes | Format, vet and offline build succeed. Contract tests show zero new writers, execution endpoints or unsolicited live actions. Clients use stable JSON | [Control API](contracts/control-api-v3.md), [schema boundary](contracts/config-schemas-v3.md) |
| II. Logical routes, Fail-Closed and rollback | Route, agent and full tests preserve published endpoints, empty-group rejection, unchanged compiler goldens, verified rollback, and uninterrupted B stream during A selection | [Launch contract](contracts/cli-and-exit-codes-v3.md#agent-launch-and-export), [publication identity](data-model.md#publication-and-health) |
| III. Reversible environment and ownership | Existing multi-switch restoration passes. Six fixture launches follow a successful edit, preserve unowned variables and streams, meet SC-005 and store zero model credentials | [Profile matrix](contracts/cli-and-exit-codes-v3.md#agent-launch-and-export), [scenario B](quickstart.md#b-six-consumers) |
| IV. Honest telemetry, health and notifications | Metering, health, outage, deduplication and recovery gates remain green. Old event fields work on an upgraded v0.2 home. Shared-plan lower bounds and incomplete coverage survive both report formats. Zero false attribution or false passes in the negative controls | [Evidence rules](data-model.md#client-path-evidence), [scenarios C and D](quickstart.md#c-probe-and-observation) |
| Technical constraints | Existing 26 methods, v1 envelopes, compiler, home precedence, private modes, peer checks, missing/invalid bearer rejection and wildcard rejection hold. Test canaries absent from Hoopa output and state | [API and errors](contracts/control-api-v3.md), [storage](contracts/config-schemas-v3.md) |
| Workflow and documentation | Topic branch, clean whitespace, repository hooks, CI links and tracked-file checks. Paired READMEs change with shipped commands. Record separate Tier 1, 2 and 3 results | [Validation](quickstart.md), [tasks](tasks.md) |
| Remaining release gates | US3 and US4 are outside M1. Full v0.3 still requires SC-002 and SC-004. Native cross-platform support, workstation guardrails and mirroring belong to v1.0 | [Dependency boundaries](#later-v03-work) |

**Before Phase 0**. The pre-research check allows M1 design. All four principles apply. The two later v0.3 release gates and the v1.0 platform gates are scoped above.

**After Phase 1**. Each applicable gate maps to a design or contract in the table. The design preserves the private Go and daemon ownership boundaries, consumes the existing API and keeps client attribution independent of probing. No waiver or unresolved M1 decision remains. The [validation guide](quickstart.md) records the implementation checks. Real-client validation and full v0.3 acceptance remain separate.

## Project Structure

### Documentation

[Feature and scenarios](spec.md) · [Requirements checklist](checklists/requirements.md) · [Research](research.md) · [Data model](data-model.md) · [CLI](contracts/cli-and-exit-codes-v3.md) · [Control API](contracts/control-api-v3.md) · [Config](contracts/config-schemas-v3.md) · [Validation](quickstart.md) · [Tasks](tasks.md)

### Source code proposed for M1

| Location | Responsibility |
| --- | --- |
| `internal/doctor/` | New private report types, evidence rules, health projection, explicit echo client, observation coordinator and negative control. Accept typed inputs and injected readers, clock and runner for tests |
| `internal/cli/` | Command dispatch, flags, signal context, authenticated client and offline adapters, text/JSON formatting and exit mapping. Extend `run` and `env show` in place |
| `internal/envfmt/` | Share assignment generation, profile warnings and pinned launch templates. Preserve old static snippet bytes |
| `internal/platform/` | Extend Linux socket identity helpers and own bounded diagnostic child lifecycle and port reservation. Keep normal `run` on the existing exec path |
| `internal/route/`, `internal/store/`, `internal/sub/` | Use current validation, resolver, read-only locks, manifests and cache checks. Factor context-aware reads where necessary without introducing alternate eligibility rules |
| `internal/daemon/`, `internal/meter/`, `internal/notify/` | Reuse existing control and health projections and alert payloads. Add regression and local integration tests. No new collector or notification producer |
| `testdata/fixtures/v3/`, `scripts/check-test-evidence.py`, `.github/workflows/ci.yml` | Sanitized goldens and explicit registration of each new test group in the relevant tier |

## Invocation and ownership

- `internal/cli` owns the invocation context, command grammar, rendering and mapping of semantic outcomes to `reportedExit`. It composes `internal/doctor` with typed readers, an injected clock, environment builder and foreground runner. Keep `doctor` independent of `cli` and the daemon. The pure reducer has no access to argv, files, RPCs, child processes or numeric CLI exits.
- Validate doctor syntax before diagnostic reads. Bind one home and one [health source](contracts/control-api-v3.md#discovery-and-errors), read the local publication under a shared lock and join health after releasing it. Include unbound subscriptions in the overview. Share verified manifest reads across routes. Guard completed work against publication changes. Never hold a config lock while waiting for a control reply, connect or child. Enforce [read-only ownership checks](contracts/config-schemas-v3.md) on opened private inputs before trusting them. Preserve the existing launch and writer rules.
- Use the [cancellation contract](contracts/cli-and-exit-codes-v3.md#deadline-and-cancellation) from the first inspection increment. One monotonic deadline covers all work. On interruption, stop dispatch and finish by the earlier of receipt plus 1 s and the original deadline. The child cleanup reserve of up to 500 ms is part of this budget. Pass the remaining budget to lock acquisition, ownership checks, RPCs and connects. Bound concurrency and input sizes by the [CLI](contracts/cli-and-exit-codes-v3.md#alert-entry-and-doctor-grammar) and [control](contracts/control-api-v3.md#read-budgets-and-failure-precedence) limits. Test each bound and a value just beyond it with a fake clock or local fixture. No automatic second attempt for active work.
- Reduce only complete, trusted inputs or explicitly marked unknowns. Fatal errors discard partial reports. Render from one result object, allowlist values before redaction and close all owned resources on each return path. Diagnostic children share assignment generation with `run`. They have a separate lifecycle and cannot inherit control sockets, reservation descriptors or daemon credentials from Hoopa.

## Delivery sequence

1. **Report policy and bare command**. Build and table-test the reducer first. Wire the user's existing alert string to read-only inventory, route and subscription health and stable human/JSON output. Include empty and degraded homes. This is the first operator-facing slice.
2. **Launch convergence**. Share profile assignment logic across the existing resolver, run path and reusable exports. Exercise the same saved argv before and after changes. The first two slices are usable without an external request.
3. **Explicit probes and client evidence**. Run the echo action separately. Use the same profile builder for supervised client observation and the two-trial self-check. Keep locks out of waits, HTTP operations and child execution. Never turn a child process into daemon work.
4. **Integration**. Prove the combined behavior against official local Mihomo and mock targets, retain the old contract suite and update bilingual guidance when functionality ships.

## Later v0.3 work

- **US4** consumes route preflight, profile injection, deadline, cancellation, redaction and attribution. FR-012 fixes a maximum **30-second start gap** for each catalog or streaming pair separately. Preserve individual results when comparison is unavailable. Later work defines execution and stream verdicts within that rule. The fixed FR-013 decision requires both compatible HTTP and a custom command hook. No provider access or catalog queries are needed for M1.
- **US3** consumes the [existing control surface](contracts/control-api-v3.md#later-editor-consumers) and the stable doctor/snippet CLI. First resolve FR-010 separately with the user. This plan selects no UI library, headless layer, installation strategy beyond the existing subdirectory requirement, or UI delivery option.
- The two follow-ups can proceed independently of each other after their inputs stabilize. Each needs its own detailed contract review and evidence before full v0.3 acceptance. See [research](research.md#d7-follow-up-dependencies).

## Complexity Tracking

No constitutional exception is requested. A diagnostic subprocess needs supervision and observation, while an ordinary launch must retain exec semantics. Only the environment and eligibility logic are shared across those two lifecycles.
