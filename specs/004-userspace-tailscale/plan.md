# Implementation Plan: Unified Userspace & Host Tailscale (v0.3)

**Branch**: `feat/004-userspace-tailscale` | **Date**: 2026-12-26 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from [specs/004-userspace-tailscale/spec.md](spec.md) on base `a5b3f02` (`v0.2.2`), targeting the [v0.3 roadmap milestone](../../docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale).

## Summary

Deliver unified single-identity Tailscale egress, host coexistence, single-node multi-port time-bounded Tailnet Gate ingress, NAT/DERP stabilization, layered connectivity diagnostics, and Gate lifecycle event/notification integration in one cohesive Linux SSH delivery.

The design unifies all three deployment topologies under `config/tailscale.yaml` (`mode: disabled | host | userspace` + optional `extra_mihomo_outbounds`):
1. **`mode: host`** (0 new Tailnet nodes): injects `DIRECT` Tailnet coexistence rules into `rule-routed` sub-rules (never `pinned`) and optionally orchestrates host `/var/run/tailscale/tailscaled.sock` via `tailscale serve` with `--operator=$USER` using non-destructive per-mapping teardown (never `serve reset`, `down`, `logout`, or process signals).
2. **`mode: userspace`** (1 shared Tailnet node): daemon orchestrates official unmodified `tailscaled --tun=userspace-networking` in an isolated `0700` state directory and private Unix socket, optionally serving loopback `--socks5-server` outbound (`hoopa-ts-default`) consumed by Hoopa pools and pinned routes alongside multi-port/path TTL-bounded `tailscale serve` Gate ingress, with allowlisted proxy-isolated child environments, optional anti-loop `control_proxy`, fixed UDP `--port`, and Fail-Closed TTL/shutdown/crash teardown (stopping Hoopa-managed userspace `tailscaled` whenever Hoopa stops).
3. **`extra_mihomo_outbounds`** (opt-in multi-Tailnet / isolated Exit Node): compiles declared local `type: tailscale` outbounds (`hoopa-ts-<name>`) into Mihomo with isolated `0700` writable `state-dir` outside read-only `mihomo-home` (authorized via scoped `SAFE_PATHS`), scratch `state-dir` during `mihomo -t` validation, portless internal `ts://` MagicDNS with overlap checks, and forced core restart on definition changes.

## Technical Context

**Language/Version**: Go 1.24.0 (`github.com/poryatlas/hoopa`, pinned in [go.mod](../../go.mod))

**Primary Dependencies**: Go standard library, vendored `go.yaml.in/yaml/v3`, `golang.org/x/sys/unix`, pure-Go `modernc.org/sqlite`, official unmodified external `mihomo`, `tailscaled`, and `tailscale` binaries. Zero new Go module dependencies.

**Storage**: `config/tailscale.yaml` (`0600`), additive `tailscale` fields in `config/pools.yaml` / `config/routes.yaml` and `gates` in `config/notify.yaml`, `state/gate-state.json` (`0600`), `state/tailscale/gate/` (`0700`), `state/tailscale/egress/<name>/` (`0700`), `state/logs/tailscale-gate.log` (`0600`), `runtime/tailscale-gate.sock` (inside `0700` dir), lossless SQLite `scope_kind` widening to include `'gate'` in `state/telemetry.db`.

**Testing**: `go test -mod=vendor -count=1 -race ./...` across Tier 1 (offline unit/compiler/schema/redaction/migration/contract tests plus self-contained stub-binary `TestV4GateIntegration*` tests requiring zero external binaries) and Tier 2 (`TestV4Tier2Mihomo*` isolated local validation against the official `mihomo` binary on `/bin/mihomo`, `HOOPA_MIHOMO_BIN`, or `PATH`); Tier 3 manual live Tailnet/Headscale validation tracked separately in [quickstart.md](quickstart.md).

**Target Platform**: Linux SSH (Tier 1 in v0.3; macOS/Windows native parity scoped to v1.0).

**Project Type**: Single-binary Go CLI + user-level daemon + authenticated loopback Control API (`cmd/hoopa`, private `internal/*`).

**Performance Goals**: Zero startup overhead on `hoopa env` / `hoopa run` (daemon-independent); Gate lease expiry teardown triggered within <= 2 s of deadline; bounded `tailscale` CLI timeouts (15 s default, 10 s `netcheck`, 4 MiB JSON response cap); `gateMu` strictly outside `runtimeMu`/`probeBudgetMu` so Gate network I/O never stalls Mihomo switching or metering.

**Constraints**: Offline-capable Tier 1 & Tier 2 builds/tests (`GOTOOLCHAIN=local GOPROXY=off -mod=vendor`); zero regression on `v1`/`v2`/`v3` contract goldens when `tailscale.yaml` is absent; Funnel unconditionally forbidden in v0.3; loopback/published-route Gate targets only; `auth_key_file` `0600` only + full redaction of `auth-key` and `tskey-*`.

**Scale/Scope**: Single primary Tailscale provider per Hoopa home (`disabled | host | userspace`), up to 64 Gate presets, multiple concurrent Gate mappings on one node, up to 16 `extra_mihomo_outbounds`, full integration with v0.2.2 pools, rules, policy test, outage exemptions, breakers, events/notify, and doctor.

## Constitution Check

*GATE: Evaluated before Phase 0 research and re-evaluated after Phase 1 design.*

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
  scripts/ci-go-test.sh -mod=vendor -count=1 -race ./... -run '^(TestV4|TestContractRegression|TestV2ContractRegression|TestV3Contract)'
  git diff --check
  git diff --cached --check
)
```

| Constitution Gate | Pass Criteria | Phase 1 Design & Contract Artifact |
| --- | --- | --- |
| I. Official Data Plane, Private Go Logic & Exclusive Runtime Ownership | Orchestrates only official unmodified `mihomo`, `tailscaled`, and `tailscale` binaries; zero embedded VPN/proxy cores; all Go code private under `internal/`; desired-state edits (`hoopa tailscale ...`) work offline under `.config.lock`; live Gate mutations and SQLite writes remain daemon-exclusive; `env`/`run` stay daemon-independent | [research.md](research.md#r1-unified-single-identity-provider-model-disabled--host--userspace--optional-extra_mihomo_outbounds), [control-api-v4.md](contracts/control-api-v4.md), [cli-and-exit-codes-v4.md](contracts/cli-and-exit-codes-v4.md) |
| II. Logical Routes, Fail-Closed Pinned Exits & Atomic Verified Rollback | Coexistence `DIRECT` rules apply ONLY to `rule-routed` routes (never `pinned`); `pinned` routes referencing Tailscale outbounds stay Fail-Closed; `extra_mihomo_outbounds` changes force restart with rollback intact; dry-run substitutes scratch `state-dir` without mutating state; absent `tailscale.yaml` produces byte-identical v1 snapshots | [config-schemas-v4.md](contracts/config-schemas-v4.md#1-backward-compatibility-guarantee), [data-model.md](data-model.md#22-runtimesnapshot-statesnapshotsidmanifestjson--snapshottailscaleoutbound) |
| III. Non-Destructive Layering, Single Source of Truth & Reversible Terminal State | Tailscale declarations live in `config/tailscale.yaml` decoupled from volatile subscriptions; untrusted subscriptions reject `type: tailscale` and file paths; single-identity `host`/`userspace` models avoid duplicate machine identities; zero hardcoded personal/vendor tool profiles | [config-schemas-v4.md](contracts/config-schemas-v4.md#5-security-subscription-isolation--redaction-contracts), [data-model.md](data-model.md#1-declarative-configuration-configtailscaleyaml-mode-0600) |
| IV. Honest Telemetry, Evidence-Tiered Diagnostics & Anti-False-Positive Alerting | Non-exit-node Tailscale outbounds marked `ineligible` for public-internet outage probes (zero false outage alerts) and excluded from third-party subscription quotas; `gate status --netcheck` / `doctor --tailscale` clearly separate `direct` vs `DERP`, `--offline` skips live probes, and `HTTPS_PROXY` TCP-only scope is disclosed honestly; Gate events integrate with deduplicated async notifications | [data-model.md](data-model.md#5-diagnostic--event-models), [quickstart.md](quickstart.md#tier-1--offline-unit-compiler-schema--contract-verification) |
| Technical, Security & Compatibility Constraints | Loopback-only bearer-authenticated `/v1/gate/*`; `--home` > `HOOPA_HOME` > XDG redirection across all state/socket/log paths; `0700`/`0600` private modes (`mihomo-home` stays `0500` read-only); Funnel forbidden; loopback/published-route targets only; `auth_key_file` `0600` + `--auth-key=file:` + redaction of `auth-key`/`tskey-*`; zero regression on existing v1/v2/v3 contracts | [config-schemas-v4.md](contracts/config-schemas-v4.md#2-file--directory-layout-honors---home--hoopa_home--xdg), [control-api-v4.md](contracts/control-api-v4.md#4-error-codes--status-mapping) |
| Workflow, Testing Tiers & Documentation Sync | Topic branch `feat/004-userspace-tailscale`, Conventional Commits, Tier 1 (`TestV4*` including stub-binary `TestV4GateIntegration*`) & Tier 2 (`TestV4Tier2Mihomo*`) registered in `scripts/check-test-evidence.py` and CI, Tier 3 clearly separated, paired bilingual README/PRD/ROADMAP updated when feature ships; official Mihomo `v1.19.36` verified locally for Phase 0 and Tier 2 | [quickstart.md](quickstart.md#acceptance-gates) |

**Before Phase 0**: Passed. All four core principles and security constraints apply; zero constitutional waivers requested.

**After Phase 1**: Passed. Every applicable gate maps directly to a concrete schema, API, CLI, or verification artifact above. No unjustified complexity or unresolved clarification remains.

## Project Structure

### Documentation (this feature)

```text
specs/004-userspace-tailscale/
├── spec.md                              # Feature specification (US1–US5, FR-001..FR-025, SC-001..SC-006)
├── checklists/
│   └── requirements.md                  # Spec quality validation checklist
├── research.md                          # Phase 0 technical decisions & binary CLI verification
├── plan.md                              # This implementation plan
├── data-model.md                        # Canonical entities, constrained fields & state transitions
├── quickstart.md                        # Tier 1 / Tier 2 / Tier 3 validation scenarios & acceptance gates
├── contracts/
│   ├── config-schemas-v4.md             # tailscale.yaml, pool/route/notify extensions, paths & redaction
│   ├── control-api-v4.md                # /v1/gate/* endpoints, /v1/status & /v1/daemon/stop extensions
│   └── cli-and-exit-codes-v4.md         # hoopa gate, hoopa tailscale, extended pool/route/doctor/events
└── tasks.md                             # Phase 2 dependency-ordered task breakdown ($speckit-tasks)
```

### Source Code (repository root)

```text
internal/
├── store/
│   ├── tailscale_schema.go              # NEW: TailscaleConfig YAML load/save/validate, auth_key_file check, port helpers
│   ├── gate_state.go                    # NEW: GateRuntimeState & GateLease atomic JSON read/write & validation
│   ├── lock.go                          # EXTEND: ConfigLock.ReadTailscale() helper
│   ├── pool_schema.go                   # EXTEND: additive Tailscale []string field
│   ├── route_schema.go                  # EXTEND: additive Tailscale []string field
│   ├── runtime_state.go                 # EXTEND: additive RuntimeSnapshot.TailscaleOutbounds (omitempty)
│   ├── redact.go                        # EXTEND: redact auth[-_]key and tskey-(auth|client|api)-* tokens
│   └── control_api.go                   # EXTEND: new Tailscale/Gate typed error codes & status mapping
├── sub/
│   └── parse.go                         # EXTEND: reject state-dir and *-dir keys alongside -path/-file and type: tailscale in untrusted subscriptions
├── tailscale/                           # NEW: official userspace tailscaled & host serve orchestration package
│   ├── doc.go
│   ├── env.go                           # BuildTailscaleChildEnv (allowlist + optional control_proxy injection)
│   ├── runner.go                        # Bounded tailscale CLI runner (up --auth-key=file:, status/netcheck/serve JSON)
│   ├── process.go                       # Managed userspace tailscaled start/adopt/pidfd-verified stop + redacted log sink (--state=mem: for ephemeral)
│   ├── target.go                        # Target/route/anti-loop/conflict validator (forbids funnel, files, control ports)
│   ├── manager.go                       # Single-node Gate & userspace outbound manager (gateMu, TTL scheduler, host/userspace providers, apply reconciliation, active-Gate mode-switch guard, RevokeRouteLeases, crash reconciliation)
│   ├── diagnose.go                      # status --json + netcheck --format=json parser & proxy/coexistence conflict advisories
│   └── *_test.go                        # Tier 1 unit + Tier 2 stub-binary integration tests
├── route/
│   ├── pool.go                          # EXTEND: validate leaf pool Tailscale outbound references
│   ├── model.go                         # EXTEND: pinned route Tailscale outbound helpers
│   └── validate.go                      # EXTEND: global port reservation for userspace.outbound.listen & hoopa-ts-* node refs
├── compiler/
│   ├── compiler.go                      # EXTEND: compile userspace socks5 + extra_mihomo_outbounds, portless ts:// DNS, coexistence preamble, desiredInputsDigest
│   ├── rules.go                         # EXTEND: Tailscale coexistence rule emission & offline policy test reporting
│   └── dryrun.go                        # EXTEND: scratch state-dir validation wiring
├── core/
│   ├── env.go                           # EXTEND: explicit scoped SAFE_PATHS parameter for Mihomo child env (never inherit ambient)
│   ├── launch_helper.go                 # EXTEND: forward controlled SAFE_PATHS from validated launcher env to execveat
│   ├── process.go                       # EXTEND: create/verify 0700 <StateDir>/tailscale/egress/<name> & redact auth-key
│   └── validate.go                      # EXTEND: rewrite extra_mihomo_outbounds state-dir to TmpDir scratch + scoped SAFE_PATHS during mihomo -t
├── meter/
│   ├── schema.go                        # EXTEND: widen incidents/events scope_kind CHECK to include 'gate'
│   ├── db.go                            # EXTEND: generalize ensurePoolScopeKinds -> ensureExtendedScopeKinds ('pool' + 'gate')
│   ├── health_eval.go                   # EXTEND: exempt private (non-exit-node) Tailscale outbounds from public outage probes
│   └── reconcile.go                     # EXTEND: verify local hoopa-ts-* metering rows do not increment subscription quota accumulators
├── notify/
│   ├── config.go                        # EXTEND: gate_* operational events & optional RuleConfig.Gates scope filter
│   └── query.go                         # EXTEND: allow scope_kind=gate event query filtering
├── daemon/
│   ├── server.go                        # EXTEND: mount /v1/gate/* routes, wire gateManager & Fail-Closed teardown on stop
│   ├── handler_gate.go                  # NEW: /v1/gate/status, open, extend, close, login, logout, logs handlers
│   ├── handler_events.go                # EXTEND: allow scope_kind=gate on GET /v1/events
│   ├── gate_events.go                   # NEW: Gate event sink adapter recording gate_* events strictly outside gateMu
│   ├── activation.go                    # EXTEND: force restart (hotCompatible=false) on mihomo-native tailscale outbound changes; reconcile managed userspace tailscaled on apply and revoke affected Gate --route leases on removal/unpublish/port change
│   ├── handler_apply.go                 # EXTEND: reject tailscale mode switch (gate_conflict) while active Gate leases exist before activating
│   ├── guardrails.go                    # EXTEND: hook Fail-Closed circuit breaker trips into tailscale.Manager.RevokeRouteLeases (gate_closed, reason=circuit_breaker)
│   ├── status.go                        # EXTEND: additive omitempty tailscale summary on /v1/status
│   ├── reconcile.go                     # EXTEND: startup Gate reconciliation & shared userspace outbound bring-up
│   └── health_outage.go                 # EXTEND: skip public internet outage probing for non-exit-node Tailscale targets
├── doctor/
│   ├── report.go                        # EXTEND: additive omitempty Tailscale *TailscaleDiagnosticReport on doctor.Report
│   └── tailscale.go                     # NEW: offline/live Tailscale diagnostic evaluator (coexistence, proxy hijack, outbounds, Gate netcheck)
└── cli/
    ├── app.go                           # EXTEND: register gate and tailscale commands & help synopses
    ├── cmd_gate.go                      # NEW: hoopa gate open/list/status/extend/close/login/logout/logs
    ├── cmd_tailscale.go                 # NEW: hoopa tailscale show/mode/coexistence/userspace/outbound
    ├── cmd_pool.go                      # EXTEND: --tailscale / --clear-tailscale flags
    ├── cmd_route.go                     # EXTEND: --tailscale / --clear-tailscale flags on pinned routes
    ├── cmd_doctor.go                    # EXTEND: --tailscale flag & rendering
    ├── doctor_output.go                 # EXTEND: human rendering for optional TailscaleDiagnosticReport
    ├── cmd_events.go                    # EXTEND: allow --scope-kind gate
    └── cmd_daemon_client.go             # EXTEND: render optional tailscale summary on hoopa status when configured (preserve v0.2.2 output when absent)

scripts/check-test-evidence.py           # EXTEND: register Tier 1 TestV4* (including stub-binary TestV4GateIntegration*) and Tier 2 TestV4Tier2Mihomo*
.github/workflows/ci.yml                 # EXTEND: include TestV4* in Tier 1 regex
docs/ & README*.md                       # SYNC: update bilingual documentation alongside implementation
```

**Structure Decision**: Extends the existing single-binary private `internal/` Go package layout with one cohesive new domain package (`internal/tailscale/`) matching the roadmap's target blueprint (`internal/tailscale/`), preserving strict separation between desired-state config (`internal/store`, `internal/compiler`), daemon-owned runtime lifecycle (`internal/tailscale`, `internal/daemon`), diagnostics (`internal/doctor`), and CLI UX (`internal/cli`).

## Lock Ordering, Ownership & Delivery Sequence

1. **Lock Hierarchy**: `.daemon.lock` → `runtimeMu` → `.config.lock` → `probeBudgetMu`. `gateMu` is strictly independent of `runtimeMu`, `.config.lock`, and `probeBudgetMu`:
   - Gate handlers read desired `tailscale.yaml` / `routes.yaml` under a brief `.config.lock` (`LOCK_SH`), immediately release `.config.lock`, then acquire `gateMu` for subprocess I/O and `gate-state.json` persistence.
   - Gate event emission writes to SQLite strictly outside `gateMu` (or via a non-blocking handoff/brief SQLite commit after releasing subprocess waits) so slow webhook delivery never blocks `gate close`.
2. **Incremental Delivery Order**:
   - **Phase 1–2 (Setup & Foundation)**: `store` schemas (`tailscale.yaml`, `gate-state.json`), global secret redaction (`auth-key`, `tskey-*`), untrusted subscription `state-dir`/`*-dir` rejection (`internal/sub/parse.go`), error codes, and lossless SQLite `scope_kind='gate'` migration + `notify` Gate event routing.
   - **Phase 3 (US1 — Single-Identity Egress & Host Coexistence)**: `route`/`pool` Tailscale references, compiler coexistence rules (`custom`/`hybrid`/`subscription` prepend; `rule_mode: rules` after user `rules:` before `MATCH`) + `userspace` loopback `socks5` proxy emission + `policy test` + outage probe exemption + `hoopa tailscale` CLI + `pool`/`route` flags.
   - **Phase 4 (US2 — Time-Bounded Single-Node Multi-Port Gate)**: `internal/tailscale` runner, target/anti-loop validator, process/log-sink manager (`--state=mem:` + `logout` for `ephemeral`), `host` non-destructive serve + `userspace` isolated serve, `NeedsLogin` fail-fast cleanup on `open` vs interactive `login` cancellation, `apply` userspace reconciliation & active-Gate `mode`-switch rejection, automatic `RevokeRouteLeases` on route change/unpublish/breaker trip, TTL scheduler, graceful `daemon stop` teardown, crash recovery, `/v1/gate/*` API, and `hoopa gate` CLI.
   - **Phase 5 (US3 — Stabilization & Connectivity Diagnostics)**: `BuildTailscaleChildEnv` isolation + anti-loop `control_proxy`, `status --json`/`netcheck --format=json` diagnostics, ambient proxy/coexistence conflict detector, and `hoopa doctor --tailscale`.
   - **Phase 6 (US4 — Events & Notifications)**: Wire `gate_opened`/`gate_expiring`/`gate_closed`/`gate_expired`/`gate_cleanup_failed` into SQLite + `notify` dispatcher + `hoopa events --scope-kind gate`.
   - **Phase 7 (US5 — Optional Extra Mihomo-Native Outbounds)**: Compile `extra_mihomo_outbounds` (`type: tailscale`), `0700` `state-dir` outside `mihomo-home`, portless internal `ts://` DNS with overlap validation, `TmpDir` dry-run substitution, restart-forced `hotCompatible`, and `hoopa tailscale outbound` CLI.
   - **Phase 8 (Polish & Verification Gates)**: Tier 2 stub-binary integration tests, CI evidence registration, v1/v2/v3 regression audit, and bilingual docs sync.

## Complexity Tracking

No constitutional exception or waiver is requested. Adding `internal/tailscale/` isolates official `tailscaled`/`tailscale` subprocess orchestration cleanly from Mihomo's `internal/core/` without coupling business logic to UI or embedding forwarding cores.
