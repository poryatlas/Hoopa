# Implementation Plan: Hoopa Ring and Cross-Platform Support

**Branch** `chore/tsnet-bidirectional-spike` · **Feature** [006-hoopa-ring-cross-platform](spec.md) · **Date** 2026-12-31

**Input** [Feature requirements](spec.md#functional-requirements) at baseline `502eddfa2b11` · **Milestone** v1.0 (006 + release) under [Constitution 2.0.0](../../.specify/memory/constitution.md#development-workflow--quality-gates).

## Summary

Keep ordinary proxy use independent of Tailnet software. Hoopa continues to manage official Mihomo and existing external routes. Users who need private connectivity install a release-matched `hoopa-ring` on demand. One node per home serves authorized Peer TCP, temporary inbound TCP Gates and opt-in private Peer Relay. All three switches default off.

The compiler persists a rejecting Ring proxy. At activation the daemon binds it to a stable TLS-pinned bridge. The daemon can revoke streams, change grants or replace the plugin behind that bridge while unrelated Mihomo traffic continues. V2 activation requires verified cleanup of prior Hoopa-managed Serve exposures. Native Linux and macOS evidence and a separate live Tailnet trial govern release claims.

## Technical Context

- **Language/Version** — Go `1.27.4` in two independent modules with `GOWORK=off`, no workspace, cross-requirements, local replacements or shared vendor tree. Build releases with `CGO_ENABLED=0`. Native race jobs use a C compiler.
- **Primary Dependencies** — `github.com/poryatlas/hoopa` uses `-mod=vendor`, Go standard library, `go.yaml.in/yaml/v3`, `golang.org/x/sys/unix` and pure-Go `modernc.org/sqlite`. Its source, tests and artifacts must have zero `tailscale.com` dependencies. The separate `github.com/poryatlas/hoopa/plugins/hoopa-ring` uses `-mod=readonly`, a dedicated pre-warmed `GOMODCACHE` checked with `go mod verify` and official `tailscale.com@v1.106.8` including `tsnet` and `feature/relayserver` under the [release tags](research.md#r8-upstream-build-matrix). Official unmodified Mihomo `v1.19.36` runs independently on Linux and macOS.
- **Storage** — [Workspace files](contracts/config-schemas-v6.md#file-and-storage-layout) separate v2 Ring intent, v1 route policy, subscription caches, immutable snapshots, node identity and durable negative decisions. Temporary grants live in memory. Preserve historical Gate events read-only through [transactional SQLite schema 2 scope widening](data-model.md#72-telemetryschemamigration-sqlite-scope-migration) (bumping `TelemetrySchemaVersion` to `2` so older v0.x writers refuse upgraded databases).
- **Testing** — [Four independent tiers](research.md#r12-verification-tiers) cover offline fixtures and races, isolated official processes, native host behavior and explicitly authorized live Tailnet traffic. Record cross-builds as compile-only.
- **Target Platform** — Linux `amd64` and `arm64`, macOS `arm64` (Apple Silicon) and `amd64` (Intel). Foreground daemon on Darwin. LaunchAgents and native Windows are outside this release.
- **Project Type** — Single-binary Go CLI and user daemon with authenticated local HTTP Control API, optional companion executable and thin clients. Public contracts cover CLI, exit codes, JSON, configuration and Control API. IPC protocol 1 is private.
- **Performance Goals** — No plugin startup, memory or download for ordinary users (`0` `tailscale.com` packages in root closure; stripped binary delta `<= 10%`; 30-sample interleaved cold CLI p50 regression `<= 5 ms` or `<= 10%`; idle daemon RSS delta `<= 5%` or `<= 4 MiB`; `0` plugin process/RSS when `stopped`). Require zero core reloads, restarts and dropped unrelated streams on Ring transitions, zero unintended DNS or fallback hits, revocation/Gate teardown within `<= 2 s` of linearization/expiry and zero double-counted bytes.
- **Constraints** — Verify direct child and socket ownership before credentials. Use private UDS paths of at most 103 UTF-8 bytes, mutual hello within 5 s, bidirectional control request/response HMAC with monotonic sequences, renew every 5 s and expire liveness at 13 s + 2 s hard-exit watchdog (`<= 15 s` end-to-end exit per FR-003). Parent EOF denies immediately and exits within 2 s. Enforce earlier relative or UTC deadlines (with rolling 12 h slices rotated 15 m early for continuous root policy) and revoke on untrusted clocks. Require all three Relay shutdown proofs before suspend.
- **Scale/Scope** — One plugin, locked identity and `tsnet.Server` per home. Bound each instance to 256 streams, 16 concurrent dials and 5 s default dial timeout. Limit Gates to 64 presets with 2 h default TTL and 12 h total cap. Retain at most 128 transitions for each of 128 peers over 24 h. Exclude Exit Nodes, subnets, public egress, Funnel and HTTP Serve.

## Constitution Check

**Before Phase 0 — PASS for planning.** The v1.0 scope accepts every applicable principle and constraint below. The second column defines the required result before implementation can ship. The existing roadmap still describes Linux-first delivery. Phase 1 of implementation must reconcile the paired product documents with the revised constitution.

**After Phase 1 — PASS for design coverage.** The last column connects each requirement to the selected design, state, interface and runnable verification gate. Authoritative CI and release gates run through `scripts/offline-gate.sh` (Tier 1) and `scripts/check-test-evidence.py` (`--mode tier2 --os "$HOST_OS"`, `--mode tier2-ring`, `--mode tier3-linux`, `--mode tier3-darwin` in [quickstart.md](quickstart.md#installation-and-baseline)), enforcing `> 0` executed passes and `0` unexpected skips per required group (individual per-row `go test` commands are targeted local sub-checks covered inside those evidence-checked suites). The five costs in [Complexity Tracking](#complexity-tracking) require no waiver. An unmet safety condition blocks the affected capability. Missing evidence blocks promotion. All four implementation tiers remain **unverified** in this plan.

| Gate | Pre-Phase 0 acceptance criteria | Post-Phase 1 design & executable verification gate |
| --- | --- | --- |
| I. Official data plane and exclusive ownership | Keep domain logic private. Only the daemon publishes, rolls back, supervises children, allocates grants and writes live audit, usage and lockdown. Serialize offline desired edits, keep dry runs read-only, return 4 for offline live apply and let `env`/`run` read verified or external routes. Clients including future `hoopa.nvim` use CLI JSON or public API only. Keep pick/watch cancellable and notifications asynchronous. | [Boundary](research.md#r1-optional-companion-plugin) · [Ownership](data-model.md#31-ownership-and-canonical-policy) · [Public surface](contracts/cli-and-exit-codes-v6.md#command-tree) · Gate: `RING_GOMODCACHE=$RING_GOMODCACHE scripts/offline-gate.sh` (pass: exit 0, zero root Tailscale imports) |
| II. Logical routes and atomic rollback | Keep external, rule-routed and pinned semantics distinct. Block or explicitly reject empty pinned groups. Persist deterministic reject bytes. Validate with `mihomo -t`, verify controller and every listener before LKG, and reverify recovery or isolate. Revoke first, never restore grants or legacy DIRECT. Healthy repeat apply, selector changes and Ring switches leave unrelated traffic intact. | [Routing](research.md#r4-unified-commands-and-dynamic-routing) · [Publication](data-model.md#22-snapshot-and-activation) · [Ordering](contracts/config-schemas-v6.md#compiler-rule-ordering-and-reject-snapshot) · Gate: `go test -mod=vendor -race -run 'TestRingCompiler\|TestRingApply\|TestUS1RingReach' ./internal/compiler ./internal/daemon` (pass: 0 core reloads, 0 canary leaks, `<= 2 s` revocation closure) |
| III. Layering and reversible terminal state | Keep deterministic subscription namespaces, local policy, volatile cache, Ring intent, temporary leases and durable locks independent. Restore unset, empty and nonempty variables in the invoking shell only. Retain generic and user profiles without vendor-specific clients, credentials or duplicated port maps. | [Lifecycle](research.md#r7-lifecycle-and-sleep-safety) · [Precedence](data-model.md#34-lifecycle-precedence) · [Files](contracts/config-schemas-v6.md#file-and-storage-layout) · Gate: `go test -mod=vendor -race -count=1 -run 'TestRingPrecedence\|TestRingSchedule\|TestUS3EnvAndRun\|TestSession' ./internal/ring ./internal/cli ./internal/envfmt` (pass: `> 0` executed tests per group, exact env restoration including `TestUS3EnvAndRunNative`) |
| IV. Honest telemetry and alerts | Separate quota, refresh health, availability and Ring paths. Preserve last valid cache and age. Segment cumulative core counters at restart and gaps. Label shared-plan lower bounds, raw bytes, unknown multipliers and attribution. Separate ingress, client proof and invalid-port checks. Require timed, sourced, confidence-rated paths, authorized probes, debounced scoped alerts, redacted retry and one recovery. | [Evidence](research.md#r9-diagnostics-and-metering) · [Findings](data-model.md#65-root-cause-rules) · [Permissions](contracts/control-api-v6.md#diagnostic-permission-matrix) · Gate: `go test -mod=vendor -race -count=1 -run 'TestRingDoctor\|TestRingMigration\|TestRingEvents\|TestRingNotify' ./internal/doctor ./internal/meter ./internal/daemon ./internal/notify` (pass: `> 0` executed tests per group, 6 path states, 15 rules, ingress/client-path/invalid-port separation, 0 disallowed probes, 0 new `gate` writes, 0 double-counted bytes) |
| Loopback Control API | Accept only numeric loopback and valid bearer. Reject wildcard, non-loopback, wrong Host, missing or invalid token. Verify owner before HTTP or WebSocket secrets. | [Platform](research.md#r10-native-platform-boundaries) · [Handles](data-model.md#8-processidentity-and-platform-handles) · [Transport](contracts/control-api-v6.md#transport-and-envelope) · Gate: `go test -mod=vendor -race -count=1 -run 'TestControlAPIBindAndAuth\|TestUnitDaemonAuthAndStrictBodies' ./internal/daemon` (pass: `> 0` executed tests per group, `0.0.0.0`/`::`/bad-Host/bad-bearer/substituted-listener all rejected) |
| Private transport and lifetime | Require short private sockets, kernel UID and parent/child PID plus start identity, FD-only bootstrap, bidirectional request/response HMAC, increasing sequences, exclusive death pipe and bounded renewals (`<= 15 s` end-to-end exit). Reject replay, path substitution and TCP fallback. | [IPC](research.md#r2-stable-bridge-and-private-ipc) · [Deadlines](data-model.md#33-revocation-and-deadlines) · [Hello](contracts/plugin-ipc-v1.md#mutual-hello-and-authentication) · Gate: `go test -mod=vendor -race ./internal/ring/wire && (cd plugins/hoopa-ring && go test -mod=readonly -race ./internal/ipc) && go test -mod=vendor -race -run TestUS2RingSecurity ./internal/daemon` (pass: all 9 goldens, `<= 15 s` stalled-parent exit) |
| Switches and access | Default 000 exits. Require three-state Peer lists and exact netstack TCP only. Every Gate needs bounded TTL, source intersection, WhoIs and verified non-reserved loopback. Revoke active and pending work before granting. | [Capabilities](research.md#r5-capabilities-and-authorization) · [Transaction](data-model.md#32-authorization-transaction) · [Gate](contracts/plugin-ipc-v1.md#gate-admission) · Gate: `(cd plugins/hoopa-ring && go test -mod=readonly -race ./internal/peer ./internal/gate) && go test -mod=vendor -race -run 'TestUS2RingSecurity\|TestUS3RingGateRelay' ./internal/daemon` (pass: AST boundary clean, 0 host leaks, `<= 2 s` Gate teardown) |
| Relay, lockdown and sleep | Require explicit UDP port, fresh Grants, cleared cold preferences and pre-sleep proof of zero sessions, nil preference and released UDP. Persist lockdown and window suppression. Require fresh authorization after wake. | [Relay](research.md#r6-private-peer-relay) · [Receipt](data-model.md#5-ringrelaystatus) · [Guard](contracts/plugin-ipc-v1.md#three-way-relay-revocation-and-pre-sleep-guard) · Gate: `go test -mod=vendor -race -run 'TestUS3RingGateRelay\|TestSleepWakePreSleepBarrier' ./internal/daemon ./internal/platform` (pass: 3-way receipt verified or `relay_suspend_guard_unavailable` before UDP bind) |
| Paths, permissions and leakage | Resolve `--home` before `HOOPA_HOME` before XDG for all persistent paths. Use 0700/0600, allowing read-only 0500/0400 core staging. Never commit or package private inputs, credentials, databases, machine paths or prototypes. | [Paths](research.md#r2-stable-bridge-and-private-ipc) · [Identity](data-model.md#11-parsing-and-identity) · [Redaction](contracts/control-api-v6.md#redaction) · Gate: `go test -mod=vendor -race -count=1 -run 'TestUnitStore\|TestDarwinNative\|TestLinuxNative' ./internal/store ./internal/platform && git diff --check` (pass: `> 0` executed tests per group, 0700/0600 and path resolution verified, UDS `<= 103 B`, 0 leaked secrets) |
| Modules and storage | Check pinned Go and upstream versions, independent offline builds, pure-Go SQLite, zero root Tailscale dependencies and shared sanitized fixtures. Build plugin first and pin platform, version, protocol, tags and both archive and executable hashes in the trusted main catalog. | [Build](research.md#r8-upstream-build-matrix) · [Database](data-model.md#72-telemetryschemamigration-sqlite-scope-migration) · [Goldens](contracts/plugin-ipc-v1.md#golden-fixture-inventory) · Gate: `RING_GOMODCACHE=$RING_GOMODCACHE scripts/offline-gate.sh` and `scripts/bench-footprint.sh` (pass: exit 0, SC-001 size/p50/RSS within bounds) |
| Platform and contract stability | Verify all four targets natively. Preserve child exits and prior CLI, JSON, schema and API fixtures. Version the breaking v0.3 retirement, require verified Serve cleanup and reversible offline conversion. Windows is deferred. Any future port must repeat native process, ACL, IPC, stream, cancellation, exit, routing and Ring checks. | [Migration](research.md#r11-legacy-migration) · [Recovery](data-model.md#71-cleanup-and-conversion) · [Exit codes](contracts/cli-and-exit-codes-v6.md#exit-codes) · Gate: `go test -mod=vendor -race -run 'TestUS5CrossPlatform\|TestUS6Migration\|TestContractRegression' ./internal/daemon ./internal/cli ./internal/ring` (pass: native Linux/Darwin tests + migration interlock + retired exit 3 / HTTP 410) |
| Quality gates and milestone evidence | Retain v0.1 streaming, environment and rollback, v0.2 short-flow metering and outage controls, and v0.3 profiles, layered doctor and migration baselines. For v1.0 require both modules offline, isolated processes, four native results and authorized live evidence including three nodes. Record omissions as unverified. | [Tiers](research.md#r12-verification-tiers) · [Evidence](data-model.md#63-ringdiagnosticreport) · [Compatibility](contracts/config-schemas-v6.md#backward-compatibility) · Gate: `RING_GOMODCACHE=$RING_GOMODCACHE scripts/offline-gate.sh` (OS-aware Tier 1 via `--os $(go env GOHOSTOS)`) + exact full OS-aware Tier 2 (`--mode tier2 --os "$HOST_OS"`), Ring Tier 2 (`--mode tier2-ring`), and platform Tier 3 (`--mode tier3-linux` / `--mode tier3-darwin`) `go test -json` + `scripts/check-test-evidence.py --rc "$rc"` commands in [quickstart.md](quickstart.md#installation-and-baseline) and [Native host matrix](quickstart.md#native-host-matrix) + Tier 4 in [quickstart.md](quickstart.md#enrollment-and-path-evidence) (pass: all claimed tiers verified with `> 0` passes and `0` skips per applicable OS group, unexecuted tiers labeled unverified) |
| Trunk safety and governance | Use a topic branch or worktree, valid allowed author, Conventional Commits (≤100 characters, aim ≤72), hooks and CI. Sync English and Simplified Chinese `README`, `PRD`, `ROADMAP`, `CONTRIBUTING`, `LINUX-SSH`, `RECOVERY`, and `AGENTS.md` for release. Review exceptions at analysis and PR time. Amend governance only by reviewed, versioned PR with migration guidance. | [Release](research.md#r12-verification-tiers) · [Retirement](data-model.md#71-cleanup-and-conversion) · [Compatibility break](contracts/cli-and-exit-codes-v6.md#retired-commands) · Gate: `git status --short --branch && git diff --check && scripts/offline-gate.sh` (pass: topic branch, synced bilingual docs, clean CI) |

**Authoritative Offline Gate.** Run the single maintained script `scripts/offline-gate.sh` from the repository root after [dependency preparation](quickstart.md#offline-commands):

```bash
RING_GOMODCACHE=/abs/path/to/prepared-plugin-cache scripts/offline-gate.sh
```

`scripts/offline-gate.sh` enforces `GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off`, `go 1.27.4` in both modules, zero `go.work`, `gofmt`, root `go vet -mod=vendor`, root Tier 1 `-race` tests verified by `scripts/check-test-evidence.py`, plugin `go mod verify` + `tailscale.com@v1.106.8` check + `go vet` + `-race` (default and release omit tags), four-target `CGO_ENABLED=0` cross-builds (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`) with zero `tailscale.com` or `plugins/hoopa-ring` symbols in the root closure/binary, and clean `git diff --check`. See [quickstart.md](quickstart.md#offline-commands) for cache preparation and SC-001 footprint benchmarking (`scripts/bench-footprint.sh`).

## Project Structure

### Documentation (this feature)

```text
specs/006-hoopa-ring-cross-platform/
├── spec.md
├── checklists/requirements.md
├── research.md
├── plan.md
├── data-model.md
├── quickstart.md
└── contracts/
    ├── config-schemas-v6.md
    ├── cli-and-exit-codes-v6.md
    ├── control-api-v6.md
    └── plugin-ipc-v1.md
```

### Source Code (repository root)

Target layout through delivery Phase 5. Each module owns its tests. Only sanitized data crosses the module boundary.

```text
go.mod, go.sum, vendor/                 Main module and sole vendor tree
cmd/hoopa/                              CLI and daemon entry point
internal/
├── cli/                                Commands, JSON, help, exit mapping, cancellation
├── compiler/                           Protected rules, reject snapshots, dry-run
├── core/                               Official Mihomo validation, launch, ownership, LKG
├── daemon/                             Authenticated API, publication, audit, watch
├── deps/                               Trusted catalogs, staging, install and selection
├── doctor/                             Layered diagnosis and attribution
├── meter/                              SQLite scope widening, counters, mirrors
├── notify/                             Incident filters, redaction and replay
├── platform/                           Linux and Darwin filesystem, process, socket and sleep support
├── policy/                             Local dispatch and simulation
├── ring/                               Supervision, bridge, generations, schedules, leases, migration
│   └── wire/                           Daemon-side private IPC records and client
├── route/                              Logical targets, selectors and reservations
├── store/                              Config locks, schemas, snapshots and durable safety state
├── sub/                                Subscription isolation and cache preservation
└── tailscale/                          Linux transition only, retire all files in Phase 5
contracts/ring/v1/                      Shared private protocol goldens
testdata/                               Sanitized compatibility and migration fixtures
plugins/hoopa-ring/
├── go.mod, go.sum                      Independent pinned module
├── cmd/
│   ├── hoopa-ring/                     Managed direct-child entry point
│   └── hoopa-ring-lab-control/         Test-only local testcontrol/DERP/STUN helper (excluded from release archives)
└── internal/
    ├── backend/                        Single tsnet server, binding, identity and preferences
    ├── ipc/                            Child bootstrap, private UDS, proofs and renewal
    ├── outbound/                       Peer resolution, admission and stream registry
    ├── peer/netstack.go                Sole adapter for unstable outgoing dialer access
    ├── gate/                           TCP listener, WhoIs, source and target checks
    ├── relay/                          Official relayserver, session and revocation evidence
    └── observe/                        IPN watch, confined bus access, probes and path evidence
clients/                                Optional thin clients such as future hoopa.nvim
scripts/                                Evidence registry, isolated runners and packaging
.github/workflows/                      Offline, isolated, native and archive jobs
```

**Structure Decision** — Keep both sides' business logic private. The daemon publishes only after [Revoke → Prepare → Commit → Publish](data-model.md#32-authorization-transaction) completes. The plugin can independently narrow permissions. It cannot read desired YAML to grant access. Share protocol fixtures without importing either module into the other. After verified migration, remove `internal/tailscale/*`, its CLI orchestration, native outbounds, coexistence injection and Serve writers across packages. Retain narrowly scoped migration readers, retired-command errors and read-only historical telemetry.

## Implementation Phases Overview

These delivery phases follow Spec Kit design. Each exit condition applies before promotion to the corresponding supported capability.

1. **Governance, Go upgrade and dual-platform compilation (5–9 engineering days).** Review governance and bilingual product scope. Pin modules, isolate caches, split platform code and Linux-only tests. Build the main binary and plugin skeleton for all four targets, including zero-CGO Darwin, pass Linux regressions and reject unfinished capabilities explicitly.
2. **macOS core routing and official Mihomo (8–14 days).** Prove configuration FD, GeoData and TCP ownership on both Macs first. Validate foreground supervision, install, redacted logging, restart and LKG recovery. Exercise pinned refusal, selector continuity, bridge pin rejection and doctor. Keep Linux green.
3. **Ring plugin, routing, switches and scheduling (13–23 days).** Establish private lifecycle and identity, then bridge, netstack, Gate and Relay. Establish complete Relay activity samples before enabling idle suppression. Require eight vectors, adjacent precedence conflicts, parent loss, revoke races, no leakage, uninterrupted ordinary traffic and native sleep proof or explicit Relay refusal.
4. **Diagnostics, monitoring and alerts (9–15 days).** Integrate IPN observations, bounded histories, six path classes, L0–L6, 15 findings and CLI/API streams. Verify zero disallowed probes, retryable SQLite upgrade, preserved event relationships, redacted notifications and independent metering.
5. **Interlocked migration, retirement and release (8–15 days).** Verify transition receipts, offline conversion, interruption at every write boundary and rollback rejection first. After platform and migration gates pass, retire legacy orchestration. Sign off four platform packages, trusted assets, bilingual guidance and authorized Tailnet tests. Keep unverified targets or capabilities in preview.

## Complexity Tracking

| Complexity | Why needed and why the simpler option fails | Containment and proof |
| --- | --- | --- |
| Second Go module and paired release | Embedding tsnet adds dependencies for every user. Separate archives cost another build, catalog and coordinated upstream updates. | [Measurements](research.md#r1-optional-companion-plugin) · [One identity](data-model.md#11-parsing-and-identity) · [Module boundary](contracts/plugin-ipc-v1.md#scope-and-ownership) · [Closure checks](quickstart.md#offline-commands) |
| Unstable `s.Sys()` netstack and bus adapters | A warm-cache withdrawal reached a host canary through public dialing. Confine outbound callbacks to `peer/netstack.go` and Home DERP bus access to observation. Missing callbacks deny. Version changes repeat static, race, process and live checks. | [Counterexample](research.md#r3-netstack-only-peer-dialing) · [Observations](data-model.md#62-ringtimelineentry) · [Dial contract](contracts/plugin-ipc-v1.md#data-uds-tunnel-and-peertcpdialer) · [Canaries](quickstart.md#single-identity-routing) |
| Short private UDS, FD 3/4/5 and bidirectional HMAC | Socket permissions alone admit same-UID siblings. TCP adds a local service. Bind bootstrap, death detection and optional logs to separate descriptors, verify both processes and reject stale control or tunnel proofs. | [IPC](research.md#r2-stable-bridge-and-private-ipc) · [Lifetime](data-model.md#33-revocation-and-deadlines) · [Descriptors](contracts/plugin-ipc-v1.md#bootstrap-and-process-identity) · [Failure cases](quickstart.md#switches-and-parent-loss) |
| Opt-in Peer Relay UDP and three-way pre-sleep revocation | Official Relay forwards outside the TCP guard. A preference write or post-wake timer leaves the first packet unprotected. Require session, preference and OS evidence before suspend or refuse activation. | [Decision](research.md#r6-private-peer-relay) · [State](data-model.md#5-ringrelaystatus) · [Shutdown](contracts/plugin-ipc-v1.md#three-way-relay-revocation-and-pre-sleep-guard) · [Native proof](quickstart.md#sleep-and-wake) |
| Darwin platform layer and deferred same-PID Mihomo reload | Darwin lacks Linux pidfd, procfs and sealed memfd semantics. Verify kqueue, libproc and FD-relative publication separately. Use controlled restart with verified rollback for topology changes. Ring changes keep the core running. | [Decision](research.md#r10-native-platform-boundaries) · [Handles](data-model.md#8-processidentity-and-platform-handles) · [Runtime binding](contracts/config-schemas-v6.md#compiler-rule-ordering-and-reject-snapshot) · [Mac checks](quickstart.md#macos-hosts) |
