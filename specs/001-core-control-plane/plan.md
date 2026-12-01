# Implementation Plan: Core Control Plane & Daily Terminal Proxy Workflow (v0.1)

**Branch**: `feat/v0.1-core-control-plane` | **Date**: 2026-12-01 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/001-core-control-plane/spec.md`

## Summary

Deliver Hoopa `v0.1` as a single self-contained Go binary (`github.com/poryatlas/hoopa`) for Linux SSH workstations providing a strict-boundary CLI, a user-level daemon with an authenticated loopback HTTP Control API (`/v1/*`, 18 endpoints, 2-phase 1:1 `<config>`↔`<state>` binding, and single atomic `runtime/daemon.json` discovery+token), and decoupled lifecycle management of an external, unmodified official Mihomo binary (`v1.19.9+`). Mihomo is launched via a zero-TOCTOU FD-pinned `SYS_EXECVEAT` handover (`hoopa _core-launch` passing `ExtraFiles = [3=homeDirFD, 4=cfgFD, 5=binFD, 6=goPipe, 7=errPipe]` with `0500` read-only `-d /proc/self/fd/3`, `0400` verified GeoData, clean allowlisted child env, and OS-thread privilege dropping) paired with a detached dir-FD-confined pre-disk redacting log sink (`hoopa _log-sink`). A deterministic 4-layer compiler (`hoopa-compiler/v1`) isolates multi-subscription namespaces, enforces proxy structure-key and outbound-type/file-path safety, preserves local split-tunnel policy (`geoip`/`geosite` + positive-only GFWList), compiles `rule-routed` and Fail-Closed `pinned` exits (`empty_rejected` group omission), validates candidates offline before activation, and publishes atomically via a single `state/state.json` commit point with Universal WAL-First (`apply-tx.json`), verified `/proc` endpoint checks, automatic LKG rollback (including controlled new-PID fallback on Mihomo v1.19.9 existing-route port migration), and offline-capable `env` (`bash`/`zsh`/`fish`/`PowerShell` 3-state restoration) + direct `run`.

## Technical Context

**Language/Version**: Go `1.24` minimum in `go.mod` (`github.com/poryatlas/hoopa`, verified on `go1.27.4 linux/amd64`)

**Primary Dependencies**: Go standard library (`flag.FlagSet`, `net/http`, `encoding/json`, `os/exec`, `net/netip`, `context`, `crypto/rand`, `crypto/subtle`, `crypto/sha256`), `go.yaml.in/yaml/v3` (strict YAML AST validation + deterministic encoding), `golang.org/x/sys` (`golang.org/x/sys/unix` for `Flock`, `PidfdOpen`, `PidfdSendSignal`, `Poll`, `Openat2`, `Openat`, `Renameat`, `Unlinkat`, `Syscall6(SYS_EXECVEAT, ...)`, `Exec`, `Umask`, `Prctl`, `Capget`, `Capset`). Vendored under `vendor/` once real imports land (`T010`), verified from empty `GOMODCACHE` with `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 ./...`. Zero CGO (`CGO_ENABLED=0`); `modernc.org/sqlite` deferred to `v0.2`.

**Storage**: Single atomic runtime pointer (`state/state.json` with `config_dir`, monotonic `generation`, `committed_tx_id`), 2-phase `<config>/.state-owner.json` (`pending`→`committed`), standard POSIX atomic dir-FD-confined `temp + fsync + unix.Renameat + unix.Fsync(dir)` files (see explicit `v0.1` Fault-Model Non-Goals in [data-model.md](data-model.md) §1.1), content-addressed subscription/GFWList caches synchronized via `LOCK_SH`/`LOCK_EX` on `.config.lock` (with read-only `.config-tx.json` overlay and `LOCK_EX` `desiredInputsSHA256` freshness check), immutable snapshot bundles (`state/snapshots/<snapshot-id>/`) and pinned GeoData blobs (`state/geodata-blobs/<sha256>`), `0500`/`0400` read-only live `<state>/mihomo-home`, single `runtime/daemon.json`, process-lifetime `<state>/probe-window.json`, PID-bound `<state>/selector-taint.json`, and bounded pre-disk redacted logs (`<= 10 MiB` + `.1` via detached `_log-sink`, `.log-sink.lock` + `.log-sink-state.json`) under `--home` > `HOOPA_HOME` > strictly pairwise-disjoint Linux XDG subtrees (`0700`/`0600` writable, `0500`/`0400` read-only Mihomo working dirs, `mode & 0077 == 0` globally).

**Testing**: Go `testing` package (`fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out"` as its own dedicated CI step in `.github/workflows/ci.yml` and `&&`-chained locally per [quickstart.md](quickstart.md) §1, `go vet -mod=vendor ./...`, `go test -mod=vendor -count=1 -race -json ./...` verifying non-zero passing hits and `0` unexpected skips separately for every mutually exclusive Tier 1 vs Tier 2 group offline with sanitized fixtures under `testdata/fixtures/v1/`), isolated local official `/bin/mihomo` loopback tests (reporting exact `mihomo -v`), self-building `TestRunStartupLatencySC005`, and native Linux `bash`/`zsh` (plus conditional `fish`/`pwsh`) shell tests.

**Target Platform**: Linux SSH (`linux/amd64`, Tier-1 for `v0.1`–`v0.3`); shell script generation covers `bash`, `zsh`, `fish`, and `PowerShell` (`v1.0` adds native macOS/Windows parity).

**Project Type**: Single-binary CLI + user-level local control daemon + authenticated local HTTP Control API (`/v1/*`).

**Performance Goals**: `hoopa run <route> -- /bin/true` overhead `p50 <= 15ms` across 100 samples in `TestRunStartupLatencySC005` (enforced by default on `linux/amd64` and `HOOPA_ENFORCE_LATENCY=1`; report-only on `HOOPA_ENFORCE_LATENCY=0`); Ctrl-C cancellation of slow latency probes `< 1s` (SC-007); routine node switches and subscription cache refreshes incur `0` core reloads and `0` sibling disconnects (SC-001).

**Constraints**: Offline-first deterministic builds (`GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa`); strictly unmodified external official Mihomo binary; loopback-only (`127.0.0.1`/`::1`, ports `1..65535`) peer-verified authenticated Control API; `0` files written outside redirected `--home`/`HOOPA_HOME`; zero secret leakage across errors, logs, API responses, or Git history.

**Scale/Scope**: `v0.1` Core Control Plane & Daily Terminal Workflow (US1–US6, FR-001–FR-022, SC-001–SC-009). Explicitly excludes `v0.2` (SQLite metering, quota, outage alerts, webhooks), `v0.3` (`hoopa-ring.nvim`, agent adapters, layered `doctor`, `diff`), and `v1.0` (native macOS/Windows parity, guardrails, migration tooling).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

**Target Roadmap Milestone**: `v0.1` — Core Control Plane & Daily Terminal Workflow (Linux SSH Tier-1)

| Constitution Gate | Scope (`v0.1`?) | Verification Command & Core Pass Criteria | Authoritative Design / Contract Link | Status |
| --- | --- | --- | --- | --- |
| **I. Official unmodified Mihomo & single Go binary (`internal/`, no `pkg/`)** | Applicable | `test ! -d pkg && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/core/... ./internal/daemon -run TestUS1` — external `/bin/mihomo` opened via standard `unix.Open` + FD-pinned `SYS_EXECVEAT` `_core-launch` (`0500` `-d /proc/self/fd/3`, clean child env), zero embedded/forked core, zero `pkg/`. | [research.md](research.md) (D1, D2, D6), [plan.md §Project Structure](#project-structure) | PASS |
| **I. Strict writer boundary (offline config edits, read-only dry-run, daemon-only `apply`, offline `env`/`run`)** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/store/... ./internal/route/... ./internal/cli/... -run 'TestUnitStore\|TestUnitRoute\|TestUS3EnvAndRun\|TestUnitApplyDryRun\|TestTier2ApplyDryRunMihomo'` — `.config.lock` (`LOCK_SH`/`LOCK_EX` + `.config-tx.json` overlay), reverse `(R1) apply-tx → (R2) state` name reservation, `0`-mutation dry-run, offline live `apply` exit `4`, 2-phase 1:1 `<config>`↔`<state>` binding, and 3-attempt seqlock offline `env`/`run`. | [data-model.md](data-model.md) (§1, §2.2), [contracts/cli-and-exit-codes.md](contracts/cli-and-exit-codes.md) (§2–§3) | PASS |
| **I. Thin frontends, `--json`, non-blocking `pick`/`watch`, cancelable probes** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/cli/... ./internal/daemon -run 'TestUnitOps\|TestUS5'` — `--json`/NDJSON envelopes, idle-epoch consistent `groups`/`nodes` (`409`) and `routes`/`status` (`200` `live_node: null` when dirty/in-flight), PID-bound `selector-taint.json`, non-fullscreen `pick`/`watch`, 4-connection `GET`/`DELETE /v1/connections` attribution, `delay` caps (`16` req / `1024` nodes / `<= 64` process-lifetime `probe-window.json` + `budgetDirtySeq`), `200` per-node/all-node timeout vs `504` `delayRequestDeadline` vs `< 1s` Ctrl-C exit `130`. | [contracts/control-api-v1.md](contracts/control-api-v1.md) (§2, §3.3–§3.5), [contracts/cli-and-exit-codes.md](contracts/cli-and-exit-codes.md) (§1, §3) | PASS |
| **I. `hoopa-ring.nvim`, persistent metering, async alerts & idle-agent guard** | Deferred (`v0.2`/`v0.3`/`v1.0`) | N/A in `v0.1` — `v0.1` establishes the `/v1/*` API & `--json` contract that later milestones build upon. | [contracts/control-api-v1.md](contracts/control-api-v1.md), `docs/ROADMAP.md` | N/A (Deferred per Roadmap) |
| **II. Three route types (`external`, `rule-routed`, `pinned`) & Fail-Closed empty groups (`block` / `reject`)** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/cli -run TestUS3EnvAndRun && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/compiler -run 'TestUnitCompiler\|TestMihomoCompilerValidate' && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/sub -run 'TestUnitSub\|TestUS4SubRefreshActiveStream' && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon -run TestUS1` — ASCII-only proxy key canonicalization + outbound/file-path/WireGuard/`dialer-proxy` safety, `external` reachability, `rule-routed` whitelist > blacklist + `geoip`/`geosite`, strict `pinned` (`udp: false`), Fail-Closed `block` (exit `3`) & `reject` (omitted empty `proxy-groups`, `0` leaks). | [research.md](research.md) (D1), [contracts/config-schemas-v1.md](contracts/config-schemas-v1.md) (§2–§4) | PASS |
| **II. Deterministic compilation, idempotent `apply`, verified port ownership & automatic rollback** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/compiler ./internal/cli -run 'TestUnitCompiler\|TestMihomoCompilerValidate\|TestUnitApplyDryRun\|TestTier2ApplyDryRunMihomo' && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon -run 'TestUS1\|TestUS2\|TestUS6CoreLifecycleAndReAdoption'` — canonical §6 SHA-256 vector (`baf4e553bf6a0031`), 4-layer zero-network GeoData validation, Universal WAL-First (`(W1)→(W2)→(W3)`), `LOCK_EX` `desiredInputsSHA256` freshness re-check, 4-condition same-PID rule + ONE controlled new-PID LKG recovery fallback on existing-route port migration (`listener/listener.go#L595-L618`), merged Step 5b+5c startup re-adoption & Step 5c failure rollback/isolation, LKG `sha256sums` verification, GeoData-aware `isolated` vs `stopped`, two-point `identity_unverified`, and `committed_tx_id` crash recovery (within §1.1 Non-Goals). | [research.md](research.md) (D1, D2), [data-model.md](data-model.md) (§1, §1.1, §2.5, §3.1–§3.2), [contracts/control-api-v1.md](contracts/control-api-v1.md) (§3.2) | PASS |
| **II. Zero-interruption single-route node switching & subscription cache refresh** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon -run TestUS1StreamUninterruptedOnRouteASwitch && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/sub -run TestUS4SubRefreshActiveStream` — Route A `select` or `sub update` + `apply --dry-run` during active Route B stream causes `0` disconnects, `0` reconnects, and `0` core reloads (SC-001). | [research.md](research.md) (D3), [contracts/control-api-v1.md](contracts/control-api-v1.md) (§3.3), [quickstart.md](quickstart.md) (Scenario C) | PASS |
| **III. Non-destructive layering, per-subscription namespaces, 3-state `env off` restoration, no agent credentials** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/policy/... ./internal/sub/... ./internal/envfmt/... ./internal/cli -run 'TestUS3EnvAndRun\|TestUnitSub\|TestUnitPolicy'` — `<sub-name>::<raw-name>` namespaces, local policy survival, 3-state `env off` across `bash`/`zsh -f -u`/`fish`/`pwsh` (subshell isolation, absolute `--home`/`HOOPA_HOME` pinning, PowerShell `<7.5` pre-mutation abort), zero agent credential storage. | [data-model.md](data-model.md) (§2.3, §2.4, §2.8), [contracts/cli-and-exit-codes.md](contracts/cli-and-exit-codes.md) (§4–§5) | PASS |
| **IV. Separated refresh health vs. cached availability & explicit outbound fetch path** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/sub/... ./internal/policy/... ./internal/core -run 'TestUnitSub\|TestUnitPolicy\|TestUnitGeodata'` — failed refresh preserves valid cache + snapshot age, positive-only GFWList, config-scoped caches, explicit `direct` / `--route` fetch ignoring ambient proxy env vars (`0` silent fallback). | [research.md](research.md) (D4, D5), [data-model.md](data-model.md) (§2.3), [contracts/config-schemas-v1.md](contracts/config-schemas-v1.md) (§3–§4) | PASS |
| **IV. Cumulative SQLite metering, quota estimation, outage alerts, layered `doctor` & `diff`** | Deferred (`v0.2`/`v0.3`) | N/A in `v0.1` — milestone-scoped to `v0.2` / `v0.3` per `docs/ROADMAP.md`. | `docs/ROADMAP.md`, [spec.md](spec.md) (Assumptions) | N/A (Deferred per Roadmap) |
| **§2 Loopback-only authenticated Control API** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon -run TestUnitControlAPISecurity` — bind rejection (`0.0.0.0`, `::`, `127.0.0.2`, port `0`), peer-verified `daemon.json`, `<= 1 MiB` body cap, HTTP `401` across all 18 `/v1/*` endpoints. | [contracts/control-api-v1.md](contracts/control-api-v1.md) (§1, §3), [research.md](research.md) (D4, D5) | PASS |
| **§2 `--home` > `HOOPA_HOME` redirection, `0700`/`0600` (`0500`/`0400` read-only `-d`), zero secret leakage** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/store/... ./internal/core/... ./internal/cli/... ./internal/daemon -run 'TestUnitStore\|TestUnitGeodata\|TestUS3EnvAndRun\|TestUnitHomeRedirectionAndPermissions\|TestUS6CoreLifecycleAndReAdoption'` — Go 1.24 dir-FD containment, pairwise-disjoint XDG, `0` external writes, `LockOSThread` + `PR_SET_NO_NEW_PRIVS` + `CAP_DAC_OVERRIDE == 0` (`0` `cache.db`), `hoopa run` `origUmask` restore, `0` zombie children, bounded redacted `_log-sink`, and zero secret leakage. | [data-model.md](data-model.md) (§1), [contracts/config-schemas-v1.md](contracts/config-schemas-v1.md) (§1–§3) | PASS |
| **§2 Module stack (`github.com/poryatlas/hoopa`), `run` exit-code passthrough & v1 contract goldens** | Applicable | `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/cli/... ./internal/platform/... -run 'TestUS3EnvAndRun\|TestContractRegression\|TestRunStartupLatencySC005'` — verbatim child exit codes (`0`, `42`, `126`, `127`), `TestRunStartupLatencySC005` (`100` samples, `p50 <= 15ms`), and `testdata/fixtures/v1/golden/` covering all schemas & API payloads (incl. `reloads: 2, starts: 0` / `reloads: 2, starts: 1` / `starts: 2, reloads: 0` receipts). | [research.md](research.md) (D6), [contracts/cli-and-exit-codes.md](contracts/cli-and-exit-codes.md) (§2), [contracts/config-schemas-v1.md](contracts/config-schemas-v1.md) | PASS |
| **§3 Offline-first checks, three-tier evidence reporting & trunk-safe hygiene** | Applicable | Dedicated CI step `fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out"` (`&&`-chained locally per [quickstart.md](quickstart.md) §1), `go vet -mod=vendor ./...`, `CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa`, `go test -mod=vendor -count=1 -race -json ./...` (asserting non-zero hits & `0` unexpected skips independently for 13 Tier 1 + 7 Tier 2 groups; Tier 1 standalone `-run` command in [quickstart.md](quickstart.md) §4 runs with zero Mihomo binary), `.githooks/pre-commit`, bilingual README sync, and Tier 1/2/3 evidence report. | [quickstart.md](quickstart.md) (§1, §4), [research.md](research.md) (D6) | PASS |

**Gate Result**: **PASS** — Zero unjustified violations (`0` `ERROR`s). All deferred capabilities are explicitly milestone-scoped to `v0.2` / `v0.3` / `v1.0` per `docs/ROADMAP.md`.

## Project Structure

### Documentation (this feature)

```text
specs/001-core-control-plane/
├── plan.md                             # This implementation plan
├── research.md                         # Phase 0 empirical Mihomo v1.19.9, Linux SYS_EXECVEAT & zsh findings & decisions
├── data-model.md                       # Storage layout, v0.1 Non-Goals, entities (13/162), locking, and state machines
├── quickstart.md                       # End-to-end offline/local verification guide (US1-US6)
├── contracts/
│   ├── cli-and-exit-codes.md           # CLI tree, stable exit codes, --json, env & run contract
│   ├── config-schemas-v1.md            # v1 YAML/JSON schemas, GFWList grammar, canonical SHA-256 vector & narrowed override.yaml allowlist
│   └── control-api-v1.md               # Loopback Bearer-authenticated HTTP /v1/* API contract (18 endpoints)
├── checklists/
│   └── requirements.md                 # Specification quality checklist (16/16 passing)
└── tasks.md                            # Phase 2 output ($speckit-tasks)
```

### Source Code (repository root)

```text
cmd/
└── hoopa/
    └── main.go                         # Thin binary entrypoint dispatching CLI, daemon, hidden _core-launch, and hidden _log-sink

internal/
├── cli/                                # flag.FlagSet subcommand router, --json/NDJSON output, pick, watch, run, pidfd daemon stop waiter, config_dir-checked peer-verified RPC client
├── daemon/                             # Loopback-only HTTP /v1/* server, config_dir-bound daemon.json auth, shutdownCoord, process-lifetime probe-window budget + delayRequestDeadline, PID-bound selector-taint.json, Universal WAL-First apply/rollback & committed_tx_id crash recovery
├── compiler/                           # 4-layer deterministic compiler (hoopa-compiler/v1, empty_rejected group omission), dry-run, semantic & 4-layer offline GeoData pre-checks, narrowed override allowlist
├── core/                               # Shared allowlisted BuildMihomoChildEnv, official Mihomo runner (external binary open + unified FD-pinned 0500 read-only -d /proc/self/fd/3 & -f /proc/self/fd/4 via SYS_EXECVEAT _core-launch + single-owner direct-child Wait() reaper), detached dir-FD-confined _log-sink (.log-sink.lock + .log-sink-state.json + bounded waitLogSinkDrained), pidfd identity & accept-aware TCP 4-tuple REST client (string/numeric inboundPort), log tailer, geodata manager
├── route/                              # Logical Route domain model (external / rule-routed / pinned), global uniqueness (reverse-order apply-tx → state check), 3-attempt seqlock offline resolver + local /proc + durable apply-tx guard, explicit-path HTTP transport
├── policy/                             # Local whitelist/blacklist (incl. geoip/geosite) / positive-only GFWList parser & narrowed override.yaml AST validator
├── sub/                                # Multi-subscription source/cache models, ASCII-only + lowercase key canonicalizer + protocol-aware outbound-type sanitizer, content-addressed cache & explicit-path fetcher
├── envfmt/                             # bash/zsh/fish/pwsh 3-state init script generator (pinning --home or HOOPA_HOME + subshell owner check) & copyable env show target templates
├── store/                              # Path resolver (--home > HOOPA_HOME > pairwise-disjoint XDG + Go 1.24 openat2/O_NOFOLLOW/Renameat root containment), 0700/0600 writable & 0500/0400 read-only modes + umask(0077), LOCK_SH/LOCK_EX O_CLOEXEC flock + read-only .config-tx.json overlay, atomic fsync+renameat IO, shared redact.go, single state.json, staged snapshot & geodata-blob store
└── platform/                           # Linux pidfd (open/signal/poll), ExecveatFD (Syscall6 SYS_EXECVEAT AT_EMPTY_PATH), DropCapabilitiesAndLockNoNewPrivs (after runtime.LockOSThread()), /proc/<pid>/{stat,exe,fd,net} inspection & accept-aware TCP 4-tuple peer verifier, explicit PATH 126/127 unix.Exec restoring caller umask, signal handling

testdata/
└── fixtures/
    └── v1/                             # Sanitized deterministic subscriptions (incl. ssh-file-path & wireguard-inline), subscription source manifests, GFWList sample, policies, overrides, golden compiled YAML & v1 contract JSON fixtures

go.mod                                  # module github.com/poryatlas/hoopa (go 1.24+)
go.sum
vendor/                                 # Vetted offline Go dependency baseline (populated in T010 once real imports exist)
```

**Structure Decision**: Single-binary Go module layout matching `docs/PRD.md §5` and Constitution Principle I: thin entrypoint under `cmd/hoopa/`, all domain logic private under `internal/` (no top-level `pkg/`), and sanitized deterministic fixtures under `testdata/fixtures/v1/`. Future-milestone packages (`internal/meter`, `internal/doctor`, `internal/notify`, `internal/guard`, `clients/nvim/`) are omitted until `v0.2` / `v0.3` / `v1.0`.

## Complexity Tracking

No Constitution Check violations exist for `v0.1`; no complexity waivers are required.
