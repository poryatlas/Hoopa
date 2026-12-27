# Quickstart & Validation Guide: Unified Userspace & Host Tailscale (v0.3)

**Feature**: [spec.md](spec.md) · **Plan**: [plan.md](plan.md)

This guide defines the runnable verification scenarios across all three evidence tiers required by the Hoopa Constitution.

---

## Tier 1 — Offline Unit, Compiler, Schema & Contract Verification

Runs every package with the registered Tier 2 tests excluded. Use Linux with Go, a C compiler for `-race`, Bash, Zsh, Python 3, and the network-namespace setup required by `scripts/ci-go-test.sh`. Tier 1 can run without `mihomo`, `tailscale`, or `tailscaled` installed. Gate tests use fake Tailscale commands and a mock core that binds real loopback listeners and implements the controller operations Hoopa uses.

```bash
GOTOOLCHAIN=local GOPROXY=off gofmt -l cmd internal
GOTOOLCHAIN=local GOPROXY=off go vet -mod=vendor ./...
tier1_json=$(mktemp)
trap 'rm -f "$tier1_json"' EXIT
tier2_tests=$(python3 scripts/check-test-evidence.py --tier2-pattern)
rc=0
scripts/ci-go-test.sh -mod=vendor -p=1 -count=1 -race -timeout=20m -json ./... \
  -skip "$tier2_tests" >"$tier1_json" || rc=$?
python3 scripts/check-test-evidence.py --mode tier1 --rc "$rc" "$tier1_json"
```

### Tier 1 Evidence Groups

The [evidence registry](../../scripts/check-test-evidence.py) requires 164 Tier 1 groups, including the 88 V4 entries below. The checker also rejects any Tier 2 test that appears in the Tier 1 evidence.

The 13 SSH command checks cover private initialization and pending edits, redacted summaries, default-route request parity and rejection, offline completion, session resolution, and native Bash and Zsh completion and session switching. CI also installs Fish. When available, Fish and PowerShell run the corresponding native session scenarios, including a simulated failure during a profile switch. Fish also runs the native completion scenario.

| Package | Registered tests | Evidence |
| --- | --- | --- |
| `internal/cli` | `TestV4ApplyDryRun*`, `TestV4Doctor*`, `TestV4Gate*`, `TestV4RoutePool*`, `TestV4Tailscale*` | Dry-run output, diagnostic opt-in, authenticated Gate CLI and error envelopes, prospective route and pool edits, Tailscale commands |
| `internal/compiler` | `TestV4Compiler*`, `TestV4MihomoOutbound*` | Snapshot compatibility, coexistence precedence, userspace routing, preset references and native outbounds |
| `internal/core` | `TestV4MihomoOutbound*` | Native outbound validation, scratch state and scoped `SAFE_PATHS` |
| `internal/daemon` | `TestV4Events*`, `TestV4GateCredentials*`, `TestV4GateEventJournal*`, `TestV4GateRawHTTP*`, `TestV4GateWarning*` | Lifecycle events, redaction, durable event replay and renewal warnings |
| `internal/daemon` | `TestV4GateControlProxy*`, `TestV4GateExternalControlProxy*`, `TestV4GateIntegration*`, `TestV4GateOpen*`, `TestV4GateOutboundSummary*`, `TestV4GateRevokes*`, `TestV4GateStatus*` | Stubbed Gate lifecycle and admission, desired and live route eligibility, outbound evidence and revocation |
| `internal/daemon` | `TestV4GateExpiry*`, `TestV4GateLogin*`, `TestV4GateLogout*`, `TestV4GateProcess*`, `TestV4GateSharedExpiry*` | Independent deadlines, cancellation recovery, cleanup, daemon stop and signals, ownership repair and restart |
| `internal/daemon` | `TestV4Mihomo*`, `TestV4TailscaleNodeAttribution` | Native restart, rollback and stopped-core dry-run prediction with fixtures, local node attribution |
| `internal/doctor` | `TestV4Doctor*` | Sanitized diagnostics, host and offline evidence, verified local attribution |
| `internal/meter` | `TestV4Events*` | SQLite migration |
| `internal/notify` | `TestV4Events*` | Gate notification rules |
| `internal/store` | `TestV4Tailscale*` | Managed state permissions, schemas, references, redaction and Gate state |
| `internal/sub` | `TestV4Tailscale*` | Rejection of untrusted native Tailscale outbounds |
| `internal/tailscale` | `TestV4ControlProxy*`, `TestV4Diagnose*`, `TestV4Doctor*`, `TestV4Gate*`, `TestV4HostServe*`, `TestV4ManagedProcess*`, `TestV4SocksGuard*`, `TestV4TailscaleEnv*`, `TestV4UserspaceProcess*` | Control proxy and environment isolation, diagnostics, host Serve ownership, Gate operations, process identity and outbound fail-closed checks |

The registry also requires individual passes for the following regressions.

| Package | Registered tests |
| --- | --- |
| `internal/cli` | `TestV4GateCLIOwnershipRecovery`, `TestV4TailscaleCLIExternalControlProxyAliases` |
| `internal/doctor` | `TestV4DoctorOfflineManagedGateSocket` |
| `internal/daemon` | `TestV4GatePreBindRevocationWaitsForValidation`, `TestV4GateApplyFencesRemovedRouteWhileHostCleanupFails`, `TestV4GateExternalProxyFollowsPublishedManagedAlias`, `TestV4GateRevokesExternalAliasExposureBeforeProxyUse`, `TestV4GateGuardKeepsAppliedPreferencesDuringUnrelatedOpen` |
| `internal/daemon` | `TestV4GateProcessRejectedOwnershipRecoversAfterRepair`, `TestV4GateControlProxyRequiresPublishedMixedCandidates`, `TestV4GateRevokesLiveRoutesOnCoreOrBreakerLoss` |
| `internal/daemon` | `TestV4GateKnownOwnershipSurvivesRejectedFile`, `TestV4GateUnreadableOwnershipFencesApply`, `TestV4GateOpenValidatesBeforeReservedCleanup` |
| `internal/daemon` | `TestV4GateOnlyExpiryStopsOnServeFailure`, `TestV4GateExpiryDeadlineIncludesConcurrentClose`, `TestV4GatePersistentResetSurvivesEphemeralIdentity`, `TestV4GateTTLSchedulerDeliversExpiryAndOneWarningRecovery`, `TestV4GateExpiryReplaysAfterFailedBootOrInterruptedHandoff` |
| `internal/daemon` | `TestV4GateRouteCleanupRetryKeepsOriginalReason`, `TestV4GateExplicitLogoutReportsCleanupFailure`, `TestV4GateProcessCleanupFailuresAreReportedOnCloseAndExpiry`, `TestV4GateProcessDaemonStopReportsUserspaceCleanupFailures` |
| `internal/daemon` | Each `TestV4GateRound4/T101` through `TestV4GateRound4/T113` |
| `internal/daemon` | `TestV4GateIntegrationApplyRejectsControlProxyLoop` (T116) |
| `internal/daemon` | `TestV4GateRound5/T114`, `T115`, and `T117` through `T121` |
| `internal/daemon` | `TestV4GateApplyDetectsRouteDeletionBeforeWAL`, `TestV4GatePinnedRestartRequiresCommittedOutbound`, `TestV4GateVerifiesFiftyPublishedListeners` |

### Verified Offline Scenarios
1. **Zero-regression baseline**: Home without `tailscale.yaml` compiles identical snapshot digests, `/v1/status`, and `doctor` payloads as v0.2.2 (`TestContractRegression*`, `TestV2ContractRegression*`, `TestV3Contract*`).
2. **Schema & security red lines**:
   - Rejects inline `auth_key` / `auth-key`, symlink/world-readable `auth_key_file`, non-HTTPS `control_url`, overlapping `dns_domains`, `--funnel`, non-loopback targets, static files/dirs, `unix:` sockets, `daemon.listen`, `core.controller_listen`, `userspace.outbound.listen`, and anti-loop `control_proxy` violations.
   - Rejects `type: tailscale` and any `state-dir` / `*-dir` / `*-path` / `*-file` keys inside third-party subscriptions (`internal/sub/parse.go`).
   - Proves zero `auth-key` / `tskey-*` leakage across `store.Redact`, log sinks, CLI errors, events, and `--json` envelopes.
3. **Compiler & policy simulation**:
   - `mode: host` coexistence injects Tailnet `DIRECT` rules into `rule-routed` modes (prepended in `custom`/`hybrid`/`subscription`; placed after user-authored `rules:` and before terminal `MATCH` in `rule_mode: rules`), leaves `pinned` routes untouched (Fail-Closed), and verifies precedence with `hoopa policy test 100.64.0.5` and `hoopa policy test mybox.ts.net`.
   - `mode: userspace` (`outbound.enabled: true`) compiles `hoopa-ts-default` into pools and pinned routes and marks non-exit-node outbounds `public_probe_eligible: false`. Snapshots reject the userspace proxy by default. On activation, Mihomo uses a private TLS-pinned SOCKS5 bridge that only forwards while Hoopa owns the guard on `userspace.outbound.listen`.
   - `extra_mihomo_outbounds` compiles `type: tailscale` (`hoopa-ts-<name>`) with `0700` `state-dir` outside `mihomo-home`, scoped `SAFE_PATHS`, portless internal `dns:` (`ts://`), scratch `state-dir` substitution on dry-run, restart-forced activation (`hotCompatible == false`), and `extra_outbound_state_uninitialized` advisory in `doctor --tailscale` when `auth_key_file` is omitted and `state-dir` is empty.
4. **Diagnostics & SQLite migration**:
   - Bare `hoopa doctor --json` emits zero `tailscale` keys when `tailscale.yaml` is absent/disabled even if a host socket exists. `hoopa doctor --tailscale` parses sanitized status and netcheck fixtures (`direct`, `DERP(hkg)`, symmetric NAT, ambient `HTTP_PROXY` / `NO_PROXY` conflict, uninitialized extra outbound `state-dir`). For userspace `NeedsLogin` with an `AuthURL`, both forms of doctor report `userspace_not_authenticated` and omit `auth_url`.
   - Losslessly migrates a v0.2.2 `telemetry.db` fixture to support `scope_kind = 'gate'` and dispatches `gate_opened` / `gate_expiring` / `gate_closed` / `gate_expired` / `gate_cleanup_failed` to mocked notification channels.

---

## Tier 1 Fixtures and Tier 2 Mihomo — Isolated Local Integration Verification

Tier 1 integration uses temporary `--home` workspaces and fake `tailscaled` and `tailscale` executables. Tier 2 uses the pinned official Mihomo `v1.19.36` with the same Tailscale stubs for Gate tests. Install the release binary at `/bin/mihomo` to match [CI](../../.github/workflows/ci.yml) and run the earlier Tier 2 fixtures. When running only `TestV4Tier2Mihomo*`, the daemon fixtures resolve `HOOPA_MIHOMO_BIN`, `/bin/mihomo`, then `mihomo` on `PATH`.

```bash
# Stub-binary Gate integration and real daemon subprocess lifecycle
GOTOOLCHAIN=local GOPROXY=off scripts/ci-go-test.sh -mod=vendor -p=1 -count=1 -race ./internal/daemon \
  -run '^TestV4Gate(Integration|Process|ControlProxy|Revokes)'

# Full Tier 1 and Tier 2 evidence with official Mihomo
/bin/mihomo -v
full_json=$(mktemp)
trap 'rm -f "$full_json"' EXIT
rc=0
scripts/ci-go-test.sh -mod=vendor -p=1 -count=1 -race -timeout=20m -json ./... >"$full_json" || rc=$?
python3 scripts/check-test-evidence.py --mode full --rc "$rc" "$full_json"
```

### Tier 2 Evidence Groups

Full verification requires 186 evidence groups, including 22 Tier 2 groups. `TestV4Tier2Mihomo*` in `internal/daemon` and each of the seven entries below account for eight Tier 2 groups.

| Registered test | Evidence |
| --- | --- |
| `TestV4Tier2MihomoTailscaleValidation/userspace_socks5_and_coexistence_direct_rules` | `mihomo -t` accepts the staged rejecting userspace outbound and rule-routed DIRECT rules alongside a pinned route |
| `TestV4Tier2MihomoTailscaleValidation/native_outbounds_safe_paths_and_dns` | `mihomo -t` accepts native Tailscale outbounds with scoped `SAFE_PATHS` and portless `ts://` DNS |
| `TestV4Tier2MihomoGateOwnershipRepair` | A daemon restarted with rejected ownership can still apply and can close the original Gate after repair |
| `TestV4Tier2MihomoGateMixedControlProxy` | A verified mixed pool becomes eligible after publication and degrades on breaker or core ownership loss |
| `TestV4Tier2MihomoGateLiveRouteRevocation` | Core or breaker loss blocks new Gate exposure and revokes an existing mapping with the expected event |
| `TestV4Tier2MihomoOccupiedUserspaceOutbound` | The pinned default route fails closed with an occupied or lost guard port. The scheduler restores forwarding once the port is free. An unrelated route remains usable throughout. |
| `TestV4Tier2MihomoLogoutSuppressesPendingApply` | Explicit logout cancels the pending retry for an occupied guard port. Releasing the port leaves the pinned route closed until a new apply. |

The SSH command check `TestUS5DailyOperationsAndCancelableDelay/default_route_operations` uses official Mihomo with loopback proxy fixtures. It verifies default selection, filtering, single-node probes, dry runs, interactive selection and Fail-Closed handling for an empty group.

The other Tier 2 groups are `TestMihomoCompilerValidate*` in `internal/compiler`, `TestTier2ApplyDryRunMihomo*` in `internal/cli`, `TestUS4SubRefreshActiveStream` in `internal/sub`, and `TestUS1*`, `TestUS2*`, `TestUS5*`, `TestUS6CoreLifecycleAndReAdoption`, `TestV2US1MeteringMihomo*`, `TestV2US2QuotaLifecycle*`, `TestV2US3HealthAndOutageMihomo*`, `TestV2US5NotifyDelivery*`, `TestV3US2DoctorMihomo`, and `TestV3US1AgentMihomo` in `internal/daemon`. `TestV4MihomoOutbound*` stays in Tier 1 in `internal/compiler` and `internal/core`.

### Verified Isolated Scenarios
1. **Userspace Gate-only full lifecycle**:
   - Poison ambient env (`HTTP_PROXY=http://127.0.0.1:9999`, `ALL_PROXY=socks5://127.0.0.1:9999`), run `gate open` for HTTP (`--proto https --port 8443`) + published Hoopa route (`--route overseas-us`, auto `--proto tcp`).
   - Confirm stub `tailscaled` received zero ambient proxy vars, isolated `0700` `--statedir` and private `--socket`, `--no-logs-no-support`, and `--port=<udp_port>`.
   - Confirm `gate extend` updates `expires_at` and enforces `max_ttl`.
   - Confirm `gate open` when `NeedsLogin` (Gate-only, no `auth_key_file`) fails fast with `tailscale_auth_required`, registers no lease, and stops the newly launched unauthenticated `tailscaled` cleanly (no orphan); confirm `gate login` owns waiting and cancellation cleanup.
   - Advance/wait short TTL → confirm `gate_expiring` fires before expiry, `serve reset` + `down` (or `logout` for `ephemeral` launched with `--state=mem:`) + verified `pidfd` process stop execute within 2s of expiry, and `gate_expired` is recorded.
2. **Userspace shared node (`outbound.enabled: true`), `apply` reconciliation & `--route` revocation**:
   - Open Gate → confirm `hoopa apply` rejects switching `mode` away from `userspace` (`gate_conflict`) while leases remain active; confirm editing `userspace.network` flags + `hoopa apply` restarts `tailscaled` and reapplies active Gate mappings; confirm removing/changing port/tripping breaker on an exposed `--route` automatically revokes that Gate lease and records `gate_closed` (`route_unavailable` / `route_port_changed` / `circuit_breaker`).
   - Expire/close Gate while daemon stays up → confirm `serve reset` clears all inbound rules immediately while outbound `tailscaled` stays running.
   - Run `hoopa daemon stop` → confirm `serve reset` AND managed userspace `tailscaled` stops cleanly (only system `mode: host` persists).
3. **Explicit `control_proxy.mode: route`**:
   - Confirm stub `tailscaled` receives ONLY the resolved target route's `HTTP_PROXY`/`HTTPS_PROXY` + loopback `NO_PROXY`, and opening the same route via Gate is rejected (`gate_target_forbidden`).
4. **Host mode (`mode: host`) non-destructive coexistence**:
   - Point `gate.host_socket` to a stub host socket pre-populated with an existing non-Hoopa serve rule on `:443`.
   - Confirm `gate open --port 443` fails (`gate_conflict`); `gate open --port 8443` succeeds; `gate close` / expiry calls ONLY `serve --https=8443 off`, preserves `:443`, and never calls `serve reset`, `down`, `logout`, or signals the host PID.
   - Confirm missing operator permission returns `tailscale_operator_required` (exit `5`) with `sudo tailscale set --operator=$USER` remediation.
5. **Crash recovery & PID-reuse safety**:
   - Kill daemon with `SIGKILL` while Gate leases exist (one overdue, one unexpired); restart daemon → confirm verified `pidfd` check tears down expired lease, reconciles remaining lease, and never signals a recycled PID.
   - With both the mock core and official Mihomo, verify rejected ownership remains unknown across restart and apply, then repair the record and close the original mapping. Both cores also exercise the same mixed-pool admission and live revocation assertions.
6. **Official Mihomo `-t` validation**:
   - Dry-run with `mode: userspace`, a SOCKS5 outbound and explicit `coexistence.direct_tailnet_cidrs: true` and `coexistence.direct_ts_net_suffix: true`. Verify the staged rule-routed listener sends the Tailnet IPv4 and IPv6 CIDRs and `ts.net` suffix to `DIRECT`, with `MATCH,REJECT` as the fallback. The pinned listener uses only the SOCKS5 outbound. Validate the same staged configuration with `mihomo -t`.
   - Dry-run with `extra_mihomo_outbounds` (`type: tailscale` with scoped `SAFE_PATHS` and portless `ts://` DNS). Verify `mihomo -t` succeeds and leaves `<StateDir>/tailscale/egress/<name>` untouched.

---

## Tier 3 — Opt-In Live External Network Acceptance (Manual / Dogfooding)

Never executed by default CI; requires explicit human opt-in on a real Tailnet (and optionally Headscale):

1. **`mode: host` on a workstation with native `tailscaled`**:
   - Use an existing managed rule-routed route such as `overseas`. Initialize the shell environment with `eval "$(hoopa env init bash)"` in Bash, or use the equivalent for your shell.
   - Configure `sudo tailscale set --operator=$USER` and `hoopa tailscale mode set host`.
   - Run `hoopa apply` to publish the host coexistence rules to Mihomo. Use `hoopa policy test <Tailnet-IP-or-hostname> --route overseas` to confirm `DIRECT` in the configuration you just applied.
   - Run `hoopa-env on overseas` and use `curl` to confirm the live route reaches a Tailnet IP in `100.64.0.0/10` and a Tailnet hostname under `ts.net` directly.
   - Run `hoopa gate open demo --target http://127.0.0.1:3000 --port 8443 --ttl 10m` → verify reachability from another Tailnet device (phone/laptop) → verify unreachable immediately after `hoopa gate close demo` or 10m expiry while existing non-Hoopa host `serve` rules remain intact.
2. **`mode: userspace` on a non-root headless SSH host**:
   - Configure `mode: userspace` with `outbound.enabled: true`, complete single interactive `hoopa gate login` (or `auth_key_file`).
   - Confirm only **1** node appears in Tailscale Admin Console.
   - Access a remote Tailnet peer via a Hoopa `rule_mode: rules` route and via a `pinned` Exit Node route; simultaneously expose a local dev server via `hoopa gate open` and verify from another Tailnet device.
   - Run `hoopa gate status --netcheck` and `hoopa doctor --tailscale` in both `control_proxy.mode: direct` and `mode: route` to compare `direct` vs `DERP(region)` latency and verify stabilization.

---

## Acceptance Gates

- **Static verification**. Require empty `gofmt -l cmd internal` and `git diff --check` output, passing vendored `go vet`, a vendored `CGO_ENABLED=0` build, and the CI Markdown link, anchor, and secret checks.
- **CI evidence registration**. The [CI workflow](../../.github/workflows/ci.yml) runs the offline suite in its own job and provisions checksum-verified Mihomo `v1.19.36` only for the full-suite job. Require 164 of 164 Tier 1 groups and 186 of 186 full-suite groups with zero test failures or skips. Record Tier 3 separately when it is executed.
- **Documentation Sync**: Before release, update paired English/Simplified Chinese entry-point docs (`README.md`, `README.zh-CN.md`, `docs/PRD.md`, `docs/PRD.zh-CN.md`, `docs/ROADMAP.md`, `docs/ROADMAP.zh-CN.md`) and verify all Markdown links via the CI anchor check.
