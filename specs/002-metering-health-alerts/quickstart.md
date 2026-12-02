# Quickstart & Validation Guide: Hoopa v0.2

**Feature**: `002-metering-health-alerts` | **Prerequisite**: `v0.1` green baseline + official `/bin/mihomo` (`v1.19.9+`) for Tier 2 tests

All default verification commands below run **100% offline** using isolated temporary `--home` directories, dynamically allocated loopback ports, local mock HTTP/webhook servers, and local `/bin/mihomo`. No real subscription URLs, real DingTalk/Feishu tokens, or live external internet access are required.

---

## 1. Full Offline Quality Gates (Standalone Tier 1 + Local Mihomo Tier 2)

### 1A. Standalone Offline Build (Empty `GOMODCACHE`) & Tier 1 Suite (Zero `/bin/mihomo` Required)
```bash
# Formatting, static analysis, empty-GOMODCACHE zero-CGO offline build (never deleting ./bin),
# and standalone Tier 1 unit/contract suite verified by scripts/check-test-evidence.py
tmp_bin=$(mktemp)
empty_cache=$(mktemp -d)
json_out=$(mktemp)
trap 'rm -f "$tmp_bin" "$json_out"; rm -rf "$empty_cache"' EXIT
fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out" \
  && GOTOOLCHAIN=local GOPROXY=off go vet -mod=vendor ./... \
  && GOTOOLCHAIN=local GOPROXY=off GOMODCACHE="$empty_cache" CGO_ENABLED=0 go build -mod=vendor -o "$tmp_bin" ./cmd/hoopa \
  && {
       set +e
       GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./... \
         -run '^(TestUnitStore|TestUnitRoute|TestUS3EnvAndRun|TestUnitCompiler|TestUnitApplyDryRun|TestUnitSub|TestUnitPolicy|TestUnitOps|TestUnitControlAPISecurity$|TestUnitHomeRedirectionAndPermissions$|TestUnitGeodata|TestContractRegression|TestRunStartupLatencySC005$|TestV2UnitStore|TestV2UnitCoreWS|TestV2UnitPlatformProc|TestV2UnitSub|TestV2UnitMeter|TestV2UnitHealth|TestV2UnitNotify|TestV2ContractRegression)' >"$json_out"
       rc=$?
       set -e
       python3 scripts/check-test-evidence.py --mode tier1 --rc "$rc" "$json_out"
     }
```

### 1B. Full Offline Tier 1 + Local `/bin/mihomo` Tier 2 Verification Suite
```bash
# Separate race test run (race detector requires CGO on Linux) covering ALL v0.1 + v0.2 Tier 1 & Tier 2 groups
json_out=$(mktemp)
trap 'rm -f "$json_out"' EXIT
/bin/mihomo -v \
  && {
       set +e
       GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./... >"$json_out"
       rc=$?
       set -e
       python3 scripts/check-test-evidence.py --mode full --rc "$rc" "$json_out"
     }
```

- **Strictly non-overlapping Tier 1 groups (zero Mihomo binary required)**: all 13 `v0.1` CI Tier 1 selectors plus 8 new `v0.2` Tier 1 groups (`TestV2UnitStore*`, `TestV2UnitCoreWS*`, `TestV2UnitPlatformProc*`, `TestV2UnitSub*`, `TestV2UnitMeter*`, `TestV2UnitHealth*`, `TestV2UnitNotify*`, `TestV2ContractRegression*`). Both §1A and `.github/workflows/ci.yml` invoke shared `scripts/check-test-evidence.py`, which preserves the `go test` exit status, requires a top-level `pass` for every expected `(Package, group)` pair (specifically asserting `TestContractRegression*` and `TestV2ContractRegression*` pass in **both** `internal/daemon` and `internal/cli`, plus `internal/compiler`, `TestUnitControlAPISecurity`, and `TestRunStartupLatencySC005`), and rejects any unexpected skips.
- **Tier 2 groups (isolated local `/bin/mihomo`)**: all 7 `v0.1` Tier 2 groups plus new `v0.2` Tier 2 groups (`TestV2US1MeteringMihomo*`, `TestV2US2QuotaLifecycle*`, `TestV2US3HealthAndOutageMihomo*`, `TestV2US5NotifyDelivery*`).
- **Tier 3 (live external network / real DingTalk or Feishu webhook)**: disabled by default (`HOOPA_LIVE_TESTS=1`); report as unverified unless explicitly executed.

---

## 2. End-to-End Verification Scenarios (`US1`–`US5`)

### Scenario A — Short-Connection Burst Metering, Core Restart & Midnight Gap (`US1` / `SC-001`, `SC-002`)
1. Start `hoopa daemon run` in an isolated `--home` with a `rule-routed` route (`overseas`), a `pinned` route (`pin-us`), and an `external` route (`domestic`).
2. Send `>= 200` sub-50ms short-lived proxied requests + steady transfers + `DIRECT` requests on `overseas`.
3. Verify `hoopa usage summary --json` matches independent Mihomo `/connections` start/end directional counter readings (exact at quiesced barriers; bracketed during active transfers; `>= 95%` payload bytes; `0` double-counting on crash replay) and separates `proxied`, `direct`, and `unattributed` totals (also verifying pre-install / partial first-day windows disclose `coverage: "incomplete"` rather than fabricating complete zeros).
4. Restart the managed Mihomo core (`hoopa core restart`) and send more traffic; confirm `0` negative deltas, explicit `core_replaced_tail` gap interval for the old core (even if the replacement starts at `0` bytes), and seamless multi-segment aggregation.
5. Stop the daemon (`hoopa daemon stop`) while Mihomo keeps forwarding across a simulated UTC midnight boundary, restart the daemon, and confirm:
   - Enclosing week/month report includes the continuous gap bytes **once** (`has_gap: true`).
   - Individual partially-overlapping day reports show measured subtotals + `overlapping_gaps[]` (including measured start/end counter endpoints) + `coverage: "incomplete"` with zero prorating.
6. Verify `hoopa usage by-route --offline --json` (including on a `0500` read-only state dir AND a deterministic pause-after-`Fstat` concurrent `unix.Renameat` replacement of `telemetry-ro.db`) performs **0 reader filesystem writes**, returns the **original verified inode's `commit_seq`** (verified both in reader tests and in `--json` metadata), labels `domestic` as `unknown` (`external_route`), and reports `daemon_state: "unknown"`.
7. Verify directional counter regression recovery across a collection gap at exact fence equality (`upload: 100 → 40 → [downtime] → 100 → 110` alongside continuous `download`) keeps the fence at `100` (booking `0` bytes and recording an unknown upload gap independently of download) and books exact `10` bytes at `110`.

### Scenario B — Dual-Source Quota, Provenance Rebinding & Offline Refresh Ingestion (`US2`, `US3` / `SC-003`)
1. Stop the daemon; run offline `hoopa sub add primary --url-file ...` and multiple offline `hoopa sub update primary` against a mock HTTP server emitting `Subscription-Userinfo: upload=...; download=...; total=...; expire=...` (including an intermediate billing-cycle rollover `100 → 10 → 120`, an unchanged-YAML quota refresh, legacy `v0.1` zero-head / `never_fetched` bootstrap, and simulated crashes between `meta.json`/`head.json` and `sub remove` unlink/cleanup verifying zero cache-vs-journal disagreement).
2. Start the daemon (and also verify ordinary CLI `hoopa sub update primary` while the daemon runs with `health.refresh.enabled: false` becomes visible immediately on live `hoopa quota show primary --json`); verify all ordered offline observations ingest once cleanly with inferred cycle reset, default `local_delta_is_lower_bound: true`, and separate `raw_local_delta_bytes`.
3. Forward uniquely attributable traffic through `pin-us` and confirm `estimated_used_bytes = provider_used_bytes + raw_local_delta_bytes` — AND unit-verify the strictly-after order-invariant cut (`started_at > T` wholly after; `[T, T]`, `[T-1, T]`, `[T, T+1]`, and whole-second straddling `...00:00:00.000000000Z` vs `...00:00:00.100000000Z` add `0` bytes and set `incomplete_coverage: true`) yields **identical** `raw_local_delta_bytes` and `incomplete_coverage` regardless of whether the tick committed before or after baseline installation; forward `DIRECT` traffic on the same core and verify unattributed bytes do NOT inflate `primary`'s estimate (`incomplete_coverage: true` when unattributed traffic occurs).
4. Temporarily remove `primary` from the **desired** `pin-us` route config without applying (satisfying `v0.1`'s active-reference removal guard), run `hoopa sub remove primary`, re-add `primary` with the exact same YAML payload (new `registration_id`), restore the exact identical desired `pin-us` route referencing `primary`, and run `hoopa apply` once: verify `metadata_only` settlement executes **zero Mihomo starts and zero Mihomo reloads** (`starts: 0, reloads: 0`), keeps the identical `snapshot_id`, binds BOTH `active_provenance_id` and `lkg_provenance_id` to the new `<provenance_id>.json` (without overwriting the prior registration's `<provenance_id>.json`), and charges subsequent traffic to the new `registration_id`. Then trigger a failing subsequent `hoopa apply` (automatic rollback to LKG) and assert rollback restores that exact new `lkg_provenance_id` (distinguishing the two registrations even though their `snapshot_id`s match).
5. Break the mock subscription URL (HTTP 403) and run `hoopa health check --sub primary --json` in **two explicit variants**:
   - **Unprobed variant** (no qualifying node probe recorded): verify cached nodes continue forwarding with `0` disconnects, `refresh_health.status == "refresh_failed"` with `cache_age_seconds`, `node_availability.status == "unknown"` (`reason: "no_probe_evidence"` — NEVER fabricated `"healthy"`!), and `plan_quota` continues updating from local deltas.
   - **Prior-probed variant** (after recording/seeding a qualifying candidate probe with `last_probe_at` prior to the broken refresh): verify cached nodes continue forwarding with `0` disconnects, `refresh_health.status == "refresh_failed"`, and `node_availability.status == "healthy"` is preserved (never falsely flipped to `"outage"` by a broken subscription link).

### Scenario C — Anti-False-Positive Outage Detection & Probe Reserve (`US4` / `SC-004`, `SC-005`)
1. Start from an unchanged `v0.1` config and verify **0 unsolicited external HTTP requests** occur while local metering and local event recording run automatically.
2. Verify production target qualification & independence (even when `health.outage.enabled: false` on manual `hoopa health check --outage`):
   - Loopback targets (`127.0.0.1`, `::1`, `localhost`) are **rejected with exit `3`** when `health.outage.allow_loopback_targets` is omitted/`false`, AND dial-time peer IP validation rejects any non-literal hostname resolving to loopback/unspecified during direct checks (verified with a controlled resolver mapping two distinct hostnames to loopback → both direct checks fail, `0` outage alerts!).
   - With `health.outage.allow_loopback_targets: true`, two scheme variants of one loopback listener (`http://127.0.0.1:P` + `https://127.0.0.1:P`) or two ports on one non-loopback host are rejected with exit `3`, and a target returning a `3xx` redirect does NOT qualify on direct check (redirects disabled; HTTP `200`/`204` qualifies).
   - Enable `health.outage.enabled: true` with `allow_loopback_targets: true` and 2 distinct loopback mock probe targets (`(127.0.0.1, P1)` and `(127.0.0.1, P2)`):
     - Failing both direct targets (simulated host disconnect) produces **0 outage alerts** and persists/returns `outcome: "local_network_loss"` (with `1` passing distinct target yielding `outcome: "insufficient_targets"`, capacity/overlap skip yielding `skipped_capacity` with `direct_check_outcome` preserving actual `round.directOutcome` ∈ `{"ok", "local_network_loss", "insufficient_targets", "not_run"}` — `"not_run"` reserved for incoming pre-direct skips or rounds interrupted before direct checks finish — cancel/deadline/controller error yielding `interrupted`, and epoch/target change yielding `epoch_changed` with actual `round.directOutcome` — identical in `outage_rounds` and live API!).
     - Failing round 1 → overlapping scheduled tick skipped (`skipped_capacity / not_run / skipped_capacity`) → failing round 2, AND an overlap arriving while deciding round 2 is paused specifically between its final probe check and SQLite commit (`outageCommitMu` single ordering point), BOTH persist the incoming scheduled tick (`skipped_capacity / not_run / skipped_capacity`) AND suppress the active round (`skipped_capacity / <round.directOutcome> / skipped_capacity` persisted & returned on manual checks matched by `round_id`), resetting partial streaks and producing **0 opening events and 0 deliveries**; likewise, invalidating epoch (publication or target change) while deciding round 2 is paused after its final probe settles `epoch_changed / ok / epoch_changed` with **0 opening events and 0 deliveries**.
     - Failing only 1 target while target 2 succeeds produces **0 outage alerts**.
     - Leaving ambiguous background probes active across a daemon restart leaves at least `32` slots free at background wave dispatch so interactive `hoopa delay` retains a full wave.
3. Break all candidate nodes of Route A (while Subscription S still has an untested filtered-out node) across 2 consecutive rounds → verify **Route Outage** on Route A + `indeterminate` on Subscription S.
4. Break all nodes of Subscription S across full-coverage routes → verify escalation to **Subscription Outage** (bound to `registration_id`) with **0 false recovery** for Route A.
5. Restore one candidate node → verify **1** recovery transition on the next round.

### Scenario D — Durable Events, Rollback Capture & Zero-Redirect Webhooks (`US5` / `SC-005`, `SC-006`, `SC-007`)
1. Configure `config/notify.yaml` (`0600`) with refs-only `0600` secret files for a local mock DingTalk webhook (with HMAC signing secret) and mock Generic Webhook (`allow_insecure_loopback: true`, `fetch.mode: direct`).
2. Run `hoopa notify test ops-dingtalk --json` → verify valid timestamp + HMAC-SHA256 signature, `errcode: 0` verification, and `0` secrets echoed anywhere in stdout/stderr/logs/`events`; verify a fully written DingTalk `POST /v1/notify/test` receiving HTTP `200` with an unreadable/truncated acknowledgement body returns HTTP `502` with `details.status: "unconfirmed"`, `details.http_status: 200`, and CLI exit `1`; verify `hoopa notify test terminal-log` returns HTTP `422` (`builtin_channel_not_testable`, exit `3`).
3. Verify BOTH same-origin AND cross-origin `301`–`308` redirect mock webhooks are rejected without following (zero requests hit the redirect destination, `status: "failed"`, `ambiguity_flag == 0`), and verify a continuously stalled webhook receiver leaves ALL FOUR unblocked within `< 1s` (`v0.2` `SC-006`): ongoing proxied data forwarding, live `hoopa apply` publication, newly committed metering ticks showing real byte progress in `hoopa usage --json`, AND `hoopa status --json`.
4. Trigger a live automatic `apply` rollback (`outcome: "rolled_back"`) and verify **1** completed `apply_rolled_back` event persists across daemon restart without inventing a fake recovery.
5. Restart the daemon mid-incident (after opening recorded, after post-acceptance/pre-commit crash & dropped webhook reply `unconfirmed`, after secret-file rotation following an indeterminate attempt, and after recovery recorded before delivery) and verify:
   - Uninterrupted acknowledging mock receivers observe **exact 1** opening receipt + **exact 1** recovery receipt in strict opening-before-recovery order.
   - Post-acceptance/pre-commit crash and dropped-reply receivers verify **exact 1** local recorded opening + recovery transition, stable `event_id` reuse across bounded retries (enabling receiver-side deduplication), `unconfirmed` terminal classification whenever remote acceptance cannot be determined (including crashed final claim OR secret-file rotation after an earlier indeterminate attempt with `channel_secret_changed_after_enqueue` and `0` bytes sent to the rotated recipient), `failed` (`ambiguity_flag == 0`) on definitive HTTP 500 / `errcode != 0` rejections, arbitrary-depth `hoopa events show` beyond 500 records online & `--offline`, and complete `0700`/`0600` permission audit under `--home`.
