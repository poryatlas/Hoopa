# Contract: Local Control API Additive v0.2 Endpoints (`/v1/*`)

**Feature**: `002-metering-health-alerts` | **API Version**: `v1` (strictly additive over the 18 endpoints in [control-api-v1.md](../../001-core-control-plane/contracts/control-api-v1.md))

All 8 new endpoints inherit the exact `v0.1` security and wire invariants:
- Loopback-only (`127.0.0.1` / `::1`) with peer-verified `Authorization: Bearer <token>` (`401 unauthorized` on missing/invalid credentials across every endpoint).
- `<= 1 MiB` request body cap; `GET`/`HEAD` requests with non-empty bodies rejected (`400 invalid_request`); strict JSON decoding (`DisallowUnknownFields`, rejecting duplicate/unknown keys).
- Exact `v1` success/error envelopes matching [control-api-v1.md](../../001-core-control-plane/contracts/control-api-v1.md) §2 verbatim:
  - Success: `{"schema_version": "v1", "ok": true, "data": {...}}`
  - Error: `{"schema_version": "v1", "ok": false, "error": {"code": "...", "message": "...", "exit_code": N, "details": {...}}}`
- Empty JSON arrays ALWAYS serialize as `[]`, NEVER `null`. Missing/unavailable telemetry ALWAYS serializes explicitly as `null` or `"unknown"`, NEVER fabricated `0`.
- All secret tokens, webhook URLs/queries, signing secrets, and auth headers are stripped/redacted before entering any response or error payload.

---

## 1. Shared v0.2 Metadata & Source Projections

Every read-only historical view (`GET /v1/usage`, `GET /v1/quota`, `GET /v1/health`, `GET /v1/events`, `GET /v1/events/{event_id}`) uses the **exact same `data` schema** whether served live by the daemon (`"source": "live_daemon"`) or directly from disk via `<state>/telemetry-ro.db` (`"source": "offline_snapshot"`):

- `source`: `"live_daemon" | "offline_snapshot"`
- `daemon_state`: `"running"` (live) or `"unknown"` (offline disk-only; matches `v0.1` `--offline` convention)
- `commit_seq`: `uint64 | null` (exact `snapshot_meta.commit_seq` of the read snapshot; `null` on an uninitialized/empty home)
- `has_observations`: `bool` (computed **per view** so health-only records never fabricate measured `0` usage: `GET /v1/usage` requires `metering_started_at IS NOT NULL`; `GET /v1/quota` requires `quota_snapshots` or `subscription_health_state`; `GET /v1/health` requires any monitoring/health observation; `GET /v1/events*` requires at least one retained event!)
- `latest_observed_at`: `"<RFC3339Nano>" | null` (per-view latest observation timestamp; for `GET /v1/usage`, strictly equals `snapshot_meta.metering_last_observed_at`)
- `published_at`: `"<RFC3339Nano>" | null` (stamped in `telemetry-ro.db`; `null` when live or empty)

---

## 2. Additive Endpoint Catalog (`/v1/*` — 8 New Endpoints, Total 26)

### 2.1 `GET /v1/usage` — Cumulative Usage, Multi-Dimensional Breakdown & Comparisons

- **Query Parameters** (strict allowlist; unknown/duplicate params → `400 invalid_request`):
  - `window`: `"day"` (default, UTC calendar day) | `"week"` (Monday-start UTC ISO week) | `"month"` (UTC calendar month)
  - `by`: `"summary"` (default) | `"route"` | `"subscription"` | `"process"` | `"domain"` | `"node"`
  - `compare`: `"false"` (default) | `"true"` (adds `comparison` block comparing the two most recently completed like periods!)
- **Response `200` `data`**:
  ```json
  {
    "source": "live_daemon",
    "daemon_state": "running",
    "commit_seq": 128,
    "has_observations": true,
    "latest_observed_at": "2026-12-01T15:00:00Z",
    "published_at": null,
    "window": {
      "kind": "day",
      "start_at": "2026-12-01T00:00:00Z",
      "end_at": "2026-12-02T00:00:00Z",
      "timezone": "UTC",
      "coverage": "complete",
      "has_gap": false,
      "sampling_ambiguous": false,
      "overflow_truncated": false
    },
    "totals": {
      "upload_bytes": 1048576,
      "download_bytes": 8388608,
      "total_bytes": 9437184,
      "proxied_bytes": 7340032,
      "direct_bytes": 1572864,
      "unattributed_bytes": 524288,
      "gap_included_bytes": 0,
      "unseen_tail_unknown": false
    },
    "overlapping_gaps": [],
    "by": "route",
    "items": [
      {
        "key": "overseas-us",
        "traffic_class": "proxied",
        "upload_bytes": 524288,
        "download_bytes": 6815744,
        "total_bytes": 7340032,
        "telemetry_status": "measured"
      },
      {
        "key": "domestic",
        "traffic_class": "unknown",
        "upload_bytes": null,
        "download_bytes": null,
        "total_bytes": null,
        "telemetry_status": "unknown",
        "reason": "external_route"
      }
    ],
    "comparison": null
  }
  ```
- **Semantics**:
  - **Window coverage (lower AND upper verified metering boundaries)**: Let `M_start = snapshot_meta.metering_started_at` and `M_end = snapshot_meta.metering_last_observed_at` (updated strictly by committed metering samples/ticks — never health/event writes). `window.coverage` (for the primary window AND independently for each `comparison` period) is `"incomplete"` whenever ANY of the following hold:
    - (a) `M_start IS NULL` OR `window.start_at < M_start` (partial first day / pre-install period);
    - (b) `window.start_at < snapshot_meta.retention_daily_floor` (truncated by configured retention);
    - (c) `monitoring_config_snapshot.metering_enabled == 0`;
    - (d) any partially overlapping or discontinuous gap (including `core_replaced_tail` and any `counter_regressed` gap whose `end_at` is extended across every intermediate fenced tick through fence clearance or segment close!) intersects `[window.start_at, window.end_at)`;
    - (e) **Upper verified boundary**:
      - For any **completed window** (`window.end_at <= query_now`, including BOTH `current_completed` and `previous_completed` in `compare=true`): `M_end IS NULL` OR **`M_end < window.end_at`** (the snapshot has not observed through the end of that completed window — e.g., Monday's offline image queried on Wednesday marks Tuesday `[Tue 00:00, Wed 00:00)` and Monday `[Mon 00:00, Tue 00:00)` `"incomplete"`!).
      - For the **in-progress current window** (`window.start_at <= query_now < window.end_at`): `M_end IS NULL` OR `M_end < window.start_at` (window starts wholly after the last verified observation) OR (`source == "offline_snapshot"` AND **`M_end < query_now`** — an offline snapshot cannot certify an unverified trailing interval after `M_end` while `daemon_state == "unknown"`) OR (`source == "live_daemon"` AND (`query_now - M_end > max(2 * sample_interval_ms, 5s)` OR live collector has an open/latched interruption or stopped core)).
  - When a gap `[t1, t2]` lies wholly inside `[window.start_at, window.end_at]`: for each direction `D` with non-null `gap_bytes[D]`, include `gap_bytes[D]` **once** in `totals.upload_bytes`/`download_bytes`/`total_bytes`/`unattributed_bytes`/`gap_included_bytes` with `window.has_gap = true`; if either direction has `continuous_upload == 0` or `continuous_download == 0` (e.g., `counter_regressed`, `core_replaced_tail`, or fenced rebound across downtime), set `window.coverage = "incomplete"` and include the gap entry in `overlapping_gaps[]` so the discontinuous direction is disclosed honestly.
  - When a gap only **partially intersects** `[window.start_at, window.end_at]` (e.g., straddles UTC midnight), its bytes are NOT added or split; `window.coverage = "incomplete"`, `window.has_gap = true`, and the gap interval + measured endpoints appear in `overlapping_gaps[]`:
    `{"gap_id": N, "start_at": "...", "end_at": "...", "reason": "...", "continuous_upload": bool, "continuous_download": bool, "start_upload_total": int64|null, "end_upload_total": int64|null, "gap_upload_bytes": int64|null, "start_download_total": int64|null, "end_download_total": int64|null, "gap_download_bytes": int64|null}`.
  - When `compare=true`, `comparison` compares the **two most recently completed like periods** (`current_completed` vs `previous_completed`):
    `{"current_completed": {"start_at": "...", "end_at": "...", "upload_bytes": N, "download_bytes": N, "total_bytes": N, "coverage": "complete|incomplete", "has_gap": bool}, "previous_completed": {...}, "delta_bytes": int64, "delta_pct": float64|null}` (`delta_pct` is `null` when `previous_completed.total_bytes == 0`; any period starting before `metering_started_at` or `retention_daily_floor`, OR ending after `metering_last_observed_at`, reports `coverage: "incomplete"`!).
  - External routes appear in `by=route` with `upload_bytes: null`, `download_bytes: null`, `total_bytes: null`, `telemetry_status: "unknown"`, `reason: "external_route"`.

### 2.2 `GET /v1/quota` — Dual-Source Plan Quota Tracking

- **Query Parameters**: optional `subscription=<name>` (validated via `sub.ValidateName`).
- **Response `200` `data`**:
  ```json
  {
    "source": "live_daemon",
    "daemon_state": "running",
    "commit_seq": 128,
    "has_observations": true,
    "latest_observed_at": "2026-12-01T15:00:00Z",
    "published_at": null,
    "subscriptions": [
      {
        "name": "primary",
        "registration_id": "9f86d081884c7d659a2feaa0c55ad015",
        "quota_status": "ok",
        "expiry_status": "ok",
        "has_provider_snapshot": true,
        "snapshot_fetched_at": "2026-12-01T12:00:00Z",
        "snapshot_age_seconds": 10800,
        "snapshot_stale": false,
        "billing_cycle_id": 1,
        "inferred_cycle_reset": false,
        "provider_upload_bytes": 1073741824,
        "provider_download_bytes": 5368709120,
        "provider_used_bytes": 6442450944,
        "provider_total_bytes": 107374182400,
        "provider_expire_at": "2027-01-01T00:00:00Z",
        "expire_in_seconds": 2624400,
        "raw_local_upload_bytes": 10485760,
        "raw_local_download_bytes": 104857600,
        "raw_local_delta_bytes": 115343360,
        "estimated_used_bytes": 6557794304,
        "estimated_remaining_bytes": 100816388096,
        "estimated_used_pct": 6.11,
        "shared_multi_device": null,
        "local_delta_is_lower_bound": true,
        "multiplier_unmodeled": true,
        "incomplete_coverage": false,
        "userinfo_error": ""
      }
    ]
  }
  ```
- **Honest Boundary, Staleness & Exact Integer Threshold Rules**:
  - `local_delta_is_lower_bound` is `true` whenever `shared_multi_device` is `null` (unknown) or `true` (declared shared); `false` ONLY when explicitly configured `shared_multi_device: false`.
  - `multiplier_unmodeled` is always `true` in `v0.2` (raw local bytes are always reported separately in `raw_local_*` fields without fabricating upstream multipliers).
  - **`snapshot_stale`**: `true` iff `has_provider_snapshot == true` AND (`refresh_health.status == "refresh_failed"` OR `now - snapshot_fetched_at > stale_threshold`, where `stale_threshold = max(2 * monitoring_config_snapshot.refresh_interval_sec, 7200s)` when `monitoring_config_snapshot.scheduled_refresh_enabled == 1`, or `86400s` [`24h`] when `0` — persisted in `monitoring_config_snapshot` so offline `GET /v1/quota` reproduces `snapshot_stale` identically across default and non-default `health.refresh.interval_sec`!).
  - **`incomplete_coverage`**: `true` whenever `quota_accumulators.incomplete_coverage == 1` (including baseline `T` installed when `metering_started_at IS NULL` or `T < metering_started_at`, `T < detail_coverage_floor`, boundary/straddling ticks, core unattributed/ambiguous ticks with `observed_at >= T`, gaps with `end_at >= T`, or unknown provenance) OR `monitoring_config_snapshot.metering_enabled == 0`.
  - **Quota status precedence (exact overflow-safe 128-bit integer decisions, NEVER float threshold comparisons)**:
    1. `has_provider_snapshot == false` or `provider_total_bytes == null` → `estimated_remaining_bytes: null`, `estimated_used_pct: null`, `quota_status: "unknown"`.
    2. `*provider_total_bytes == 0` → `estimated_remaining_bytes: 0`, `estimated_used_pct: null` (never divide-by-zero / `NaN` / `+Inf`), `quota_status: "exhausted"`.
    3. `estimated_used_bytes >= *provider_total_bytes` → `estimated_remaining_bytes: 0`, `quota_status: "exhausted"`.
    4. `estimated_used_bytes * 100 >= *provider_total_bytes * quota_critical_pct` → `quota_status: "critical"`.
    5. `estimated_used_bytes * 100 >= *provider_total_bytes * quota_warning_pct` → `quota_status: "warning"`.
    6. Else → `quota_status: "ok"`.
    - Display `estimated_used_pct` (when `*provider_total_bytes > 0`): `math.Round((float64(estimated_used_bytes)/float64(*provider_total_bytes))*10000) / 100` (2 decimal places; strictly for display).
  - **Expiry status precedence (UTC wall clock `now`)**:
    1. `provider_expire_at == null` → `expire_in_seconds: null`, `expiry_status: "unknown"`.
    2. `now >= provider_expire_at` (including exact equality `now == expire`) → `expiry_status: "expired"`, `expire_in_seconds <= 0` (no underflow error!).
    3. `provider_expire_at - now <= expiry_critical_days * 86400s` → `expiry_status: "critical"`.
    4. `provider_expire_at - now <= expiry_warning_days * 86400s` → `expiry_status: "warning"`.
    5. Else → `expiry_status: "ok"`.
  - When `has_provider_snapshot == false`: all `provider_*`, `estimated_*` fields are `null`, `quota_status: "unknown"`, `expiry_status: "unknown"`, while `raw_local_*` still reports lifetime uniquely attributed raw local bytes for that registration! Live `GET /v1/quota` runs a bounded pending-journal read barrier before querying.

### 2.3 `GET /v1/health` — Three-Signal Health Summary

- **Query Parameters**: optional `subscription=<name>` (filters `subscriptions[]`; `404 not_found` if unknown), optional `route=<name>` (filters `routes[]`; `404 not_found` if unknown). When BOTH are provided, each filters its respective array independently (`subscriptions[]` by `subscription`, `routes[]` by `route`). Live `GET /v1/health` runs a bounded pending-journal & route/monitoring read barrier before querying.
- **Response `200` `data`**:
  ```json
  {
    "source": "live_daemon",
    "daemon_state": "running",
    "commit_seq": 128,
    "has_observations": true,
    "latest_observed_at": "2026-12-01T15:00:00Z",
    "published_at": null,
    "monitoring": {
      "metering_enabled": true,
      "scheduled_refresh_enabled": false,
      "outage_detection_enabled": false,
      "last_outage_round_at": null,
      "last_direct_connectivity": "unknown"
    },
    "subscriptions": [
      {
        "name": "primary",
        "registration_id": "9f86d081884c7d659a2feaa0c55ad015",
        "plan_quota": {
          "status": "ok",
          "expiry_status": "ok",
          "estimated_remaining_bytes": 100816388096,
          "expire_in_seconds": 2624400,
          "local_delta_is_lower_bound": true,
          "incomplete_coverage": false,
          "snapshot_age_seconds": 10800
        },
        "refresh_health": {
          "status": "ok",
          "has_valid_cache": true,
          "last_valid_at": "2026-12-01T12:00:00Z",
          "last_attempt_at": "2026-12-01T12:00:00Z",
          "cache_age_seconds": 10800,
          "last_error": null
        },
        "node_availability": {
          "status": "healthy",
          "reason": "ok",
          "consecutive_fail_rounds": 0,
          "last_probe_at": "2026-12-01T14:58:00Z"
        }
      }
    ],
    "routes": [
      {
        "name": "overseas-us",
        "type": "pinned",
        "node_availability": {
          "status": "healthy",
          "reason": "ok",
          "consecutive_fail_rounds": 0,
          "last_probe_at": "2026-12-01T14:58:00Z"
        }
      }
    ]
  }
  ```
- **Invariants**: `plan_quota`, `refresh_health`, and `node_availability` are ALWAYS distinct nested objects on `subscriptions[]` (never collapsed into a single status string; `routes[]` carries `node_availability`). `plan_quota.status` ∈ `{"ok", "warning", "critical", "exhausted", "unknown"}` and `plan_quota.expiry_status` ∈ `{"ok", "warning", "critical", "expired", "unknown"}` (exact §2.2 rules); `refresh_health.status` ∈ `{"ok", "refresh_failed", "never_fetched"}` (with `never_fetched` for legacy `v0.1` sources lacking cache/journal evidence). Non-outage route states (`external_route`, `unpublished`, `empty_rejected`, `core_stopped`, `isolated`, `changing`) appear explicitly in `node_availability: {status: "ineligible", reason: "<actual_reason>"}` (offline snapshot reflects the last published `route_inventory_snapshot`). Unprobed eligible routes/subscriptions report `node_availability: {status: "unknown", reason: "no_probe_evidence"}` — NEVER fabricating `"healthy"` from a valid cache or verified listener alone!

### 2.4 `POST /v1/health/check` — On-Demand Subscription Health or Outage Check (Daemon-Exclusive)

- **Request**: `{"subscription": "<name>", "all": false, "outage": false}`
  - At least one of `subscription != ""`, `all == true`, or `outage == true` MUST be set (`400 invalid_request` otherwise; `subscription != ""` and `all == true` mutually exclusive → `400`).
  - Rejected with `503 daemon_stopping` while draining.
- **Behavior**:
  - **Pre-execution checks (strict order before running any refresh or outage probe)**:
    1. Request syntax/JSON/mutual-exclusion errors (`subscription != "" && all == true`, none of `subscription`/`all`/`outage` set, unknown JSON fields, or invalid `subscription` syntax) → HTTP **`400 invalid_request`** → CLI exit **`2`**.
    2. Unknown `subscription` (`404 not_found`) OR (`outage == true` with invalid/loopback/`< 2` independent outage targets → `422 validation_failed`) → CLI exit **`3`** (always taking precedence over runtime refresh/route errors on syntactically valid combined requests!).
  - **Execution & HTTP response**:
    - Subscription refresh executes **iff** `subscription != ""` or `all == true` (via `sub.Manager.Update` / `UpdateAll` honoring explicit fetch paths, ingesting atomically into SQLite, re-evaluating quota/expiry/refresh-health incidents, publishing `telemetry-ro.db`, and NEVER triggering live route `apply`).
    - Outage round executes **iff** `outage == true` (when `outage == false`, `outage_round` is **`null`**!).
    - For single-subscription refresh ONLY (`subscription != "" && !outage`), if the explicitly configured outbound `fetch.route` is unavailable/unpublished → return HTTP **`409 route_unavailable`** (`exit_code: 6`).
    - Otherwise (including combined `--sub X --outage`, refresh-only `--all`, combined `--all --outage`, or outage-only `--outage`) → return HTTP **`200`** with `refreshed[]` (empty `[]` if refresh was not requested), `outage_round` (`null` if `outage == false`), and `partial_failure = any(r.status == "refresh_failed" for r in refreshed)` (`false` when all requested refreshes succeeded or no refresh was requested!).
  - Outage check (`outage: true`): applies the **exact same target-qualification, dial-time loopback ban & independence validation** as scheduled rounds even when `health.outage.enabled == false` — rejecting loopback targets unless `health.outage.allow_loopback_targets == true` and requiring `>= 2` pairwise-distinct `store.IndependenceKey`s (`422 validation_failed`, `exit_code: 3`, `details: {"reason": "insufficient_outage_targets"}` or `"loopback_targets_not_allowed"` if violated). Runs one bounded direct-check (zero redirects, dial-time non-loopback check unless `allow_loopback_targets == true`, HTTP `200`/`204`) + candidate probe round honoring the `32`-slot background admission headroom, counts distinct passing `IndependenceKey`s after direct verification (`>= 2` required before candidate probes), commits under `outageCommitMu` — returning the exact persisted manual-round tuple for every diagnostic path (`epoch_changed/<round.directOutcome>/epoch_changed`, overlap-suppressed `skipped_capacity/<round.directOutcome>/skipped_capacity` [preserving actual `round.directOutcome` ∈ `{"ok", "local_network_loss", "insufficient_targets", "not_run"}`, reserving `"not_run"` strictly for interruption before direct checks finish], `completed/local_network_loss/local_network_loss`, `completed/insufficient_targets/insufficient_targets`, wave `skipped_capacity/ok/skipped_capacity`, `interrupted/{ok|not_run}/interrupted`, or qualifying `completed/ok/completed` with atomic route & subscription verdict evaluation!), emits/resolves incidents ONLY on qualifying completed matrices, publishes `telemetry-ro.db`, and returns `outage_round`:
    `{"round_id": N, "trigger_kind": "manual", "started_at": "...", "completed_at": "...", "execution_status": "completed|skipped_capacity|interrupted|epoch_changed", "direct_check_outcome": "ok|local_network_loss|insufficient_targets|not_run", "outcome": "completed|local_network_loss|insufficient_targets|skipped_capacity|interrupted|epoch_changed"}` — matching persisted `outage_rounds` 1:1 (see [data-model.md](../data-model.md) §2.8).
- **Response `200` `data`**: `{"refreshed": [{"subscription": "<name>", "status": "ok|refresh_failed", "error_code": ""|"route_unavailable"|"refresh_failed", "error": "", "cache_age_seconds": int64|null}], "outage_round": {...}|null, "partial_failure": bool, "offline_snapshot_stale": bool, "health": <GET /v1/health snapshot>}`. If the live SQLite commit succeeded while immediate `telemetry-ro.db` publication failed, `offline_snapshot_stale` is `true` and background publication retries on the next cadence without failing the live check.
- **Deterministic CLI Exit Decision (`hoopa health check`)**:
  - Non-200 HTTP responses: `400` → **`2`**, `401` → **`5`**, `404`/`422` → **`3`**, `409` → **`6`**, `503` → **`4`**.
  - On HTTP `200`:
    1. Single-subscription request (`--sub <name>`, i.e., combined `--sub <name> --outage`) where `refreshed[]` contains `error_code == "route_unavailable"` → CLI exits **`6`** (unavailable explicitly configured outbound route).
    2. Otherwise, if `partial_failure == true` (any `refreshed[]` entry has `status == "refresh_failed"`, including bulk `--all` with a route or HTTP error) → CLI exits **`1`**.
    3. Otherwise → CLI exits **`0`** (all requested refreshes succeeded or none requested; any valid `outage_round` diagnostic outcome exits `0` when no refresh failed).
  - Thus malformed requests always exit **`2`** (`400`), and syntactically valid combined `--sub X --outage` requests follow unambiguous precedence **`3 > 6 > 1 > 0`**.

### 2.5 `GET /v1/events` — Queryable Incident, Event & Delivery History

- **Query Parameters** (all optional): `type` (canonical `event_type` enum from [config-schemas-v2.md](config-schemas-v2.md) §4: `sub_refresh_failed`, `apply_rolled_back`, `expiry_warning`, `expiry_critical`, `expired`, `quota_warning`, `quota_critical`, `quota_exhausted`, `route_outage`, `subscription_outage`, `notify_test`), `severity` (`info|warning|critical`), `scope_kind` (`route|subscription|core`), `scope_name`, `state` (`open|resolved|superseded|completed`), `after_seq` (`uint64` monotonic cursor, returning rows strictly `event_seq > after_seq` ordered by `event_seq ASC`), `limit` (`1..500`, default `50`).
- **Pagination & `incidents[]` Semantics**: `events[]` returns up to `limit` rows ordered by `event_seq ASC`; `has_more` (`bool`) indicates whether additional rows exist past `next_after_seq`; `next_after_seq` equals the last returned `event_seq` (or `after_seq` when `events[]` is empty). `incidents[]` returns all matching open incidents plus any incidents referenced by the page's returned `events[]` (deduplicated by `occurrence_id`).
- **Response `200` `data`**:
  ```json
  {
    "source": "live_daemon",
    "daemon_state": "running",
    "commit_seq": 128,
    "has_observations": true,
    "latest_observed_at": "2026-12-01T15:00:00Z",
    "published_at": null,
    "next_after_seq": 42,
    "has_more": false,
    "incidents": [
      {
        "occurrence_id": "...",
        "incident_key": "route_outage:overseas-us",
        "event_type": "route_outage",
        "severity": "critical",
        "scope_kind": "route",
        "scope_name": "overseas-us",
        "affected_routes": ["overseas-us"],
        "state": "open",
        "superseded_by_occurrence_id": null,
        "occurrence_count": 3,
        "first_seen_at": "2026-12-01T14:50:00Z",
        "last_seen_at": "2026-12-01T15:00:00Z",
        "resolved_at": null
      }
    ],
    "events": [
      {
        "event_seq": 42,
        "event_id": "...",
        "occurrence_id": "...",
        "transition": "opened",
        "event_type": "route_outage",
        "severity": "critical",
        "scope_kind": "route",
        "scope_name": "overseas-us",
        "summary": "All eligible candidates for pinned route overseas-us failed 2 consecutive rounds",
        "context": {"affected_routes": ["overseas-us"], "consecutive_fail_rounds": 2},
        "diagnostic_command": "hoopa status --json",
        "doctor_command": "hoopa doctor --route overseas-us",
        "created_at": "2026-12-01T14:51:00Z",
        "deliveries": [
          {
            "channel_name": "ops-dingtalk",
            "channel_type": "dingtalk",
            "status": "confirmed",
            "attempt_count": 1,
            "max_attempts": 3,
            "last_http_status": 200,
            "last_error": "",
            "completed_at": "2026-12-01T14:51:01Z"
          }
        ]
      }
    ]
  }
  ```

### 2.6 `GET /v1/events/{event_id}` — Single Event & Delivery Lookup (Arbitrary History Depth)

- **Path Parameter**: `event_id` (validated strictly against `^[0-9a-f]{32}$` or non-empty URL-safe token `^[a-zA-Z0-9_-]{8,64}$`; malformed → `400 invalid_request` [exit `2`]; valid syntax absent in retained history or empty home → `404 not_found` [exit `3`]).
- **Response `200` `data`**: `{source, daemon_state, commit_seq, has_observations, latest_observed_at, published_at, event: <EventWithDeliveries>, incident: <Incident|null>}`. Works cleanly for any retained event regardless of pagination depth; offline `hoopa events show <event-id> --offline` queries the exact same schema directly from `<state>/telemetry-ro.db`.

### 2.7 `GET /v1/notify/channels` — Redacted Notification Channel & Rule Summary (Daemon-Exclusive)

- **Response `200` `data`**:
  - `channels[]`: Always includes built-in `{"name": "terminal-log", "instance_id": "builtin-terminal-log", "type": "terminal-log", "builtin": true, "enabled": true, ...}` plus each external channel `{name, instance_id, type, preset, builtin: false, enabled, fetch: {mode, route}, allow_insecure_loopback, timeout_ms, max_attempts, max_pending_deliveries, has_secret_ref: bool, pending_deliveries, in_flight_count, confirmed_count, failed_count, unconfirmed_count, dropped_count}` (NEVER includes secret-file contents, URLs, tokens, or auth headers!).
  - `rules[]`: `{name, routes[], subscriptions[], events[], min_severity, channels[]}`.

### 2.8 `POST /v1/notify/test` — On-Demand Channel Test Send (Daemon-Exclusive)

- **Request**: `{"channel": "<name>"}` (unknown → `404 not_found` [exit `3`]; built-in `"terminal-log"` → `422 validation_failed`, `details.reason: "builtin_channel_not_testable"` [exit `3`]; disabled external channel → `422 validation_failed`, `details.reason: "channel_disabled"` [exit `3`]; draining → `503 daemon_stopping` [exit `4`]; explicitly configured unavailable outbound route → `409 route_unavailable` [exit `6`]).
- **Behavior**: Creates a persisted `notify_test` event (`transition: "test"`, stable `event_id`), executes a bounded single delivery attempt (`max_attempts: 1`) through the exact production sender (same DingTalk signer, preset renderer, single-FD secret read, zero-redirect client, and redaction), classifies the outcome using the **exact canonical production ambiguity rule** in [data-model.md](../data-model.md) §2.9 & §3.3 (`confirmed` on HTTP `2xx` + valid channel ack; `failed` with `ambiguity_flag: 0` on definitive pre-write/redirect/non-2xx/parsed-`errcode!=0` rejection; `unconfirmed` with `ambiguity_flag: 1` on ANY indeterminate outcome — including `wroteAnyByte == true` with post-write EOF, connection reset, read timeout, or truncated/unreadable acknowledgement body such as a fully written DingTalk HTTP `200` with an unreadable/non-JSON body, or an expired/crashed `in_flight` claim), commits it in `telemetry.db`, attempts immediate `telemetry-ro.db` publication (never failing or repeating an already-sent POST if immediate offline image backup fails — returning `offline_snapshot_stale: true` and scheduling retry!), and returns:
  - `200` `data`: `{"event_id": "...", "channel": "<name>", "status": "confirmed", "http_status": 200, "error": "", "offline_snapshot_stale": false}` on `confirmed`.
  - `502` `error.code: "notify_delivery_failed"` (`exit_code: 1`, `details: {"event_id": "...", "channel": "<name>", "status": "failed"|"unconfirmed", "http_status": int|null, "reason": "<redacted>", "offline_snapshot_stale": bool}`) on `failed` or `unconfirmed` (`http_status` is `null` on pre-HTTP failures and integer `N` when an HTTP status line was received — e.g., a fully written DingTalk POST receiving HTTP `200` with an unreadable acknowledgement body returns `502` with `details.status: "unconfirmed"` and `details.http_status: 200`), NEVER leaking tokens or secrets!

---

## 3. Compatibility with `v0.1` `GET /v1/status`

`GET /v1/status` MUST remain **100% byte-identical** to [control-api-v1.md](../../001-core-control-plane/contracts/control-api-v1.md) §3.1 and `testdata/fixtures/v1/golden/control/status*.json` (zero added or removed keys). Callers needing the three-signal projection (`plan_quota`, `refresh_health`, `node_availability`) query **`GET /v1/health`** (or `hoopa health status [--offline] [--json]`).

---

## 4. Normative HTTP Status, `error.code`, `details.reason` & CLI Exit-Code Matrix

| HTTP Status | `error.code` | `details.reason` (when applicable) | CLI Exit Code | Scope / Precedence |
| --- | --- | --- | ---: | --- |
| `200` | *(success)* | — | `0` (for `health check`: `6` if `--sub <name>` has `refreshed[].error_code == "route_unavailable"`; else `1` if `partial_failure: true`; else `0`) | Combined `health check --sub X --outage` exact precedence: `3` (pre-exec `422`/`404`) `> 6 > 1 > 0` |
| `400` | `invalid_request` | `malformed_query`, `unknown_field`, `invalid_event_id`, etc. | `2` | Strict query/body validation across all 8 endpoints |
| `401` | `unauthorized` | — | `5` | Missing or invalid Bearer token; NEVER hidden by offline fallback |
| `404` | `not_found` | `event_not_found`, `channel_not_found`, `subscription_not_found`, `route_not_found` | `3` | Mapped in `internal/store/control_api.go` |
| `409` | `route_unavailable` | `outbound_route_unavailable` | `6` | Single-sub `health check --sub X` or `notify test` on unavailable configured `fetch.route` |
| `422` | `validation_failed` | `insufficient_outage_targets`, `channel_disabled`, `builtin_channel_not_testable`, `loopback_targets_not_allowed` | `3` | All validation/precondition failures |
| `502` | `notify_delivery_failed` | `http_error`, `redirect_blocked`, `dingtalk_errcode`, `indeterminate_ack`, `channel_secret_changed_after_enqueue`, `transport_error` | `1` | `POST /v1/notify/test` non-confirmed outcome (`details.http_status` nullable) |
| `503` | `daemon_stopping` | — | `4` | Live-only endpoints while daemon is draining |
| *(CLI local)* | `telemetry_snapshot_unavailable` / `telemetry_snapshot_corrupt` | — | `1` | Offline disk read on initialized home missing/corrupt `telemetry-ro.db` |
| *(CLI local)* | `config_dir_mismatch` | — | `3` | Pre-RPC workspace binding check (`v0.1` parity) |
| *(CLI local)* | `peer_identity_mismatch` | — | `5` | Daemon TCP peer mismatch; NEVER hidden by offline fallback |
| *(CLI local)* | `interrupted` | `SIGINT` / `SIGTERM` | `130` | Cancellation during CLI command execution |
