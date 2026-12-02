# Data Model & State Machines: Hoopa v0.2

**Feature**: `002-metering-health-alerts` | **Storage Engine**: Pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`) + POSIX atomic dir-FD files

This document extends [specs/001-core-control-plane/data-model.md](../001-core-control-plane/data-model.md) additively without breaking any `v0.1` file schema, lock invariant, or golden vector.

---

## 1. Storage Layout, Ownership & Lock Hierarchy

All new `v0.2` files live strictly under the existing `--home` > `HOOPA_HOME` > pairwise-disjoint XDG roots (`0700` writable directories, `0600` private/secret/database files, `umask(0077)` from process start):

```text
<config>/
├── config.yaml                                  # v1 + optional additive metering & health blocks (0600)
├── notify.yaml                                  # optional v1 notification channels & routing rules (0600)
└── subscriptions/
    └── <name>.yaml                              # v1 + optional registration_id & shared_multi_device (0600)

<cache>/
└── subscriptions/
    ├── <name>.meta.json                         # v1 + optional registration_id, head_seq, userinfo, userinfo_error (0600; authoritative sub update commit point)
    └── observations/
        └── <registration_id>/                   # 0700 per-registration journal (survives remove + same-name re-add!)
            ├── next-seq.json                    # durable monotonic attempt_seq allocator (0600)
            ├── head.json                        # reconciled committed head_seq & retired flag (0600)
            └── <attempt_seq>.json               # staged/committed observation linking prev_committed_seq (0600)

<state>/
├── telemetry.db                                 # daemon-exclusive live SQLite WAL database (0600)
├── telemetry.db-wal / telemetry.db-shm          # SQLite WAL sidecars (0600, daemon-owned)
├── telemetry-ro.db                              # daemon-published immutable rollback-journal SQLite image for offline reads (0600)
├── provenance/
│   └── <provenance_id>.json                     # content-addressed provenance (SHA-256 of canonical provenance JSON; distinct from v0.1 snapshot_id; 0600)
└── pending-events/                              # 0700 durable handoff dir written in finalizeCommittedTx before (W3) unlink
    ├── pub-<tx_id>.json                         # settled publication provenance handoff referencing provenance_id (0600)
    └── rollback-<tx_id>.json                    # settled automatic rollback event handoff (0600)
```

### Lock & Concurrency Discipline

1. **Preserved Lock Order**: `.daemon.lock` (held for daemon lifetime) → `runtimeMu` → `.config.lock` (`LOCK_SH`/`LOCK_EX`) → `probeBudgetMu`. Dedicated `v0.2` workflow serializers sit strictly **outside** `runtimeMu`, `.config.lock`, and `probeBudgetMu` (NEVER acquired while holding any of those three, and NEVER held across network I/O):
   - `outageCommitMu` (+ `outageCond`): single ordering point serializing outage round admission/completion (`roundActive`, `overlapSeen`), versioned epoch-change bracketing (`BeginEpochChange` / `EndEpochChange(component, authSeq, value)` updating `epochVersion`, `epochChanging`, per-component `lastAppliedSeq`, and recomputed `currentEpochKey` strictly *before* acquiring and *after* releasing `runtimeMu`/`.config.lock`/`probeBudgetMu`), and local SQLite outage round/overlap commits (`outageCommitMu → SQLite writerDB`; never held across direct checks, Mihomo probes, `runtimeMu`, `.config.lock`, or `probeBudgetMu`).
   - `journalImportMu`: outer daemon-side workflow serializer (NEVER acquired while holding `runtimeMu`, `.config.lock`, `probeBudgetMu`, `outageCommitMu`, or SQLite) held across one subscription-journal import pass, executing three strictly non-overlapping lock phases inside it — (a) acquire `.config.lock` (`LOCK_EX`) → `fsync` both authoritative parent dirs (`config/subscriptions/`, `cache/subscriptions/`) → reconcile & copy committed chain → release `.config.lock`, (b) acquire/release SQLite `writerDB` to commit with transaction-time cursor/retirement guard, (c) re-acquire `.config.lock` (`LOCK_EX`) → revalidate against committed `(committed_seq, committed_retired)` & prune → release `.config.lock` (so `.config.lock` and SQLite are NEVER held simultaneously).
   - `roPublishMu`: serializes staging/publishing of `<state>/telemetry-ro.db` on the dedicated daemon-owned read-only WAL connection (`backupReaderDB`), never nested with `runtimeMu`, `.config.lock`, `probeBudgetMu`, or `writerDB` transactions.
2. **SQLite Writer & Backup-Source Connection Boundary**: Under the daemon lifetime lock (`.daemon.lock`), `<state>/telemetry.db` is accessed by exactly two daemon-owned SQLite handles:
   - **Single live writer (`writerDB`, `SetMaxOpenConns(1)`)**: owns ALL writes (`CommitTickTx`, journal import, outage commits, incident/delivery writes, retention pruning, and post-backup WAL checkpoints).
   - **Dedicated read-only WAL backup source (`backupReaderDB`, `SetMaxOpenConns(1)`, `mode=ro`, `PRAGMA query_only=ON; PRAGMA busy_timeout=5000;`, serialized by `roPublishMu`)**: serves strictly as the SQLite Online Backup source so live writes on `writerDB` can commit freely **between** `Step(64)` backup chunks without blocking on the single-writer connection pool!
   **No SQLite transaction, Online Backup call, or new `v0.2` outbound network I/O (telemetry collection, subscription refresh, outage probes, or notification webhooks) may run while holding `runtimeMu`, `.config.lock`, or `probeBudgetMu`** (existing `v0.1` serialized activation controller checks under `runtimeMu` remain untouched).
3. **SQLite Pragmas (Live Writer)**:
   - `PRAGMA journal_mode = WAL;`
   - `PRAGMA synchronous = FULL;`
   - `PRAGMA foreign_keys = ON;`
   - `PRAGMA busy_timeout = 5000;`
   - `PRAGMA temp_store = MEMORY;`
   - Bounded WAL checkpoints (`PASSIVE` after backup publication; `TRUNCATE` on clean shutdown).
4. **Immutable Offline Reader Image (`<state>/telemetry-ro.db`)**:
   - **Stepped Publication Protocol & Durability Boundaries**: Under `roPublishMu`, back up `<state>/telemetry.db` from the dedicated read-only WAL connection **`backupReaderDB`** (holding a consistent WAL read snapshot separate from `writerDB`) via SQLite Online Backup API in bounded chunks (`Step(64)` pages with context-cancellation check and yield between steps so live `writerDB` metering/event transactions commit cleanly **between** backup chunks!) into a fresh `<state>/.telemetry-ro.<rand>.tmp` (`0600`, rollback-journal mode `journal_mode=DELETE` so closing leaves a single self-contained main file with zero sidecars) → stamp `snapshot_meta.published_at` inside the staging backup → close backup DB & release `backupReaderDB` read snapshot → `fsync` temp file → `unix.Renameat(stateDirFD, tmp, stateDirFD, "telemetry-ro.db")` → `unix.Fsync(stateDirFD)` → bounded `PASSIVE` checkpoint on `writerDB` (`TRUNCATE` on clean shutdown).
     - **Pre-rename failure**: unlink the staging temp file and leave the prior `telemetry-ro.db` intact; keep `roPublishDirty = true` for retry.
     - **Post-rename `Fsync(stateDirFD)` failure**: the replacement inode is already visible at `telemetry-ro.db` (crash durability unconfirmed); do **NOT** unlink `telemetry-ro.db`, log a redacted warning, retain `roPublishDirty = true` (retrying `Fsync(stateDirFD)` / republish on the next cadence), and preserve the live operation's success.
   - **Publication triggers & failure semantics**:
     - Initial daemon startup: initialize `snapshot_meta` (`commit_seq = 0`, `has_observations = 0`) **ONLY** when creating a brand-new `telemetry.db`. On restart against an existing populated `telemetry.db`, preserve existing `snapshot_meta`, run startup recovery/imports (and reset partial outage streaks), and republish `telemetry-ro.db`.
     - Bounded periodic cadence when dirty (default `metering.publish_interval_sec: 5`), paired with a bounded pending-journal check/import cadence (`5s`) plus live query read barriers before `GET /v1/quota` and `GET /v1/health` so ordinary CLI `hoopa sub add/update/remove` changes become visible immediately while the daemon runs.
     - Immediate publication after state transitions (quota ingestion, outage/recovery transition, rollback import, `POST /v1/health/check`, `POST /v1/notify/test`) and final publication during graceful `daemon stop` before releasing `.daemon.lock`.
     - **Immediate-publish failure rule**: Live SQLite commit in `telemetry.db` is authoritative for live operations. If immediate `telemetry-ro.db` backup/rename/dir-sync fails (e.g., transient `ENOSPC`), log a redacted warning, keep `roPublishDirty = true` for retry, and do **NOT** fail or repeat an already-completed live action (especially `POST /v1/notify/test` that already sent its POST!); instead return `"offline_snapshot_stale": true` in the live `200` (or `502` details) response.
   - **Zero-write pinned-inode reader contract**:
     - Offline readers verify home/state binding without creating any directory or file, using a dedicated owner-only read-only root opener (`O_RDONLY|O_NOFOLLOW`, accepting `0700` or read-only `0500` state dirs).
     - Open `<state>/telemetry-ro.db` via `unix.Openat(stateDirFD, "telemetry-ro.db", O_RDONLY|O_NOFOLLOW|O_CLOEXEC, 0)` and `Fstat` the FD to confirm `Uid == geteuid()`, `S_ISREG`, and `Mode & 0777 == 0600`.
     - **Direct verified-FD consumption (NEVER pathname reopen)**: Prefer a minimal read-only FD-backed SQLite VFS (`modernc.org/sqlite/vfs` reading strictly via `pread(2)` / `ReadAt` on the verified FD in `O(1)` memory independent of DB size and rejecting all write/create/WAL/SHM operations); if falling back to `sqlite3_deserialize(..., SQLITE_DESERIALIZE_READONLY)` on `:memory:`, bound the read strictly to `<= 64 MiB` (failing with `telemetry_snapshot_corrupt` / bounded size error if exceeded) with `PRAGMA temp_store=MEMORY`. Readers MUST **NEVER** pass `telemetry-ro.db` or `/proc/self/fd/<N>` to SQLite's default Unix VFS (whose `xFullPathname` resolves `/proc/self/fd/<N>` back to the replaceable filesystem pathname, exposing a TOCTOU inode swap across a concurrent `unix.Renameat`). Hold the verified FD open until SQLite closes (or until the bounded FD read completes for `deserialize`), then close it cleanly.
     - **Required concurrency test**: Implementation MUST include a deterministic test that pauses the offline reader immediately after `Fstat`, atomically replaces `<state>/telemetry-ro.db` with a newer published image (`commit_seq = N+1`) via `unix.Renameat`, resumes the reader, and proves it returns the **original** verified inode's `commit_seq = N` with **zero** reader filesystem writes (distinguishing the publisher's deliberate rename in the test).
   - **Offline state distinctions**:
     - Uninitialized/empty home (no `telemetry.db` and no `telemetry-ro.db`): return `has_observations: false`, `latest_observed_at: null`, `commit_seq: null`, `daemon_state: "unknown"`, exit `0`.
     - Initialized home (`telemetry.db` exists, `telemetry-ro.db` absent): return error `telemetry_snapshot_unavailable` (exit `1`) rather than silently reporting zero usage.
     - Corrupt `telemetry-ro.db`: return error `telemetry_snapshot_corrupt` (exit `1`).

---

## 2. SQLite Schema (`telemetry.db` & `telemetry-ro.db`, `schema_version = 1`, 20 Tables)

All SQLite timestamp columns are stored as **fixed-width 9-digit fractional UTC ISO-8601 strings** formatted with Go layout **`"2006-01-02T15:04:05.000000000Z"`** (exact 30-byte ASCII strings, zero-padded to 9 nanosecond digits, UTC only — paired with UTC `YYYY-MM-DD` day keys). Variable-width `time.RFC3339Nano` strings MUST NOT be written to indexed SQLite `TEXT` columns because ASCII `'.'` (`0x2E`) sorts before `'Z'` (`0x5A`), causing `"00:00:00.1Z"` to sort before `"00:00:00Z"`. Fixed-width 9-digit UTC strings are strictly chronologically sortable via SQLite `TEXT` comparisons (`<`, `<=`, `>=`, `>`, `BETWEEN`, `ORDER BY`) across all years `0001..9999` including whole-second boundaries, while remaining valid RFC3339Nano on decode. All byte counters and sums are non-negative `INTEGER` (`int64`, checked against `math.MaxInt64` before commit or estimate projection).

### 2.1 Snapshot Metadata & Offline Projections (`snapshot_meta`, `monitoring_config_snapshot`, `route_inventory_snapshot`, `subscription_health_state`)
- **`snapshot_meta`** (single row `id = 1`; created with `commit_seq = 0, has_observations = 0` ONLY on brand-new DB initialization):
  - `id INTEGER PRIMARY KEY CHECK (id = 1)`
  - `schema_version INTEGER NOT NULL` (`1`)
  - `commit_seq INTEGER NOT NULL` (monotonically incremented on every live telemetry write transaction)
  - `has_observations INTEGER NOT NULL` (`0` or `1`; DB-wide marker, while each API view computes its own per-view `has_observations` — e.g., `GET /v1/usage` requires `metering_started_at IS NOT NULL` so health-only records never fabricate measured `0` usage!)
  - `latest_observed_at TEXT` (nullable fixed-width 9-digit UTC timestamp)
  - `published_at TEXT` (nullable fixed-width 9-digit UTC timestamp stamped into backup image before rename)
  - `metering_started_at TEXT` (nullable fixed-width 9-digit UTC timestamp of first metering observation; any usage window starting before `metering_started_at` or quota baseline installed while `metering_started_at IS NULL` or `T < metering_started_at` marks coverage incomplete)
  - `metering_last_observed_at TEXT` (nullable fixed-width 9-digit UTC timestamp updated strictly on committed metering samples/ticks — NEVER by health, quota, or event writes — defining the upper verified metering coverage boundary so stale offline images or stopped collectors never mark unobserved future/trailing windows `complete`)
  - `detail_coverage_floor TEXT` (nullable fixed-width 9-digit UTC timestamp of earliest retained `meter_ticks` boundary after pruning; installing a baseline `T < detail_coverage_floor` deterministically sets `incomplete_coverage = 1`)
  - `retention_daily_floor TEXT` (nullable UTC `YYYY-MM-DD` earliest retained daily summary day after pruning; any usage/comparison window starting before `retention_daily_floor` marks `coverage = "incomplete"`)
- **`monitoring_config_snapshot`** (single row `id = 1`, updated on daemon startup, every `apply`/`core start`, and live `GET /v1/health`/`GET /v1/quota` read barrier when `config.yaml` changes so offline `health status` & `quota` reproduce monitoring flags, refresh interval / `snapshot_stale`, and thresholds cleanly):
  - `id INTEGER PRIMARY KEY CHECK (id = 1)`
  - `metering_enabled INTEGER NOT NULL`, `scheduled_refresh_enabled INTEGER NOT NULL`, `refresh_interval_sec INTEGER NOT NULL`, `outage_detection_enabled INTEGER NOT NULL`
  - `quota_warning_pct INTEGER NOT NULL`, `quota_critical_pct INTEGER NOT NULL`
  - `expiry_warning_days INTEGER NOT NULL`, `expiry_critical_days INTEGER NOT NULL`
  - `last_outage_round_at TEXT`, `last_direct_connectivity TEXT NOT NULL DEFAULT 'unknown'`
  - `updated_at TEXT NOT NULL`
- **`route_inventory_snapshot`** (synchronized on daemon startup, every settled `apply`/`rollback`/`core start`/`core stop`/isolation transition, AND on live `GET /v1/health` / `GET /v1/usage` read barrier merging desired unpublished & external routes from `config/routes.yaml` under `.config.lock` `LOCK_SH`):
  - `route_name TEXT PRIMARY KEY`, `route_type TEXT NOT NULL` (`"external"` | `"rule-routed"` | `"pinned"`)
  - `status TEXT NOT NULL`, `reason TEXT NOT NULL`, `updated_at TEXT NOT NULL`
- **`subscription_health_state`** (synchronized on daemon startup, periodic/read-barrier journal ingestion, and refresh so offline `quota` and `health status` reproduce `refresh_health` & `shared_multi_device` accurately, including legacy `v0.1` `never_fetched` state):
  - `registration_id TEXT PRIMARY KEY`
  - `subscription_name TEXT NOT NULL`, `active INTEGER NOT NULL DEFAULT 1` (`0` when removed/retired)
  - `source_type TEXT NOT NULL`, `shared_multi_device INTEGER` (nullable: `NULL` unknown, `1` true, `0` false)
  - `has_valid_cache INTEGER NOT NULL`, `last_valid_at TEXT`, `last_valid_sha256 TEXT NOT NULL DEFAULT ''`, `node_count INTEGER NOT NULL DEFAULT 0`
  - `last_attempt_at TEXT`, `last_status TEXT NOT NULL` (`"ok"` | `"refresh_failed"` | `"never_fetched"`), `last_error TEXT NOT NULL DEFAULT ''`
  - `userinfo_error TEXT NOT NULL DEFAULT ''`, `updated_at TEXT NOT NULL`

### 2.2 Metering Segments (`metering_segments`)
Continuous cumulative counter span bound to one verified managed proxy-core process:
- `segment_id INTEGER PRIMARY KEY AUTOINCREMENT`
- `boot_id TEXT NOT NULL`, `pid INTEGER NOT NULL`, `starttime INTEGER NOT NULL`
- `core_started_at TEXT NOT NULL`, `started_at TEXT NOT NULL`, `last_sample_at TEXT NOT NULL`
- `checkpoint_seq INTEGER NOT NULL` (optimistic CAS guard incremented on every committed tick)
- `last_upload_total INTEGER NOT NULL`, `last_download_total INTEGER NOT NULL`
- `upload_hwm INTEGER NOT NULL`, `download_hwm INTEGER NOT NULL` (per-direction monotonic replay fences!)
- `upload_continuous INTEGER NOT NULL`, `download_continuous INTEGER NOT NULL` (`1` = continuous, `0` = fenced after same-identity regression)
- `open_upload_gap_id INTEGER REFERENCES telemetry_gaps(gap_id)`, `open_download_gap_id INTEGER REFERENCES telemetry_gaps(gap_id)` (nullable pointers strictly to each direction's dedicated, zero-byte-payload `counter_regressed` gap row — NEVER bound to a measured downtime gap row — extended on every fenced tick or sub-fence decrease through fence clearance or segment close so multi-day regressions keep every intermediate day marked `incomplete` without perturbing any frozen downtime gap's measured endpoints!)
- `end_reason TEXT NOT NULL DEFAULT ''` (`""` active | `"core_restarted"` | `"core_stopped"` | `"core_replaced"`)
- `unseen_tail_unknown INTEGER NOT NULL DEFAULT 0` (`1` when replaced/crashed core had unobservable pre-exit traffic)

### 2.3 Connection High-Water Marks (`conn_checkpoints`)
Active connection tracking for the active segment (cleared on segment close or gap resume):
- `segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id) ON DELETE CASCADE`
- `conn_id TEXT NOT NULL`, `conn_start TEXT NOT NULL`
- `last_upload INTEGER NOT NULL`, `last_download INTEGER NOT NULL`
- `route_name TEXT NOT NULL`, `subscription_name TEXT NOT NULL`, `registration_id TEXT NOT NULL`
- `process_name TEXT NOT NULL`, `domain TEXT NOT NULL`, `node_name TEXT NOT NULL`, `traffic_class TEXT NOT NULL`
- `PRIMARY KEY (segment_id, conn_id, conn_start)`

### 2.4 Telemetry Gaps (`telemetry_gaps`)
Explicit collection-interruption or directional-discontinuity intervals queried directly by every reporting window:
- `gap_id INTEGER PRIMARY KEY AUTOINCREMENT`
- `segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id)`
- `start_at TEXT NOT NULL`, `end_at TEXT NOT NULL` (fixed-width 9-digit UTC timestamps; `start_at <= end_at`)
- `reason TEXT NOT NULL` (`"daemon_downtime"` | `"controller_unreachable"` | `"core_pre_adoption"` | `"core_replaced_tail"` | `"counter_regressed"` | `"clock_step"`)
- `continuous_upload INTEGER NOT NULL`, `continuous_download INTEGER NOT NULL` (`1` = exact continuous delta measured for that direction; `0` = unknown directional byte count)
- `start_upload_total INTEGER`, `end_upload_total INTEGER`, `gap_upload_bytes INTEGER` (exact delta when `continuous_upload == 1`; `null` when fenced without exceeding `upload_hwm` or for `core_replaced_tail`, or guaranteed-new rebound delta `snap - upload_hwm` when rebounding past `upload_hwm` across a gap while `continuous_upload == 0` keeps coverage incomplete)
- `start_download_total INTEGER`, `end_download_total INTEGER`, `gap_download_bytes INTEGER` (same per-direction rule for `download`)

### 2.5 Fine-Grained Ticks & Dimensional Usage Aggregates (`meter_ticks`, `usage_hourly`, `usage_daily`)
- **`meter_ticks`** (retained per configurable `metering.retention_hourly_days` [default `7`, min `1`, max `30`] AND never pruned newer than the oldest unacknowledged offline observation timestamp; pruning updates `snapshot_meta.detail_coverage_floor`):
  - `tick_id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `segment_id INTEGER NOT NULL REFERENCES metering_segments(segment_id)`
  - `started_at TEXT NOT NULL`, `observed_at TEXT NOT NULL` (exact interval `[prev_sample_at, now]`, `started_at <= observed_at`)
  - `registration_id TEXT NOT NULL` (`""` for core-level unattributed / direct ticks)
  - `proxied_upload INTEGER NOT NULL DEFAULT 0`, `proxied_download INTEGER NOT NULL DEFAULT 0`
  - `core_unattributed_upload INTEGER NOT NULL DEFAULT 0`, `core_unattributed_download INTEGER NOT NULL DEFAULT 0`
  - `sampling_ambiguous INTEGER NOT NULL DEFAULT 0`
  - Index: `(registration_id, started_at, observed_at)`.
- **`usage_hourly`** (retained per configurable `metering.retention_hourly_days` [default `7`, min `1`, max `30`]; `bucket_hour TEXT NOT NULL` = **`YYYY-MM-DDTHH:00:00.000000000Z`**, fixed-width 9-digit fractional UTC matching the §2 timestamp invariant):
  - `(bucket_hour, dimension, dim_key, traffic_class, registration_id)` `PRIMARY KEY`
  - `dimension TEXT NOT NULL` ∈ `{"total", "route", "subscription", "process", "domain", "node"}`
  - `dim_key TEXT NOT NULL`, `registration_id TEXT NOT NULL`
  - `traffic_class TEXT NOT NULL CHECK (traffic_class IN ('proxied', 'direct', 'unattributed', 'overflow'))` (strictly 3 non-overflow stored classes + 1 overflow class; `"unknown"` is strictly a query-time projection for external routes or missing attribution and NEVER stored as a row!)
  - `upload_bytes INTEGER NOT NULL`, `download_bytes INTEGER NOT NULL`, `sampling_ambiguous INTEGER NOT NULL DEFAULT 0`
- **`usage_daily`** (retained per configurable `metering.retention_daily_days` [default `93` completed UTC days + today — guaranteeing two complete prior calendar months on every date including March 31 and January 1; min `62`, with pruning updating `snapshot_meta.retention_daily_floor` so operator overrides mark truncated comparison periods `incomplete`]; `utc_day TEXT NOT NULL` = `YYYY-MM-DD`):
  - `(utc_day, dimension, dim_key, traffic_class, registration_id)` `PRIMARY KEY`
  - `dimension TEXT NOT NULL`, `dim_key TEXT NOT NULL`, `traffic_class TEXT NOT NULL`, `registration_id TEXT NOT NULL` (inheriting the exact `usage_hourly` `dimension` and `traffic_class` enum constraints)
  - `upload_bytes INTEGER NOT NULL`, `download_bytes INTEGER NOT NULL`
  - `sampling_ambiguous INTEGER NOT NULL DEFAULT 0`, `overflow_truncated INTEGER NOT NULL DEFAULT 0`
- **Bounded Streaming Volume-Ordered Cardinality Overflow Cap (Irreversible Historical Folding)**: Per `(utc_day, dimension)` (for `dimension != "total"`), enforce a cap of **at most `K` distinct non-overflow `(dim_key, registration_id)` pairs plus one `"other"` (`traffic_class = "overflow"`, `registration_id = ""`) overflow entry** (`K = metering.max_cardinality_per_day`, default `1000`; since each retained pair spans at most the non-overflow `traffic_class` values `proxied|direct|unattributed`, physical rows per `(utc_day, dimension)` stay strictly bounded by `<= 3*K + 1`) inside `CommitTickTx`: when the union of currently retained non-overflow `(dim_key, registration_id)` pairs plus the current tick's pairs exceeds `K`, sum each pair's `(upload_bytes + download_bytes)` **across all of its non-overflow `traffic_class` rows** on that `utc_day` and rank all candidate pairs strictly by **`(pair_total_bytes DESC, dim_key ASC, registration_id ASC)`** (highest retained pair volume wins; lexicographic tie-break guarantees identical results regardless of tick input or map iteration order!). For the top `K` retained pairs, preserve all of their non-overflow `traffic_class` rows intact; for every evicted/excess lower-volume pair outside the top `K`, fold **all** of its `traffic_class` rows **irreversibly** into `(dim_key = "other", traffic_class = "overflow", registration_id = "")` consistently across **both** `usage_daily` and that `utc_day`'s `usage_hourly` rows (preserving `sampling_ambiguous` via logical OR and deleting all evicted class rows), while setting `overflow_truncated = 1` on the day's `"total"` row. **Disclosed bounded-streaming semantics**: once historical bytes are folded into `other`, they are not retroactively reconstructed if a previously folded key receives additional traffic in a later tick/hour — in that later tick, only the key's new tick delta competes against the currently retained top `K` (entering the top `K` with its post-fold delta if it outranks the lowest retained pair, or folding cleanly into `other`), while keeping cumulative daily/hourly byte totals 100% exact and per-`registration_id` `quota_accumulators` completely unaffected.

### 2.6 Publication Provenance (`publication_provenance`)
Durably fed via `<state>/pending-events/pub-<tx_id>.json` written inside `finalizeCommittedTx` (referencing immutable `<state>/provenance/<provenance_id>.json` — where `provenance_id` is the SHA-256 of canonical provenance JSON covering `snapshot_id`, sorted `subscriptions[]` retaining declared `registration_id`, and `routes[]`, completely independent of `v0.1`'s content-only `snapshot_id`!):
- `publication_seq INTEGER PRIMARY KEY AUTOINCREMENT`
- `tx_id TEXT NOT NULL UNIQUE` (idempotency guard on crash replay!)
- `generation INTEGER NOT NULL`, `snapshot_id TEXT NOT NULL`, `provenance_id TEXT NOT NULL`, `published_at TEXT NOT NULL`
- `provenance_known INTEGER NOT NULL` (`1` normal; `0` for legacy `v0.1` adoption when `state.json` has `active_provenance_id == ""`)
- `subscriptions_json TEXT NOT NULL` (JSON array of `{name, registration_id, payload_sha256, all_nodes[]}`)
- `routes_json TEXT NOT NULL` (JSON array of `{name, type, empty_rejected, eligible_candidates[]}`)
- **Active/LKG Binding & Zero-Reload Provenance-Only Settlement**:
  - `store.RuntimeState` (`<state>/state.json`) adds strictly internal `omitempty` fields `active_provenance_id` and `lkg_provenance_id` (zero change to `GET /v1/status` or `v0.1` `manifest.json`/`sha256sums`); `store.ApplyTransaction` (`<state>/apply-tx.json`) adds `candidate_provenance_id` and `previous_lkg_provenance_id`.
  - When a healthy `apply` produces an identical `snapshot_id` (`manifest.SnapshotID == s.current.ActiveSnapshotID && len(plan.replay) == 0`) — for example after desired-route edit → `sub remove` → identical `sub add` → restore route → `apply` — BOTH `planApply` AND `publishApply` treat it as `noop` **ONLY** when `candidate_provenance_id == s.current.ActiveProvenanceID`. If `candidate_provenance_id != s.current.ActiveProvenanceID`, `planApply` stays in `v0.1`'s existing **`metadata_only`** mode and `publishApply` commits `outcome = "applied"`: executing **zero Mihomo reloads and zero Mihomo restarts** (`starts: 0, reloads: 0`), staging `<state>/provenance/<candidate_provenance_id>.json`, advancing `state.json` (`generation`, `active_provenance_id`, `lkg_provenance_id`), and writing `<state>/pending-events/pub-<tx_id>.json` inside `finalizeCommittedTx` before `(W3)` unlink!
  - On automatic or startup-recovered rollback to LKG, `state.json` restores `active_snapshot_id = tx.PreviousLKGID` AND `active_provenance_id = tx.PreviousLKGProvenanceID` (keeping `lkg_provenance_id` intact), and `finalizeCommittedTx` writes both `pub-<tx_id>.json` (for the restored LKG `provenance_id`, or `provenance_known: false` if `""`) and `rollback-<tx_id>.json`. Both `core_start` (activating fresh desired inputs OR activating a retained LKG, including legacy `""` unknown provenance) and `core_restart` similarly initialize/preserve/restore `active_provenance_id` / `lkg_provenance_id`, emit `pub-<tx_id>.json`, and synchronize `route_inventory_snapshot`.

### 2.7 Dual-Source Quota Snapshots & Accumulators (`quota_ingest_cursors`, `quota_snapshots`, `quota_accumulators`)
- **`quota_ingest_cursors`**:
  - `registration_id TEXT PRIMARY KEY`, `subscription_name TEXT NOT NULL`, `retired INTEGER NOT NULL DEFAULT 0`
  - `last_ingested_seq INTEGER NOT NULL DEFAULT 0`
- **`quota_snapshots`** (one row per accepted observation with valid `upload` and `download`):
  - `snapshot_row_id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `registration_id TEXT NOT NULL`, `subscription_name TEXT NOT NULL`
  - `attempt_seq INTEGER NOT NULL`, `fetched_at TEXT NOT NULL` (fixed-width 9-digit UTC string captured on HTTP `200` header receipt)
  - `billing_cycle_id INTEGER NOT NULL`, `inferred_cycle_reset INTEGER NOT NULL DEFAULT 0`
  - `provider_upload INTEGER NOT NULL`, `provider_download INTEGER NOT NULL`
  - `provider_total INTEGER` (nullable → `unknown`), `provider_expire TEXT` (nullable fixed-width 9-digit UTC string → `unknown`)
  - `UNIQUE (registration_id, attempt_seq)`
- **`quota_accumulators`** (exact per-`registration_id` post-baseline — or lifetime before first baseline — local uniquely-attributable counters, immune to display overflow & detail pruning):
  - `registration_id TEXT PRIMARY KEY`
  - `active_snapshot_row_id INTEGER REFERENCES quota_snapshots(snapshot_row_id)` (`NULL` before first valid provider baseline → still tracks lifetime `raw_local_*`!)
  - `billing_cycle_id INTEGER NOT NULL DEFAULT 0`
  - `local_proxied_upload INTEGER NOT NULL DEFAULT 0`, `local_proxied_download INTEGER NOT NULL DEFAULT 0`
  - `incomplete_coverage INTEGER NOT NULL DEFAULT 0`
  - `last_evaluated_quota_state TEXT NOT NULL DEFAULT 'unknown'`
  - `last_evaluated_expiry_state TEXT NOT NULL DEFAULT 'unknown'`
- **Unified Strictly-After Order-Invariant Baseline Cut Rule** (identical for ticks committed **before** baseline installation AND ticks committed **after** baseline installation, matching `FR-007` "strictly after"):
  Let `T = baseline.fetched_at` (fixed-width 9-digit UTC string). For EVERY meter tick `[started_at, observed_at]` (`started_at <= observed_at`), classify by one total, pairwise-disjoint 3-way partition:
  1. **Wholly strictly after (`started_at > T`)**: If `tick.registration_id == R`, add uniquely attributable `(proxied_upload, proxied_download)` to `quota_accumulators` (checked `int64`); if `core_unattributed_upload > 0 || core_unattributed_download > 0 || sampling_ambiguous == 1`, set `incomplete_coverage = 1`.
  2. **Wholly strictly before (`observed_at < T`)**: Ignore for baseline `T` (already reflected in provider snapshot at `T`; adds `0` bytes and does not taint coverage).
  3. **Boundary-touching or straddling (`started_at <= T AND observed_at >= T`, covering `[T, T]`, `[T-1, T]`, `[T, T+1]`, and `[T-1, T+1]`)**: Add **`0`** bytes (equal wall-clock timestamps do not prove ordering relative to `T`, and straddling ticks are never prorated); if `tick.registration_id == R && (proxied_upload > 0 || proxied_download > 0)` OR `(core_unattributed_upload > 0 || core_unattributed_download > 0 || sampling_ambiguous == 1)`, **ALWAYS set `incomplete_coverage = 1`**!
  - Equivalently, core-level unattributed/ambiguous ticks taint `incomplete_coverage = 1` whenever **`observed_at >= T`** (identical across replay and live paths!).
  - Inside the single SQLite transaction installing a new accepted baseline `T`: replay all retained `meter_ticks` through rules (1)–(3) above, AND set `incomplete_coverage = 1` if ANY of: (a) `snapshot_meta.metering_started_at IS NULL OR T < snapshot_meta.metering_started_at` (baseline predates the first verified metering observation or metering has not yet started!), (b) `snapshot_meta.detail_coverage_floor IS NOT NULL AND T < snapshot_meta.detail_coverage_floor` (late baseline predating pruned ticks!), (c) any `telemetry_gaps` row has `end_at >= T`, OR (d) active `publication_provenance.provenance_known == 0`.
  - On every subsequent live metering tick `[started_at, observed_at]`: if `active_snapshot_row_id IS NULL`, add uniquely attributed `proxied` bytes for `R` to lifetime `quota_accumulators`; otherwise apply the **exact same** rules (1)–(3) against active `T = baseline.fetched_at` (plus setting `incomplete_coverage = 1` if a gap with `end_at >= T` or `provenance_known == 0` occurs).
  - **Required order-invariance & first-observation tests**: Verify identical `local_proxied_*` and `incomplete_coverage` whether a tick commits before or after baseline installation across `[T, T]`, `[T-1, T]`, `[T, T+1]`, straddling a whole-second boundary (`...00:00:00.000000000Z` vs `...00:00:00.100000000Z`), baseline installed before metering starts (`metering_started_at IS NULL`), late ingestion of a baseline predating `metering_started_at` (`T < metering_started_at`), late baseline `T < detail_coverage_floor`, and backward clock step.

### 2.8 Health & Outage Evaluation State (`outage_state`, `outage_rounds`)
- **`outage_state`**:
  - `scope_kind TEXT NOT NULL` (`"route"` | `"subscription"`), `scope_name TEXT NOT NULL` (route name for `"route"`; immutable **`registration_id`** for `"subscription"` so same-name re-registration never inherits a retired subscription's open outage!)
  - `PRIMARY KEY (scope_kind, scope_name)`
  - `availability_state TEXT NOT NULL` (`"healthy"` | `"degraded"` | `"outage"` | `"indeterminate"` | `"unknown"` | `"ineligible"`)
  - `reason TEXT NOT NULL DEFAULT ''`, `epoch_key TEXT NOT NULL DEFAULT ''`
  - `consecutive_fail_rounds INTEGER NOT NULL DEFAULT 0`
  - `first_fail_round_at TEXT` (nullable), `last_fail_round_at TEXT` (nullable)
  - `last_round_id INTEGER REFERENCES outage_rounds(round_id)` (nullable), `last_probe_at TEXT` (nullable)
- **`outage_rounds`** (retained per configurable `metering.retention_hourly_days` [default `7` days], never pruning a row referenced by any active `outage_state.last_round_id`):
  - `round_id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `trigger_kind TEXT NOT NULL` (`"scheduled"` | `"followup"` | `"manual"` | `"startup_reset"`)
  - `started_at TEXT NOT NULL`, `completed_at TEXT` (nullable until round finishes)
  - `epoch_key TEXT NOT NULL`, `qualifying_targets_json TEXT NOT NULL`
  - `execution_status TEXT NOT NULL` (`"completed"` | `"skipped_capacity"` | `"interrupted"` | `"epoch_changed"`)
  - `direct_check_outcome TEXT NOT NULL` (`"ok"` | `"local_network_loss"` | `"insufficient_targets"` | `"not_run"`)
  - `outcome TEXT NOT NULL` (`"completed"` | `"local_network_loss"` | `"insufficient_targets"` | `"skipped_capacity"` | `"interrupted"` | `"epoch_changed"`)

| Condition | `execution_status` | `direct_check_outcome` | `outcome` (Persisted & API Wire) | Streak / Alert Effect |
| --- | --- | --- | --- | --- |
| `>= 2` distinct qualifying targets passed direct check (HTTP `200`/`204`, zero redirects) AND full candidate matrix completed on unchanged epoch with no cadence overlap | `"completed"` | `"ok"` | `"completed"` | Evaluate route & subscription verdicts atomically |
| Direct check finished with `0` passing targets | `"completed"` | `"local_network_loss"` | `"local_network_loss"` | Skip candidate probes, reset all partial streaks, `0` alerts |
| Direct check finished with `1` distinct qualifying target (`< 2`) | `"completed"` | `"insufficient_targets"` | `"insufficient_targets"` | Skip candidate probes, reset all partial streaks, `0` alerts |
| Overlapping scheduled tick skipped because another round is active (`roundActive == true`, pre-direct check under `outageCommitMu`) | `"skipped_capacity"` | `"not_run"` | `"skipped_capacity"` | Incoming tick immediately sets `overlapSeen = true`, persists this skipped row, and resets all partial streaks to `0`, `0` alerts |
| Active round suppressed at `outageCommitMu` commit because `overlapSeen == true` (unchanged epoch; preserves actual `round.directOutcome` ∈ `{"ok", "local_network_loss", "insufficient_targets", "not_run"}`) | `"skipped_capacity"` | `"ok"` / `"local_network_loss"` / `"insufficient_targets"` / `"not_run"` | `"skipped_capacity"` | Active round commits `skipped_capacity / round.directOutcome / skipped_capacity` (also returned in HTTP `200` `outage_round` for manual checks), suppresses verdict (`0` opening events, `0` deliveries), keeps streaks `0` |
| Any bounded wave (`<= min(probe.concurrency, 32)`) could not reserve capacity (`interactiveWaiters > 0`, `budgetDirty`/`budgetSealed`, or `in_flight + orphaned + wave_size > 32`) | `"skipped_capacity"` | `"ok"` | `"skipped_capacity"` | Abort remaining waves, reset all partial streaks, `0` alerts (incomplete matrices never open outages) |
| Context cancelled, round deadline exceeded, daemon draining, or Mihomo `ControllerError` (transport/500/401/malformed JSON) during round | `"interrupted"` | `"ok"` or `"not_run"` | `"interrupted"` | Abort round, reset all partial streaks, `0` alerts |
| `core_id`, `publication_seq`, `candidate_digest`, or `sorted_targets_digest` (`epoch_key`) changed or began changing before `outageCommitMu` commit (`startChanging || epochChanging > 0 || epochVersion != startEpochVersion || currentEpochKey != startEpochKey || dbMaxPubSeq != startPublicationSeq`) | `"epoch_changed"` | `"ok"` / `"local_network_loss"` / `"insufficient_targets"` / `"not_run"` | `"epoch_changed"` | Discard stale results preserving actual `round.directOutcome` (highest precedence over overlap, diagnostic outcomes & verdicts at commit!), reset all partial streaks, `0` opening events, `0` deliveries |

### 2.9 Durable Incidents, Replay Ledger, Events & Channel Deliveries (`incidents`, `incident_observations`, `events`, `channel_deliveries`)
- **`incidents`**:
  - `occurrence_id TEXT PRIMARY KEY`, `incident_key TEXT NOT NULL`, `event_type TEXT NOT NULL`, `severity TEXT NOT NULL`
  - `scope_kind TEXT NOT NULL`, `scope_name TEXT NOT NULL` (route name for `"route"`, `registration_id` for `"subscription"`, `"core"` for `"core"`), `affected_routes_json TEXT NOT NULL`
  - `state TEXT NOT NULL` (`"open"` | `"resolved"` | `"superseded"` | `"completed"`)
  - `superseded_by_occurrence_id TEXT` (nullable)
  - `occurrence_count INTEGER NOT NULL DEFAULT 1`, `last_source_key TEXT NOT NULL`
  - `first_seen_at TEXT NOT NULL`, `last_seen_at TEXT NOT NULL`, `resolved_at TEXT` (nullable)
  - Partial unique index: `CREATE UNIQUE INDEX idx_incidents_open ON incidents(incident_key) WHERE state = 'open';`
- **`incident_observations`** (logical-incident-scoped replay ledger checked **before** selecting or creating any occurrence, preventing BOTH same-occurrence replay `open(A) → continue(B) → replay(A)` AND cross-recovery replay `open(A) → continue(B) → recover → replay(B)` from inflating `occurrence_count`, mutating severity/timestamps, or falsely opening a second occurrence; cascaded strictly when its closed parent incident expires past `retention_events_days`):
  - `incident_key TEXT NOT NULL`
  - `source_key TEXT NOT NULL`
  - `occurrence_id TEXT NOT NULL REFERENCES incidents(occurrence_id) ON DELETE CASCADE`
  - `observed_at TEXT NOT NULL` (fixed-width 9-digit UTC timestamp)
  - `PRIMARY KEY (incident_key, source_key)`
- **`events`**:
  - `event_seq INTEGER PRIMARY KEY AUTOINCREMENT`, `event_id TEXT NOT NULL UNIQUE`, `source_key TEXT NOT NULL UNIQUE`
  - `occurrence_id TEXT REFERENCES incidents(occurrence_id)`
  - `transition TEXT NOT NULL` (`"opened"` | `"escalated"` | `"recovered"` | `"superseded"` | `"completed"` | `"test"`)
  - `event_type TEXT NOT NULL`, `severity TEXT NOT NULL`, `scope_kind TEXT NOT NULL`, `scope_name TEXT NOT NULL`
  - `summary TEXT NOT NULL`, `context_json TEXT NOT NULL`
  - `diagnostic_command TEXT NOT NULL` (runnable `v0.2` CLI command), `doctor_command TEXT NOT NULL` (planned `hoopa doctor` entry point)
  - `created_at TEXT NOT NULL`
  - Structural transition uniqueness index: `CREATE UNIQUE INDEX idx_events_occ_transition ON events(occurrence_id, transition) WHERE occurrence_id IS NOT NULL AND transition IN ('opened', 'recovered', 'superseded');`
- **`channel_deliveries`** (retained per configurable `metering.retention_events_days` [default `90`, `7..365`]; pruning MUST retain the full transitive dependency closure of every open `incidents` row and every non-terminal `pending`/`in_flight` delivery, including its opening `events` row and `predecessor_delivery_id` chain!):
  - `delivery_id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `event_id TEXT NOT NULL REFERENCES events(event_id)`
  - `channel_instance_id TEXT NOT NULL`, `channel_name TEXT NOT NULL`, `channel_type TEXT NOT NULL`
  - `predecessor_delivery_id INTEGER REFERENCES channel_deliveries(delivery_id)` (nullable)
  - `frozen_target_json TEXT NOT NULL` (complete immutable delivery snapshot computed at enqueue time: non-secret origin `scheme://host:port`, `preset`, `custom_body_template` [for `custom`], `telegram_chat_id` [for `telegram`], `fetch` [`mode`, `route`], `allow_insecure_loopback`, `timeout_ms`, `send_recovery` [bool], secret-file paths, AND SHA-256 content digests `url_file_sha256` / `secret_file_sha256` / `headers_file_sha256`; disabling or editing a channel later never alters queued deliveries or sends old incidents to a new recipient!)
  - `status TEXT NOT NULL` (`"pending"` | `"in_flight"` | `"confirmed"` | `"failed"` | `"dropped"` | `"unconfirmed"`)
  - `claim_token TEXT NOT NULL DEFAULT ''` (fenced completion guard)
  - `attempt_count INTEGER NOT NULL DEFAULT 0`, `max_attempts INTEGER NOT NULL`
  - `ambiguity_flag INTEGER NOT NULL DEFAULT 0` (sticky `1` ONLY when remote acceptance cannot be determined — i.e., `wroteAnyByte == true` with post-write EOF/reset/timeout/truncated or unreadable acknowledgement body, OR an `in_flight` claim expires / recovers after daemon crash [even if crash occurred pre-write]; NEVER set by definitive pre-write failures, secret-digest mismatch, blocked redirects, definitive non-2xx HTTP replies, or parsed DingTalk `errcode != 0`)
  - `next_attempt_at TEXT` (nullable), `lease_until TEXT` (nullable), `completed_at TEXT` (nullable)
  - `last_http_status INTEGER` (nullable), `last_error TEXT NOT NULL DEFAULT ''` (redacted)
  - `UNIQUE (event_id, channel_instance_id)`

---

## 3. Core State Machines & Invariants

### 3.1 Directional Tick, Counter Regression & Gap Reconciliation State Machine

```text
Live Tick (core_id, snap, pub_seq_before, pub_seq_after)
  ├── Missing/invalid JSON counter fields → reject sample (0 DB mutation) AND latch in-memory interruption flag so next valid sample materializes a controller_unreachable gap [prev.last_sample_at, now]!
  ├── Backward wall clock (now < prev.last_sample_at) → clamp interval to avoid started_at > observed_at and record clock_step gap (marking quota incomplete_coverage=1)
  ├── core_id != active_segment.core_id
  │     ├── Close prior active segment (end_reason="core_replaced", unseen_tail_unknown=1; extend any open_upload_gap_id/open_download_gap_id end_at through old.last_sample_at and clear open_*_gap_id)
  │     ├── ALWAYS insert core_replaced_tail gap [old.last_sample_at, new.core_started_at] (continuous_upload=0, continuous_download=0, gap_*=null) so windows containing that day explicitly mark coverage="incomplete" even if the new core starts at 0 bytes!
  │     ├── Open new segment (checkpoint_seq=1, last=snap, hwm=snap, continuous=1/1, open_*_gap_id=NULL; initialize snapshot_meta.metering_started_at if NULL)
  │     └── If snap.up > 0 || snap.down > 0 → insert continuous core_pre_adoption gap [new.core_started_at, now] (unattributed)
  └── core_id == active_segment.core_id
        ├── Gap detected (resuming after daemon restart, controller outage, or latched invalid sample):
        │     ├── Insert ONE IMMUTABLE/FROZEN downtime/interruption telemetry_gaps row [prev.last_sample_at, now] (NEVER mutated or extended later, preserving its exact measured continuous directional deltas inside its original day/window!), evaluating each direction D ∈ {upload, download} independently across 4 exhaustive, mutually exclusive branches:
        │     │     ├── Branch A (D_continuous==1 && snap[D] >= D_hwm) → frozen gap gets gap_bytes[D] = snap[D] - D_hwm, continuous[D]=1; D_hwm = last[D] = snap[D]
        │     │     ├── Branch B (snap[D] < D_hwm) → frozen gap gets continuous[D]=0, gap_bytes[D]=null; set D_continuous=0, last[D]=snap[D] (keep D_hwm fence!). Separately track direction D's open regression span: if open_<D>_gap_id != NULL, reuse & extend its end_at=now; else insert a SEPARATE dedicated zero-byte counter_regressed row [now, now] (continuous[D]=0, gap_bytes[D]=null; opposite direction O: continuous[O]=1, gap_bytes[O]=0) and bind open_<D>_gap_id to THAT dedicated row (NEVER binding open_<D>_gap_id to the frozen downtime row!)
        │     │     ├── Branch C (D_continuous==0 && snap[D] == D_hwm) → frozen gap gets continuous[D]=0, gap_bytes[D]=null; keep D_continuous=0 & D_hwm fence, extend dedicated open_<D>_gap_id.end_at=now, last[D]=snap[D], book 0 bytes (independent of opposite direction; next tick at D_hwm+10 books exact 10!)
        │     │     └── Branch D (D_continuous==0 && snap[D] > D_hwm) → frozen gap gets gap_bytes[D] = snap[D] - D_hwm (guaranteed-new rebound delta above fence), continuous[D]=0 (gap started fenced so enclosing window coverage stays incomplete!); extend dedicated open_<D>_gap_id.end_at=now and clear open_<D>_gap_id=NULL; D_hwm = last[D] = snap[D], restore D_continuous=1 for future ticks
        │     └── Rebaseline conn_checkpoints from snap.connections (0 retroactive conn attribution)
        └── Normal tick (evaluated independently per direction D ∈ {upload, download}; if pub_seq_after != pub_seq_before, preserve established conn_checkpoints registration attribution for previously tracked connections and classify newly seen connections & residual core bytes as unattributed with sampling_ambiguous=1!):
              ├── Case 1: snap[D] < last[D] (same-identity regression, e.g. Mon 100 -> 40, or further sub-fence dip 40 -> 20)
              │     └── Keep segment; set D_continuous=0, last[D]=snap[D] (keep D_hwm=100 replay fence!). If open_<D>_gap_id != NULL, reuse & extend its end_at = now; else insert a dedicated zero-byte counter_regressed gap [prev.last_sample_at, now] (continuous[D]=0, gap[D]=null; opposite direction O: continuous[O]=1, gap[O]=0) and bind open_<D>_gap_id to it while opposite direction stays continuous!
              ├── Case 2: D_continuous == 0 && snap[D] <= D_hwm (still fenced, e.g. Tue 40 -> 80)
              │     └── Book 0 bytes for D, update last[D]=snap[D], keep D_hwm=100 fence, AND extend dedicated open_<D>_gap_id.end_at = now so EVERY intermediate day (e.g. Tuesday!) and quota baseline T <= now sees the active discontinuity and stays coverage="incomplete" without ever touching any frozen downtime row!
              ├── Case 3: D_continuous == 0 && snap[D] > D_hwm (rebound past fence, e.g. Wed 80 -> 110)
              │     └── Extend dedicated open_<D>_gap_id.end_at = now and clear open_<D>_gap_id = NULL, book Δcore[D] = snap[D] - D_hwm (= 10, NEVER 70!) as unattributed, advance D_hwm=110, last[D]=110, restore D_continuous=1 (the complete multi-day discontinuity interval remains permanently recorded while any Monday downtime row stays frozen in Monday!)
              └── Case 4: D_continuous == 1 && snap[D] >= last[D] (normal monotonic tick)
                    ├── Δcore[D] = snap[D] - last[D]; advance D_hwm = last[D] = snap[D]
                    ├── Compute Σ Δconn[D] from matching (conn_id, conn_start) with monotonic counters (pre-existing first sighting sets baseline)
                    ├── If Σ Δconn[D] <= Δcore[D] → book classified deltas + residual (Δcore[D] - Σ Δconn[D]) as unattributed
                    └── If Σ Δconn[D] > Δcore[D]  → book Δcore[D] as unattributed (sampling_ambiguous=1), advance conn hwm, carry 0 credit
  └── Commit ALL segment/checkpoint/gap/tick/hourly/daily/quota_accumulator/snapshot_meta (initializing metering_started_at on first sample and advancing metering_last_observed_at monotonically on every committed metering sample!) writes in ONE atomic SQLite transaction (CommitTickTx)!
```

### 3.2 Outage Scheduling, Probe Reserve & Verdict State Machine

```text
Serialization: outageCommitMu (+ outageCond) provides ONE single atomic ordering point for outage round admission, epoch invalidation fencing, scheduled overlap handling, and local SQLite round commit (strictly outside runtimeMu/.config.lock/probeBudgetMu and NEVER held across direct checks or candidate probe network I/O).
Scheduling & Startup Reset:
  - Daemon startup (even when re-adopting the same surviving core) OR missed scheduled round (now - last_fail_round_at > confirmation_window_sec, or scheduled gap > 2 * active_cadence while in a partial streak): reset ALL partial streaks (0 < consecutive_fail_rounds < min_consecutive_rounds) to 0 (recording trigger_kind="startup_reset" / missed-round reset while leaving already-open outages open).
  - Steady-state cadence: health.outage.interval_sec (default 300s).
  - Confirmation follow-up cadence: whenever ANY eligible route or subscription has 0 < consecutive_fail_rounds < min_consecutive_rounds,
    schedule the next round end-to-start after health.outage.reprobe_interval_sec (default 30s; validated strictly reprobe_interval_sec*(min_consecutive_rounds-1) < confirmation_window_sec so positive-duration rounds can confirm within the window!).
  - Round deadline: bounded by min(max(timeout_ms * 4, 30s), confirmation_window_sec); exceeding deadline cancels in-flight probes and settles outcome="interrupted".
  - Common ordering point for epoch changes & verdict commits (zero lock nesting, zero race between final check and SQLite commit, zero stale-key publish on out-of-order completion):
    - Under `outageCommitMu`, maintain `epochVersion uint64`, `epochChanging int`, three per-component authoritative slots — `(coreAuthSeq, coreID)`, `(pubAuthSeq, publicationSeq, candidateDigest)`, `(targetsAuthSeq, sortedTargetsDigest)` — and derived `currentEpochKey = SHA-256(coreID + publicationSeq + candidateDigest + sortedTargetsDigest)`.
    - Before ANY epoch-mutating operation (`apply`, `rollback`, `core start`/`restart`/`stop`, `publication_provenance` import, or reload of `health.outage.targets[]`) acquires `runtimeMu`/`.config.lock`/`probeBudgetMu`, it calls `BeginEpochChange()`: acquire `outageCommitMu` → `epochChanging++`, `epochVersion++` → release `outageCommitMu`. While holding the component's exclusive in-process authoritative lock (`runtimeMu` for `coreID`, SQLite `writerDB` tx for `(publicationSeq, candidateDigest)`, serialized `targetsReloadMu` + `.config.lock` for `sortedTargetsDigest`), it mints a strictly monotonic per-component `authSeq` alongside the installed value, then releases that lock and calls `EndEpochChange(component, authSeq, value)`: acquire `outageCommitMu` → `epochChanging--`, `epochVersion++`, update that component **iff `authSeq > lastAppliedSeq[component]`** (preventing an older paused mutation that resumes later from overwriting a newer settled key!), recompute `currentEpochKey`, and release `outageCommitMu`! (Zero nesting with `runtimeMu`/`.config.lock`/`probeBudgetMu`; both target-only changes and publication/core changes linearize strictly at `outageCommitMu`!)
  - Single-ordering-point overlap, epoch-fence & round-completion protocol (zero TOCTOU between final check and SQLite commit):
    1. Start round: under `outageCommitMu`, wait on `outageCond` if manual check and `roundActive == true` (or if scheduled tick arrives while `roundActive == true`, go to step 2); capture `(startEpochVersion = epochVersion, startEpochKey = currentEpochKey, startChanging = epochChanging > 0, startPublicationSeq)`, set `roundActive = true`, `overlapSeen = false`, release `outageCommitMu`, and execute ALL direct checks + bounded candidate probes outside `outageCommitMu`.
    2. Scheduled tick arriving while `roundActive == true` (including when an active round is paused anywhere between its final probe and SQLite commit!): acquire `outageCommitMu` (uncontended while probes run; briefly serialized if commit is in flight) → if `roundActive` is STILL true, set `overlapSeen = true`, immediately commit a `skipped_capacity / not_run / skipped_capacity` row in `outage_rounds` resetting ALL partial streaks to `0` in `outage_state`, release `outageCommitMu`, and return; if `roundActive` already became false (the prior round genuinely committed before this tick linearized), start a fresh non-overlapping round!
    3. Active round commit: acquire `outageCommitMu` → evaluate 4 exhaustive, mutually exclusive branches inside the SAME ordering lock + SQLite transaction (also verifying SQLite `SELECT COALESCE(MAX(publication_seq), 0) FROM publication_provenance == startPublicationSeq`):
       - Branch 1 (Epoch changed — highest precedence!): if `startChanging || epochChanging > 0 || epochVersion != startEpochVersion || currentEpochKey != startEpochKey || dbMaxPubSeq != startPublicationSeq` → commit the active round's `outage_rounds` row as `(execution_status="epoch_changed", direct_check_outcome=round.directOutcome, outcome="epoch_changed")`, reset ALL partial streaks to `0`, emit `0` opening events & `0` deliveries!
       - Branch 2 (Overlap suppressed): else if `overlapSeen == true` → commit the active round's `outage_rounds` row as `(execution_status="skipped_capacity", direct_check_outcome=round.directOutcome, outcome="skipped_capacity")` (preserving actual `round.directOutcome`: `"ok"` if direct checks passed, `"not_run"` if interrupted before direct checks completed, or direct failure outcome if direct checks failed), keep ALL partial streaks at `0`, emit `0` opening events & `0` deliveries (and return this exact `outage_round` tuple to manual callers!).
       - Branch 3 (Non-qualifying diagnostic execution outcome): else if `round.executionStatus != "completed" || round.directOutcome != "ok"` → commit the **exact execution tuple actually produced** (`completed/local_network_loss/local_network_loss`, `completed/insufficient_targets/insufficient_targets`, `skipped_capacity/ok/skipped_capacity` [wave capacity skip], or `interrupted/{ok|not_run}/interrupted`), reset ALL partial streaks to `0`, emit `0` opening events & `0` deliveries (NEVER evaluate verdicts!), and return that exact `outage_round` tuple to manual callers!
       - Branch 4 (Qualifying completed matrix ONLY): else (`round.executionStatus == "completed" && round.directOutcome == "ok"`, unchanged epoch, `overlapSeen == false`) → commit the active round's `outage_rounds` row (`completed / ok / completed`) + atomic route/subscription verdicts (opening/resolving incidents + deliveries) in ONE SQLite transaction.
       - Set `roundActive = false`, `overlapSeen = false`, `outageCond.Broadcast()`, and release `outageCommitMu`!
  - Manual checks enforce end-to-start reprobe_interval_sec spacing before advancing an existing streak.

Round Execution (round_id, epoch_key = SHA-256(core_id + publication_seq + candidate_digest + sorted_targets_digest)):
  1. Target independence, dial-time IP policy & direct check (redirects DISABLED, HTTP 200 or 204 qualifies): validate health.outage.targets[] using ONE store.IndependenceKey (loopback targets REJECTED by default unless health.outage.allow_loopback_targets==true; non-loopback: normalized_host; loopback when opted in: scheme-agnostic (normalized_host, effective_port)). Direct HTTP checks MUST enforce the address policy at dial time (via controlled/pluggable Resolver + DialContext) on every actual dialed peer IP: whenever health.outage.allow_loopback_targets==false, reject any resolved loopback (127.0.0.0/8, ::1, IPv4-mapped loopback) or unspecified (0.0.0.0, ::) address so two distinct hostnames resolving to loopback can NEVER pass direct checks during host network loss! Verify all targets directly (mode=direct, CheckRedirect disabled) in this same round and count distinct passing independence keys:
     - 0 passing keys → execution_status="completed", direct_check_outcome="local_network_loss", outcome="local_network_loss"; reset ALL partial streaks, 0 alerts.
     - 1 distinct passing key (< 2) → execution_status="completed", direct_check_outcome="insufficient_targets", outcome="insufficient_targets"; reset ALL partial streaks, 0 alerts.
  2. Bounded wave probe budget reservation under probeBudgetMu (1 slot = 1 concurrent Mihomo /proxies/<node>/delay?url=<target> probe):
     - Partition (candidate, target) matrix into sequential waves of wave_size <= min(probe.concurrency, 32).
     - Before EACH wave, require interactiveWaiters == 0 && !budgetDirty && !budgetSealed && !draining && in_flight + orphaned + wave_size <= 32 (guaranteeing background admission leaves >= 32 slots free at dispatch out of the 64 per-core ceiling; 0 interactive admission slots used).
     - Atomically persist probe-window.json BEFORE releasing probeBudgetMu / first wire write; cancellation during reservation releases unwritten slots immediately; same-core restart folds in-flight slots into orphaned_slots.
     - Typed probe results: CandidateReachable (validated non-negative JSON delay >= 0, matching v0.1 internal/core/client_ops.go), CandidateTargetFailed (healthy controller 503/504/408 or Mihomo delay-timeout JSON), ControllerError (loopback transport/500/401/malformed JSON).
     - Any wave capacity skip → execution_status="skipped_capacity", direct_check_outcome="ok", outcome="skipped_capacity"; reset streaks, 0 alerts (incomplete matrix NEVER opens an outage).
     - Context cancel / deadline / draining / ANY ControllerError → execution_status="interrupted", outcome="interrupted"; reset streaks, 0 alerts.
     - Epoch change mid-round → execution_status="epoch_changed", outcome="epoch_changed"; reset streaks, 0 alerts.
  3. Atomic Verdict Evaluation (on execution_status="completed", direct_check_outcome="ok", outcome="completed" under outageCommitMu with epoch unchanged AND overlapSeen==false; Routes & Subscriptions evaluated together on round close; requires len(tested_candidates) >= 1):
     - Subscription S (keyed by registration_id):
       - If subscription_outage(S.reg_id) is OPEN and >= 1 fresh CandidateReachable probe of ANY node belonging to S succeeded against a verified target → streak=0, RESOLVE subscription_outage(S.reg_id) (1 logical recovery; recovery does NOT require full coverage per FR-013!).
       - Else if S has 0 tested candidates → S.availability="ineligible" (vacuous empty set NEVER opens outage!).
       - Else if S is NOT fully covered (publication_provenance has nodes of S absent from all active routes) → S.availability="indeterminate" (cannot OPEN whole-sub outage).
       - Else (fully covered & len >= 1) & all nodes of S returned CandidateTargetFailed against all qualifying targets:
         - Increment streak (if same epoch_key, started_at - prev_fail.completed_at >= reprobe_interval_sec, completed_at - first_fail.started_at <= confirmation_window_sec).
         - If streak >= health.outage.min_consecutive_rounds → OPEN subscription_outage(S.reg_id); supersede any open route_outage(R) fully explained by S (state="superseded", superseded_by_occurrence_id=S, 0 false route recovery!).
       - Else (>= 1 node succeeded) → streak=0, S.availability="healthy".
     - Route R (available verified pinned/rule-routed with len(eligible_candidates) >= 1):
       - If >= 1 eligible candidate of R returned CandidateReachable against a verified target → streak=0, R.availability="healthy"; if route_outage(R) is OPEN → RESOLVE (1 logical recovery).
       - Else (all eligible candidates of R returned CandidateTargetFailed against all qualifying targets):
         - If already fully explained by active subscription_outage(S.reg_id) → suppress redundant route alert (record route degraded/outage linked to S).
         - Else increment streak (same end-to-start spacing & start-to-completion window rules) → if streak >= health.outage.min_consecutive_rounds → OPEN route_outage(R).
  4. Route or Subscription removed / retired / unpublished / core stopped / empty_rejected:
     - Open route_outage(R) or subscription_outage(S.reg_id) → transition to state="superseded" (0 fake recovery notification!).
```

### 3.3 Durable Claim, Single-FD Secret Read, Fenced Delivery & Recovery Ordering State Machine

```text
pending ──(durable claim txn BEFORE wire write: status='in_flight', attempt_count++, fresh claim_token, lease_until)──► in_flight
  ├── Open each secret file ONCE (O_RDONLY|O_NOFOLLOW|O_CLOEXEC + Fstat 0600 <= 16KiB), read bytes ONCE, verify SHA-256 vs frozen_target_json, and sign/render/send strictly from those exact bytes!
  ├── Secret-file missing or SHA-256 != frozen_target_json digest (pre-write; 0 bytes sent on this attempt; stop all further sends, last_error="channel_secret_changed_after_enqueue"):
  │     ├── ambiguity_flag == 1 (prior attempt was indeterminate!) ──► fenced update: unconfirmed (terminal — NEVER overwrite prior ambiguity with failed!)
  │     └── ambiguity_flag == 0 ──► fenced update: failed (terminal)
  ├── HTTP 2xx + valid channel ack (DingTalk errcode==0) ──► fenced update (WHERE claim_token=?): confirmed (terminal)
  ├── Definitive rejection (pre-write dial/TLS/DNS/route error, blocked 3xx redirect [same-origin OR cross-origin], HTTP non-2xx reply, or parsed DingTalk errcode!=0; does NOT set ambiguity_flag, preserves any prior ambiguity_flag!):
  │     ├── attempt_count < max_attempts ──► fenced update: pending (backoff next_attempt_at; preserve ambiguity_flag!)
  │     └── attempt_count == max_attempts:
  │           ├── ambiguity_flag == 1 ──► fenced update: unconfirmed (terminal)
  │           └── ambiguity_flag == 0 ──► fenced update: failed (terminal)
  ├── Indeterminate outcome (wroteAnyByte==true with post-write EOF/reset/timeout or truncated/unreadable acknowledgement body) ──► set ambiguity_flag = 1
  │     ├── attempt_count < max_attempts ──► fenced update: pending (retry with SAME event_id)
  │     └── attempt_count == max_attempts ──► fenced update: unconfirmed (terminal)
  └── Expired lease / daemon restart recovery of 'in_flight' row:
        ├── MUST set ambiguity_flag = 1 (remote acceptance cannot be determined — even if crash occurred before wire write!)
        ├── If attempt_count < max_attempts ──► pending (retry with SAME event_id)
        └── If attempt_count >= max_attempts ──► unconfirmed (terminal — NEVER failed!)

Queue Shedding & Recovery Recipient Binding:
  - Every non-recovery queue-producing delivery (`opened`, `escalated`, `completed`) is inserted in the SAME SQLite transaction as the event transition (using frozen_target_json prepared outside the transaction) and bounded by per-channel `max_pending_deliveries` (default `256`, counting active non-recovery `pending`/`in_flight` rows for that `channel_instance_id`); any excess `opened`, `escalated`, or `completed` delivery above `max_pending_deliveries` settles immediately as `status='dropped'` (`"channel_queue_full"`) while local `events` row ALWAYS persists.
  - Editing, disabling, or deleting a channel in config/notify.yaml after enqueue does NOT alter queued deliveries' frozen_target_json (they honor frozen template/origin/timeout/fetch/digests cleanly).
  - Recovery deliveries (`transition='recovered'`) are generated strictly from the opening event's persisted channel_deliveries rows where status IN ('pending','in_flight','confirmed','unconfirmed') AND frozen_target_json.send_recovery == true, reusing each opening delivery's frozen_target_json and predecessor_delivery_id = opening.delivery_id, independent of later rule edits (or dropped escalations) and strictly EXEMPT from `max_pending_deliveries` queue shedding.
  - Recovery dispatches ONLY AFTER predecessor settles 'confirmed' or 'unconfirmed' (and still enforces single-FD frozen_target_json secret-file SHA-256 verification before write); if predecessor settles 'failed' or 'dropped', recovery settles as 'dropped' (suppressed).
```
