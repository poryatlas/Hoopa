# Phase 0 Research & Architectural Decisions: Hoopa v0.2

**Feature**: `002-metering-health-alerts` | **Date**: 2026-12-01 | **Target Platform**: Linux SSH (`linux/amd64`, Go `1.24+`, official Mihomo `v1.19.9+`)

This document records the empirical Mihomo `v1.19.9` probes conducted on the development host and the architectural decisions co-designed with `gpt-6.2-astra` before Phase 1 contract design.

---

## Empirical Findings Against Official `/bin/mihomo` (`Mihomo Meta v1.19.9`)

Tested locally against `/bin/mihomo` (`Mihomo Meta v1.19.9 linux amd64 with go1.24.3 Thu May 22 02:45:24 UTC 2025`, `Use tags: with_gvisor`) using isolated loopback HTTP origin + mock HTTP upstream proxy listeners:

1. **Cumulative Counters Capture Completed Short-Lived Requests**:
   - After 20 sequential short-lived HTTP `POST` requests (`1024 B` request body, `4096 B` response body) finished completely through a `pinned` listener (`active connections == 0`), `GET /connections` reported `uploadTotal: 23000`, `downloadTotal: 84200` (100% of payload bytes plus HTTP framing, with zero dropped bursts).
2. **`uploadTotal` / `downloadTotal` Include `DIRECT` Traffic**:
   - Sending 10 short-lived `DIRECT` `POST` requests through a `rule-routed` listener incremented `uploadTotal` by `+11510` and `downloadTotal` by `+42100`, identical in mechanism to proxied requests.
   - **Implication**: Unattributed deltas from Mihomo's global cumulative counters can NEVER be assumed to belong to a subscription — even when only one subscription is registered — because the same core forwards `DIRECT` traffic on `rule-routed` exits.
3. **Hot `PUT /configs?force=true` Reload Preserves Cumulative Counters**:
   - Executing a full hot reload (`HTTP 204`) left `uploadTotal` (`46159`) and `downloadTotal` (`172724`) intact and monotonic.
   - **Implication**: Cumulative metering segments bind strictly to verified proxy-core process identity `(boot_id, pid, starttime)`, NOT to config reloads or node switches. Hot reloads update attribution provenance without splitting the cumulative segment.
4. **WebSocket `GET /connections?interval=<ms>` Streaming Works Natively**:
   - Upgrading `GET /connections?interval=100` returned `HTTP/1.1 101 Switching Protocols` and streamed JSON frames (`connections`, `downloadTotal`, `uploadTotal`, `memory`) at `~101 ms` cadence.
   - **Implication**: A small, zero-dependency pure-Go RFC 6455 WebSocket client over Hoopa's existing peer-verified loopback TCP connection (`internal/core/ws.go`) provides low-overhead periodic snapshots with sub-second testability (`interval=100ms` in tests, `1000ms` default in production) and HTTP `GET /connections` fallback.
5. **Process Metadata Under Default / `strict` vs. `always`**:
   - Under default `find-process-mode` (omitted) and `find-process-mode: strict`, Mihomo `v1.19.9` returned `process: ""`, `processPath: ""`, `uid: 0` on loopback TCP listeners (`127.0.0.1 -> 127.0.0.1`), while always populating `sourceIP`, `sourcePort`, `inboundIP`, `inboundPort`, `inboundName`, `host`, `chains`, and `rule`.
   - Under `find-process-mode: always`, Mihomo populated `process: "python3.8"`, `processPath: "/usr/bin/python3.8"`, `uid: 1002`.
   - **Implication**: To preserve `v0.1`'s canonical snapshot identity (`hoopa-compiler/v1`, `snapshot_id: baf4e553bf6a0031`, canonical `mihomo_config_sha256`, and byte-identical `mihomo.yaml` golden), Hoopa MUST NOT inject `find-process-mode: always` unconditionally into compiled configs. Instead, Hoopa reads `metadata.process` when non-empty and falls back to bounded Linux `/proc/net/tcp{,6}` + `/proc/<pid>/fd` + `/proc/<pid>/comm` full client-side 4-tuple resolution (reporting `"unknown"` when exited, ambiguous, UDP, or inaccessible).

---

## Architectural Decisions

### D1. Pure-Go SQLite (`modernc.org/sqlite`) + Published Immutable Offline Image

- **Decision**:
  - Store daemon-owned live metering, quota, health, incident, event, and delivery state in `<state>/telemetry.db` (`0600`) using `modernc.org/sqlite` (`CGO_ENABLED=0`, vendored under `vendor/`), configured with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, `PRAGMA temp_store=MEMORY`, with a single serialized Go live writer (`writerDB`, `SetMaxOpenConns(1)`) plus a dedicated read-only WAL backup source connection (`backupReaderDB`, `SetMaxOpenConns(1)`, `mode=ro`, `PRAGMA query_only=ON`, serialized by `roPublishMu`) so live metering/event writes commit freely between `Step(64)` Online Backup chunks.
  - Serve all zero-write offline queries (`--offline` or verified-absent-daemon disk fallback) from a separate daemon-published immutable SQLite image `<state>/telemetry-ro.db` (`0600`), built via SQLite's **Online Backup API** from `backupReaderDB` in `Step(64)` chunks into a fresh staging file `<state>/.telemetry-ro.<rand>.tmp` (`0600`), closed cleanly in rollback-journal mode (single self-contained file with zero `-wal`/`-shm` sidecars), `fsync`ed, atomically renamed via `unix.Renameat`, and directory-`fsync`ed.
  - Publish `<state>/telemetry-ro.db` on initial daemon startup (initializing `commit_seq = 0, has_observations = 0` ONLY for a brand-new `telemetry.db`; on restart against a populated store, preserving existing `snapshot_meta` and publishing the current committed state), on a bounded cadence when dirty (default `5s`, configurable `metering.publish_interval_sec`), immediately after state-changing quota/health/incident transitions (`POST /v1/health/check`, `POST /v1/notify/test`, outage/recovery transitions — with a failed immediate backup leaving the live commit intact, marking `roPublishDirty = true` for retry, and returning `offline_snapshot_stale: true` rather than failing an already-completed live action), and on clean daemon shutdown before releasing `.daemon.lock`.
  - Offline readers open one verified inode (`unix.Openat` with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, owner-checked `0600`, supporting owner-only `0700` or read-only `0500` state dirs without creating any files or directories) and consume that verified descriptor **directly** (via a minimal read-only FD-backed SQLite VFS using `pread(2)` / `ReadAt` — e.g., `modernc.org/sqlite/vfs` — or bounded FD read + `sqlite3_deserialize(..., SQLITE_DESERIALIZE_READONLY)` into `:memory:` with `PRAGMA temp_store=MEMORY`). Readers MUST NEVER pass `telemetry-ro.db` or `/proc/self/fd/<N>` to SQLite's default Unix VFS, because SQLite's `xFullPathname` resolves `/proc/self/fd/<N>` back to the original replaceable pathname and exposes a concurrent-rename TOCTOU inode swap.
  - Under the daemon lifetime lock (`.daemon.lock`), keep ALL SQLite transactions, Online Backup publication, and all new `v0.2` telemetry, subscription-refresh, outage-probe, and notification network I/O strictly **outside** `runtimeMu`, `.config.lock`, and `probeBudgetMu` (preserving `v0.1`'s `.daemon.lock → runtimeMu → .config.lock → probeBudgetMu` order and leaving existing `v0.1` serialized activation controller checks under `runtimeMu` untouched).
- **Rationale**:
  - Directly reading a live WAL-mode database with `mode=ro` fails when `-shm` is absent (e.g., after crash or on read-only mounts) and cannot guarantee zero filesystem writes; opening a live WAL database with `immutable=1` risks torn reads against a concurrent daemon writer; `journal_mode=DELETE` still leaves hot-journal recovery hazards after `SIGKILL`.
  - An Online-Backup-published rollback-journal image gives offline readers 100% zero-write consistency across empty homes, read-only directories, active live writers, and post-`SIGKILL` uncheckpointed WALs while keeping full SQL query power for breakdowns and period comparisons.
- **Alternatives Considered**:
  - *Direct `mode=ro` on `telemetry.db`*: Fails on crashed/absent `-shm` or creates sidecar files violating zero-write `FR-005`.
  - *Periodic JSON exports alongside SQLite*: Duplicates aggregation logic and breaks arbitrary dimensional/window filtering offline.
  - *CGO `mattn/go-sqlite3`*: Violates Constitution Technical Constraints (`CGO_ENABLED=0`, `modernc.org/sqlite`).

### D2. Exact Directional Cumulative Reconciliation, Sampling-Skew Protection & Gap Accounting

- **Decision**:
  - Decode Mihomo `/connections` counters using pointer fields (`*uint64`) so missing JSON counter fields fail validation instead of defaulting to `0`.
  - Track per-core cumulative directional totals independently for `upload` and `download` using checked integer arithmetic (`uint64`→`int64` overflow checks).
  - Track per-connection high-water marks keyed by `(core_identity, conn.ID, conn.Start)`. First sightings of pre-existing connections establish a baseline rather than booking retroactive bytes.
  - On every ordinary continuous tick:
    - If `Σ Δconn <= Δcore`: commit evidenced deltas into classified dimensional buckets (`proxied` or `direct`) and exact remainder `Δcore - Σ Δconn` into `unattributed`.
    - If `Σ Δconn > Δcore` (unsynchronized counter skew in Mihomo's JSON snapshot): conservatively book all `Δcore` for that direction into `unattributed` with `sampling_ambiguous = 1`, advance observed connection high-water marks, and carry **zero** excess credit to future ticks.
    - Invariant: `Σ classified + unattributed == Δcore` identically per direction on every tick.
  - Canonical state transitions for directional tick reconciliation, same-core regression fencing, gap accounting, core replacement unknown-tail gaps, and invalid-sample latching live in [data-model.md](data-model.md) §3.1.
  - Commit segment checkpoint (guarded by expected `checkpoint_seq`), connection high-water marks, ordinary/gap deltas, `meter_ticks`, hourly + daily dimensional aggregates, and quota-eligible subscription accumulators in ONE SQLite transaction (`CommitTickTx`).
- **Rationale**:
  - Guarantees zero negative deltas, zero double-counting on crash/replay, zero prorating fabrications across midnight/routes/subscriptions, and exact bracketing verification for `SC-001`.
- **Alternatives Considered**:
  - *Carrying negative/positive skew credit across ticks*: Risks crediting later unrelated short-lived requests against stale attribution.
  - *Summing daily totals to compute weekly/monthly totals*: Silently drops gaps that straddle UTC midnight (which belong to the enclosing week/month even though neither day contains them completely).

### D3. Subscription Registration Identity, Ordered Offline Observation Journal & Publication Provenance

- **Decision**:
  - Extend `SubscriptionSource` (`config/subscriptions/<name>.yaml`) with optional `omitempty` fields: opaque random 128-bit `registration_id` (assigned on new `sub add`; lazily assigned to legacy `v0.1` declarations under exclusive `.config.lock` on first authorized mutation or daemon startup migration — never by disk-only readers) and tri-state `shared_multi_device *bool` (`nil` = unknown → lower-bound default). Compare re-opened declarations by value semantics (`Equal` helper) rather than struct `!=`.
  - Reserve monotonic `attempt_seq` durably in `<cache>/subscriptions/observations/<registration_id>/next-seq.json` (`0600`) under `.config.lock` (`LOCK_EX`) before each `sub update` fetch outside the lock via additive `route.Fetcher.GetResponse` (preserving `Fetcher.Get` for existing callers; accepting HTTP `200 OK` and capturing `fetched_at` on response header receipt). Initial `sub add` fetches BEFORE creating `observations/<registration_id>/`, then stages and commits atomically inside a single `LOCK_EX` critical section so no live `sub add` ever exposes an uncommitted journal directory. Commit at the single `v0.1` commit points (`<name>.yaml` for `sub add`, `<name>.meta.json` for `sub update`, unlink `<name>.yaml` for `sub remove`) with per-`registration_id` 3-state reconciliation, legacy `v0.1` zero-head bootstrap, parent-dir `fsync` barrier, and live daemon ingestion on startup, periodic cadence, and live query read barriers (canonical rules in [contracts/config-schemas-v2.md](contracts/config-schemas-v2.md) §3.2).
  - Parse `Subscription-Userinfo` from the final HTTP `200 OK` response only (full grammar, error precedence, and checked bounds in [contracts/config-schemas-v2.md](contracts/config-schemas-v2.md) §3).
  - Bind **publication provenance** durably to `v0.1` runtime settlement using a content-addressed **`provenance_id`** (distinct from `v0.1`'s content-only `snapshot_id`) across `apply`, `rollback`, `core start`, `core restart`, and startup recovery, settling provenance-only changes via `v0.1`'s `metadata_only` path with zero Mihomo reloads (canonical rules in [data-model.md](data-model.md) §2.6).
  - Compute per-subscription `estimated_used = baseline.upload + baseline.download + local_attributable_delta` using fixed-width 9-digit fractional UTC timestamps (`"2006-01-02T15:04:05.000000000Z"`) and ONE strictly-after order-invariant 3-way interval-classification rule (`started_at > T` wholly strictly after; `observed_at < T` wholly strictly before; `started_at <= T AND observed_at >= T` boundary/straddling → `0` bytes + `incomplete_coverage = 1` when non-zero; canonical rules in [data-model.md](data-model.md) §2.7).
- **Rationale**:
  - Replacing only a single `meta.json` loses intermediate offline refreshes (e.g., `100 → 10 → 120` hides a billing-cycle rollover if only `100` and `120` are seen). An ordered journal under `<cache>` lets offline `sub add`/`sub update` remain completely decoupled from the daemon-owned SQLite writer while guaranteeing exact-once, in-order daemon ingestion.
  - Separating `publication_provenance` preserves `v0.1`'s `baf4e553bf6a0031` golden digest while preventing name-reuse aliasing when a subscription is deleted and re-created with identical YAML.
- **Alternatives Considered**:
  - *Allowing offline `sub update` to open `telemetry.db` as a writer*: Violates Constitution Principle I (daemon-exclusive metering writer boundary) and creates cross-process SQLite contention.
  - *Hashing `registration_id` into `manifest.json`*: Breaks `v0.1` golden `manifest.json` and `sha256sums` regression tests.

### D4. Shared Per-Core Probe Budget (`64` Ceiling / `32` Interactive Reserve) & Pure Outage Evaluator (`internal/health`)

- **Decision**:
  - Extend `v0.1`'s leaf-lock `probeBudgetMu` coordination with `interactiveWaiters int` (incremented before interactive `delay`/`pick` waits for slots, decremented on reservation or any exit path, waking waiters via `Broadcast()`).
  - Background outage probes acquire zero interactive request-admission slots (`16` cap remains 100% interactive) and admit each bounded wave (`wave_size <= min(probe.concurrency, 32)`) ONLY when `interactiveWaiters == 0`, epoch is unchanged, shutdown dispatch gate is open, AND `in_flight + orphaned + wave_size <= 32` (guaranteeing background admission leaves at least `32` slots = one full max-size interactive wave free out of the `64` per-core process ceiling at dispatch).
  - Reuse `v0.1`'s `<state>/probe-window.json` atomic pre-write reservation, `PeerVerify`, `wroteAnyByte` latch, shutdown seal, and same-core restart folding. Persisted `outage_rounds` records separate `execution_status`, `direct_check_outcome`, and canonical `outcome` (`completed | local_network_loss | insufficient_targets | skipped_capacity | interrupted | epoch_changed`) matching the live Control API verbatim; every non-`completed` outcome resets partial streaks and emits `0` alerts.
  - Place pure three-signal health projection and outage verdict logic in a dedicated private package `internal/health` (sharing target-independence validation from `internal/store/outage_targets.go` with zero import cycles), keeping probe acquisition/scheduling in `internal/daemon`, persistence in `internal/meter`, and alert delivery in `internal/notify`.
  - Reject loopback outage targets by default — both at config load AND at dial time on the actual dialed peer IP via controlled resolver whenever `health.outage.allow_loopback_targets == false` — and disable all automatic HTTP redirects on direct target verification (qualifying strictly on HTTP `200`/`204`), so loopback listeners, loopback-resolving hostnames, or shared redirect destinations can never mask host network loss. Canonical outage scheduling, single-ordering-point `outageCommitMu` overlap serialization, wave batching, epoch identity (including target set), startup/missed-round reset, and registration-bound subscription verdicts live in [data-model.md](data-model.md) §3.2.
- **Rationale**:
  - Because ambiguous probes occupy per-core capacity until the Mihomo PID exits (even across daemon restarts), capping concurrency alone cannot protect interactive `delay`/`pick` users; requiring background wave admission to leave `32` slots free guarantees background work never starves an interactive user.
  - Isolating the pure verdict engine in `internal/health` makes multi-round matrix, filtered-subscription, and escalation logic exhaustively unit-testable at Tier 1 without spinning up Mihomo.
- **Alternatives Considered**:
  - *Separate probe pool for background outage checks*: Breaks `v0.1`'s process-lifetime `<= 64` Mihomo controller safety bound (`SC-007`).
  - *Evaluating route and subscription outages asynchronously in separate loops*: Races into duplicate per-route + subscription alert storms.

### D5. Durable Event Bus, `finalizeCommittedTx` Rollback Handoff & Refs-Only Zero-Redirect Webhooks (`internal/notify`)

- **Decision**:
  - Persist `incidents`, `incident_observations`, `events`, and `channel_deliveries` in `<state>/telemetry.db` with structural SQLite uniqueness (`idx_incidents_open`, `idx_events_occ_transition` guaranteeing at most one `opened`/`recovered`/`superseded` per occurrence, logical-incident-scoped `incident_observations(incident_key, source_key)` replay ledger preventing both duplicate `occurrence_count` bumps and post-recovery phantom reopenings, unique completed rollback per `tx_id`, and transactional event+delivery enqueue with complete frozen delivery metadata & single verified-FD secret-file read; canonical transitions in [data-model.md](data-model.md) §3.3).
  - Capture settled automatic config rollbacks inside `internal/daemon/transaction.go` (`finalizeCommittedTx`) — after confirming `state.committed_tx_id == tx.TxID` and fsyncing `apply-last.json`, and BEFORE `(W3)` unlinking `apply-tx.json` — by atomically writing `<state>/pending-events/rollback-<tx_id>.json` (`0600`, file `fsync` + `Fsync(pendingEventsDirFD)`, returning error and preserving `apply-tx.json` on handoff failure for idempotent retry even when `apply-last.json` already exists!) whenever `(operation == "apply" || operation == "core_restart") && outcome == "rolled_back"`. Import asynchronously into SQLite (`ON CONFLICT(source_key) DO NOTHING`) and unlink + dir-`fsync` only after SQLite commit.
  - Enforce **refs-only `0600` secret files** (`url_file`, `secret_file`, `headers_file`) in `config/notify.yaml` (rejecting inline credentials with exit `3` without echoing), **disable automatic redirects** on all webhook POSTs (protecting credentials in headers, paths, query strings, and `307`/`308` bodies), require `https://` unless `allow_insecure_loopback: true` is explicitly set on a literal loopback host with `fetch.mode: direct`, compute DingTalk per-attempt millisecond timestamp + Base64 URL-encoded HMAC-SHA256 (`timestamp + "\n" + secret`) and validate `{"errcode": 0}`, and provide typed presets (`dingtalk`, `feishu`, `slack`, `telegram`) plus allowlisted typed substitutions for `custom` JSON.
- **Rationale**:
  - Polling `apply-last.json` misses back-to-back rollbacks and races across startup recovery; capturing inside `finalizeCommittedTx` before `(W3)` guarantees zero lost rollbacks and zero duplicate emissions across crashes.
  - Disabling webhook POST redirects closes cross-origin credential leakage across headers, query tokens, and `307`/`308` body replays cleanly in one invariant.
- **Alternatives Considered**:
  - *Inline webhook URLs/secrets in `config/notify.yaml`*: Increases accidental leakage risk in config diffs and complicates redaction; `0600` secret-file refs match `v0.1`'s `url_file` pattern.
  - *Following redirects with header stripping*: Still risks leaking webhook tokens embedded in URL paths, query strings, or POST bodies (`307`/`308`).

### D6. Retention, Cardinality Caps & Backward-Compatible `v1` Extension Strategy

- **Decision**:
  - Calendar windows use **UTC calendar days**, **Monday-start weeks**, and **UTC calendar months**, comparing the two most recently completed like periods (`compare=true`).
  - Default retention: **93 completed days + today** (daily dimensional summaries, guaranteeing two full completed prior months plus current month), **7 days** (hourly fine detail), **90 days** (closed incidents & delivery records). Pruning NEVER deletes open incidents, pending deliveries, active quota baselines, or gaps referenced by retained summaries.
  - Per-`(utc_day, dimension)` distinct-key cap (default `1000`, configurable `100..10000`) folds excess low-volume keys into a reserved `other` (`traffic_class = "overflow"`) bucket while setting `overflow_truncated = true` and keeping exact per-`registration_id` quota accumulators unaffected by display overflow.
  - Keep `schema_version: v1` across `config/config.yaml` (additive optional `metering:` and `health:` blocks) and `config/notify.yaml` (new optional `0600` file). Keep all `18` existing `/v1/*` endpoints (including byte-identical `GET /v1/status`) and `v0.1` CLI exit codes unchanged; add `8` authenticated `/v1/*` endpoints (total `26`, including `GET /v1/events/{event_id}`) and `5` CLI command trees (`usage`, `quota`, `health`, `events`, `notify`).
- **Rationale**:
  - Unchanged `v0.1` homes upgrade seamlessly with zero config migration, zero unsolicited external traffic, and 100% passing `v0.1` golden contract regressions.
- **Alternatives Considered**:
  - *Bumping to `schema_version: v2` / `/v2/*`*: Unnecessary breaking change when every `v0.2` field and endpoint is strictly additive.
