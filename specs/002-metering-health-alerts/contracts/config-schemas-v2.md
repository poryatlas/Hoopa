# Contract: Additive v0.2 Configuration, Cache & Notification Schemas (v1 Compatible)

**Feature**: `002-metering-health-alerts` | **Schema Version**: `v1` (strictly additive over [config-schemas-v1.md](../../001-core-control-plane/contracts/config-schemas-v1.md))

All YAML configuration files retain strict AST validation (`go.yaml.in/yaml/v3`, rejecting multi-document streams, duplicate keys, merge keys `<<`, and unknown fields), `0600` file permissions, and zero secret echoing in errors, logs, or API responses. **Every `v0.1` configuration file omitting the new `v0.2` blocks MUST continue loading with zero errors and safe defaults (local metering + local event recording active; zero unsolicited external fetches, background outage probes, or external webhook calls).**

---

## 1. Additive Optional Blocks in `config/config.yaml` (`schema_version: v1`)

When omitted from `config/config.yaml`, the defaults below apply in memory (and `v0.1` `DefaultConfig()` serialization preserves backward compatibility with existing `v0.1` goldens when `v0.2` blocks are at default / omitted via `omitempty`):

```yaml
# Existing v0.1 fields unchanged: schema_version, default_route, daemon, core, env, probe
# Additive optional v0.2 blocks:
metering:
  enabled: true                   # default true; local cumulative metering when daemon manages live core
  sample_interval_ms: 1000        # 100..10000 (default 1000ms)
  publish_interval_sec: 5         # 1..300 (default 5s bounded telemetry-ro.db backup cadence when dirty)
  retention_daily_days: 93        # >= 62 (default 93 completed UTC days + today; guarantees 2 prior months)
  retention_hourly_days: 7        # 1..30 (default 7 days)
  retention_events_days: 90       # 7..365 (default 90 days for closed incidents/deliveries)
  max_cardinality_per_day: 1000   # 100..10000 distinct non-overflow (dim_key, registration_id) pairs per (utc_day, dimension) + 1 overflow entry

health:
  refresh:
    enabled: false                # REQUIRED opt-in (default false -> 0 unsolicited external requests on v0.1 upgrade)
    interval_sec: 3600            # 300..86400 (default 1h when enabled)
    quota_warning_pct: 80         # 1..99 (default 80% estimated usage triggers warning)
    quota_critical_pct: 95        # 2..100, strictly > quota_warning_pct (default 95%)
    expiry_warning_days: 7        # 1..90 (default 7 days before expire)
    expiry_critical_days: 2       # 0..89, strictly < expiry_warning_days (default 2 days before expire)
  outage:
    enabled: false                # REQUIRED opt-in (default false; existing probe.url NEVER auto-enables outage probing)
    allow_loopback_targets: false # default false (rejects loopback targets in production; true strictly for offline local mock fixtures!)
    targets: []                   # REQUIRED >= 2 distinct non-loopback http(s):// URLs (no userinfo) when enabled == true (or loopback if allow_loopback_targets: true)
    interval_sec: 300             # 30..3600 (scheduled check cadence when enabled)
    reprobe_interval_sec: 30      # 5..600 (end-to-start spacing between consecutive confirmation rounds)
    confirmation_window_sec: 180  # 30..3600 (start-to-completion window within which min_consecutive_rounds must complete)
    min_consecutive_rounds: 2     # 2..10 (at least 2 complete consecutive all-fail rounds required)
    timeout_ms: 5000              # 500..30000 (per-probe timeout)
```

### Validation Rules (`config.yaml` v0.2 Blocks)
- Reject any `health.outage.targets[]` URL containing embedded userinfo (`exit 3`, never echoing userinfo) or non-`http(s)` scheme, even when `health.outage.enabled == false`.
- **Production vs. Fixture Target Qualification & Independence (shared across config validation AND every executable outage round via `store.IndependenceKey`)**:
  - **Loopback & unspecified-address ban by default (config AND dial time)**: Loopback hosts (`127.0.0.1`, `::1`, `localhost`) in `health.outage.targets[]` are **rejected with `exit 3`** at config load UNLESS `health.outage.allow_loopback_targets: true` is explicitly configured; in addition, every direct outage HTTP check MUST enforce the address policy on the **actual dialed peer IP** (via controlled/pluggable `Resolver` + `DialContext`), rejecting any resolved loopback (`127.0.0.0/8`, `::1`, IPv4-mapped loopback) or unspecified (`0.0.0.0`, `::`) address whenever `allow_loopback_targets == false` so two distinct hostnames resolving to loopback can NEVER pass direct verification during host network loss!
  - **Zero redirects on direct verification**: Direct target checks disable all automatic HTTP redirects (`CheckRedirect` errors on `3xx`) and qualify strictly on HTTP **`200`** or **`204`**, preventing two distinct URLs from redirecting to one common destination.
  - **Target independence key (`store.IndependenceKey`)**:
    - Non-loopback host → **`normalized_host`** (scheme- and port-agnostic, preventing two paths, schemes, or ports on one remote host from posing as independent targets).
    - Loopback host (only when `allow_loopback_targets == true`) → scheme-agnostic **`(normalized_host, effective_port)`** (so `http://127.0.0.1:8080` and `https://127.0.0.1:8080` collide on the same listener and NEVER count as 2 independent targets).
  - Whenever `health.outage.targets` is non-empty, reject duplicate `IndependenceKey` entries (`exit 3`). When `health.outage.enabled == true` (or before executing a manual `POST /v1/health/check {outage:true}` round even when `enabled == false`), at least `2` pairwise-distinct qualifying `IndependenceKey` entries are REQUIRED (`exit 3`).
- Enforce `quota_warning_pct < quota_critical_pct`, `expiry_critical_days < expiry_warning_days`, strictly `reprobe_interval_sec * (min_consecutive_rounds - 1) < confirmation_window_sec` (strict inequality so positive-duration rounds can actually complete inside `confirmation_window_sec` — equality is rejected with `exit 3`!), `retention_daily_days >= 62` (default `93` guarantees two complete prior calendar months on every date including March 31 and January 1; lower operator values mark truncated comparison windows `incomplete`), and all numeric ranges above (`exit 3` on violation).
- `probe.url` remains strictly an interactive `delay`/`pick` probe target; it NEVER auto-populates `health.outage.targets` or auto-enables `health.outage.enabled`.

---

## 2. Additive Optional Fields in `config/subscriptions/<name>.yaml` (`schema_version: v1`)

```yaml
schema_version: v1
name: primary
source_type: url_file
source_path: /abs/path/to/primary.url
fetch:
  mode: direct
  route: ""
# Additive optional v0.2 fields (omitempty; legacy v0.1 files without them remain valid):
registration_id: "9f86d081884c7d659a2feaa0c55ad015"  # opaque 32-hex random ID; assigned on new sub add or authorized migration
shared_multi_device: null                            # optional tri-state: omitted/null (unknown -> lower bound), true (shared -> lower bound), false (explicit single-device)
```

### Validation & Compatibility Rules
- `registration_id` when present MUST be 32 lowercase hex characters (`^[0-9a-f]{32}$`), immutable for the lifetime of that registration; deleting and re-adding the same subscription name generates a fresh `registration_id`.
- **Restartable Legacy `v0.1` Bootstrap**: Legacy `v0.1` subscription files omitting `registration_id` load cleanly without error. On first authorized exclusive-lock mutation (`sub update`) or daemon startup migration under `.config.lock` (`LOCK_EX`), Hoopa: (1) atomically writes `registration_id = R` into `<name>.yaml` + dir-`fsync`; (2) if `<name>.meta.json` exists without `registration_id`, atomically stamps `registration_id = R` and `head_seq = 0` while preserving ALL existing `v0.1` cache fields (`has_valid_cache`, `last_valid_at`, `last_valid_sha256`, `node_count`, `last_attempt_at`, `last_status`, `last_error`); (3) if `<name>.meta.json` is absent, leaves the subscription cleanly in `never_fetched` state (`head_seq = 0`). If a crash interrupts between (1) and (2), the next `LOCK_EX` migration or `sub update` detects `<name>.yaml` carrying `R` with `<name>.meta.json` missing `registration_id` and completes (2) idempotently! Disk-only offline readers NEVER write or migrate declarations.
- Declaration equality checks during concurrent fetch verification MUST use value semantics for `shared_multi_device` (`*bool`).

---

## 3. Additive Optional Fields in `cache/subscriptions/<name>.meta.json` & Ordered Observation Journal

### 3.1 `cache/subscriptions/<name>.meta.json` (`0600`)
Existing `v0.1` fields stay unchanged; new `v0.2` fields use `omitempty`:
```json
{
  "name": "primary",
  "has_valid_cache": true,
  "last_valid_at": "2026-12-01T12:00:00Z",
  "last_valid_sha256": "...",
  "node_count": 12,
  "last_attempt_at": "2026-12-01T12:00:00Z",
  "last_status": "ok",
  "last_error": "",
  "registration_id": "9f86d081884c7d659a2feaa0c55ad015",
  "head_seq": 4,
  "userinfo": {
    "upload": 1073741824,
    "download": 5368709120,
    "total": 107374182400,
    "expire": "2027-01-01T00:00:00Z"
  },
  "userinfo_error": ""
}
```

### 3.2 Durable Per-Registration Observation Journal (`cache/subscriptions/observations/<registration_id>/`, `0700`)
Each subscription registration owns its own journal directory (`0700`), surviving `sub remove` + same-name `sub add` without path collisions and preventing uncommitted staged files from ever being ingested:
- `next-seq.json` (`0600`): `{"next_attempt_seq": 5}` — atomically incremented under `.config.lock` (`LOCK_EX`) BEFORE each `sub update` fetch so sequence numbers remain strictly monotonic across crashes and clock shifts. **(Initial `sub add` exception: `sub add` fetches BEFORE creating `observations/<R>/` and writes `1.json`, `next-seq.json` [`2`], `<name>.meta.json`, `<name>.yaml`, and `head.json` inside ONE single `LOCK_EX` critical section — so a live `sub add` NEVER exposes an uncommitted `observations/<R>/` directory without `head.json` while `.config.lock` is released!)**
- `<attempt_seq>.json` (`0600`): staged before the authoritative metadata commit, linking `prev_committed_seq` to the prior authoritative committed head (from `<name>.meta.json.head_seq` after reconciling `head.json`). Split cleanly at the **`<name>.meta.json` commit boundary**:
  - If `attempt_seq = 4` crashed **before** committing `<name>.meta.json`, the authoritative head is still `3`, so the next accepted `attempt_seq = 5` stores `prev_committed_seq: 3` and the importer deterministically skips uncommitted `4.json`.
  - If `attempt_seq = 4` crashed **after** committing `<name>.meta.json` (`head_seq = 4`) and before updating `head.json`, reconciliation first advances `head.json` to `4`, so `attempt_seq = 5` stores `prev_committed_seq: 4` and committed observation `4` is NEVER lost.
```json
{
  "schema_version": "v1",
  "registration_id": "9f86d081884c7d659a2feaa0c55ad015",
  "subscription_name": "primary",
  "attempt_seq": 4,
  "prev_committed_seq": 3,
  "fetched_at": "2026-12-01T12:00:00Z",
  "status": "ok",
  "payload_sha256": "...",
  "node_count": 12,
  "userinfo": {
    "upload": 1073741824,
    "download": 5368709120,
    "total": 107374182400,
    "expire": "2027-01-01T00:00:00Z"
  },
  "userinfo_error": "",
  "last_error": ""
}
```
- `head.json` (`0600`): `{"schema_version": "v1", "registration_id": "...", "subscription_name": "primary", "head_seq": 4, "retired": false}` — reconciled journal pointer that survives removal of `<name>.meta.json`.
- **Single Authoritative Commit Point & Crash-Safe Idempotent Reconciliation (Zero Disagreement with `v0.1` Cache)**:
  1. **`sub add <name>`**: Fetch outside `.config.lock` BEFORE creating any `observations/<R>/` directory. Then acquire `.config.lock` (`LOCK_EX`), verify `<name>.yaml` does not exist, and run the parent-dir `fsync` barrier. If a lingering `<name>.meta.json` exists with `registration_id = R_old` (or legacy empty `registration_id`):
     - If `R_old != ""` and `observations/<R_old>/head.json` EXISTS → `R_old` was a committed prior registration from a crashed `sub remove`; FIRST reconcile it (`head.json.retired = true`, removing lingering `<name>.meta.json` + old payloads) BEFORE staging the new registration.
     - Otherwise → lingering uncommitted/abandoned staging; delete `observations/<R_old>/` (if any), lingering `<name>.meta.json`, and unreferenced payloads BEFORE staging the new registration.
     Then allocate fresh `new_reg_id` and stage payload blob (if `status == "ok"`), `observations/<new_reg_id>/1.json` (`prev_committed_seq: 0`), `next-seq.json` (`2`), and `<name>.meta.json` (`registration_id = new_reg_id, head_seq = 1`). **Authoritative commit point**: atomic write + dir-fsync of **`config/subscriptions/<name>.yaml`**. Post-commit (still inside the same `LOCK_EX`), atomically write `observations/<new_reg_id>/head.json` (`head_seq: 1, retired: false`).
  2. **`sub update <name>`**: Under `.config.lock` (`LOCK_EX`), run legacy `v0.1` bootstrap if `registration_id` is missing (preserving existing cache or `never_fetched` at `head_seq = 0`), reconcile `head.json` if missing or lagging behind `<name>.meta.json.head_seq` (when `head_seq > 0`), allocate monotonic `attempt_seq` in `next-seq.json`, and release lock to fetch. Re-acquire `LOCK_EX`, verify declaration FD/inode + value-equality + `registration_id` + `attempt_seq > effective_head_seq`, stage payload blob + `<attempt_seq>.json` (`prev_committed_seq = effective_head_seq`, file + dir fsync). **Authoritative commit point**: atomic write + dir-fsync of **`cache/subscriptions/<name>.meta.json`** (carrying `registration_id` and `head_seq = attempt_seq`). Post-commit (under `LOCK_EX`), atomically update `observations/<registration_id>/head.json` (`head_seq = attempt_seq, retired: false`), then prune old payloads.
  3. **`sub remove <name>`**: Under `.config.lock` (`LOCK_EX`), verify no route references `<name>`. For a registration with `registration_id = R`, FIRST create or advance `observations/<R>/head.json` to `head_seq = meta.head_seq, retired: false` and fsync file + dir (even when `meta.head_seq == 0` if `observations/<R>/` exists, guaranteeing `head.json` exists with the exact committed head BEFORE unlinking `<name>.yaml`!). **Authoritative commit point**: unlink + dir-fsync of **`config/subscriptions/<name>.yaml`**. Post-commit (under `LOCK_EX`), atomically rewrite `observations/<R>/head.json` with `retired: true` (preserving `head_seq`) and remove `<name>.meta.json` + payloads.
  4. **What Readers & Daemon See (Unambiguous Per-`registration_id` 3-State Reconciliation & Directory-Sync Barrier)**:
     - **Authoritative parent-directory `fsync` barrier (matching `v0.1` `Manager.Remove`)**: Under `.config.lock` (`LOCK_EX`), before ingesting any journal entry, marking any registration retired, or performing any destructive cleanup (deleting lingering `<name>.meta.json`, abandoned `observations/<R>/`, or pruned files), reconciliation MUST first `fsync` the authoritative parent directories (`config/subscriptions/` and `cache/subscriptions/`) so any previously visible rename or unlink whose original dir-sync was interrupted by a crash is confirmed durable on disk first.
     - **Per-`registration_id` 3-state classification** (evaluated strictly for each `registration_id = R`, NOT merely by whether `<name>.yaml` exists, so a retired `R1` remains cleanly classifiable even after a new registration `R2` reuses the same subscription name!):
       - **Live `config/subscriptions/*.yaml` contains `registration_id == R` (`head.json` present OR absent)**: Authoritatively **active** registration `R`. If `<name>.meta.json` is absent (`never_fetched`) or carries `head_seq == 0` (legacy `v0.1` bootstrap, stamping `registration_id = R, head_seq = 0` idempotently if `<name>.meta.json` exists without `registration_id`), committed head is `0` with no journal records to ingest yet; otherwise committed head is `meta.head_seq` (from `<name>.meta.json` matching `R`) and daemon ingestion / subsequent mutations idempotently create/advance `observations/<R>/head.json` to `meta.head_seq, retired: false` under `LOCK_EX` while read-only callers treat `meta.head_seq` as authoritative, so `v0.1` cache and `v0.2` quota NEVER disagree.
       - **NO live `config/subscriptions/*.yaml` contains `registration_id == R`, AND `observations/<R>/head.json` EXISTS**: Authoritatively **retired** registration `R` (guaranteed to come from a committed `sub remove` because `sub add` never writes `head.json` before `<name>.yaml` and `sub remove` always fsyncs `head.json` before unlinking `<name>.yaml`). Final committed head is `head.json.head_seq`. After syncing `config/subscriptions/`, daemon reconciliation (or same-name `sub add`) marks `head.json.retired = true` and deletes any lingering `<name>.meta.json` whose `registration_id == R` under `LOCK_EX`.
       - **NO live `config/subscriptions/*.yaml` contains `registration_id == R`, AND `observations/<R>/head.json` is ABSENT**: Uncommitted **abandoned `sub add`** for `R` (guaranteed dead because live `sub add` stages & commits inside one `LOCK_EX` hold!). NEVER ingested into SQLite; after syncing `config/subscriptions/` under `LOCK_EX`, safely delete `observations/<R>/` plus any lingering uncommitted `<name>.meta.json` whose `registration_id == R` and its unreferenced payloads.
  5. **Serialized Ingestion, Transaction-Time Monotonic Guard & Safe Pruning Rule**: Daemon ingestion runs on startup, on a bounded background poll cadence (`publish_interval_sec`, default `5s`), AND as a read barrier before live `GET /v1/quota` and `GET /v1/health` (so ordinary CLI `hoopa sub add/update/remove` while the daemon runs is visible immediately!). Concurrent daemon callers are serialized via the outer workflow mutex `journalImportMu` (never acquired while holding `runtimeMu`, `.config.lock`, `probeBudgetMu`, `outageCommitMu`, or SQLite). Holding `journalImportMu` across the pass, the importer executes three strictly non-overlapping lock phases (so `.config.lock` and SQLite are NEVER held concurrently): (a) acquire `.config.lock` (`LOCK_EX`), run the parent-dir `fsync` barrier, copy committed journal records, and **release `.config.lock`**; (b) walk backwards from the reconciled effective `head_seq` via `prev_committed_seq` and execute ONE SQLite `writerDB` transaction enforcing a **transaction-time monotonic cursor & retirement check** (read current `(cur_seq, cur_retired)` from `quota_ingest_cursors`, apply ONLY observations with `attempt_seq > cur_seq` in strictly ascending order alongside baseline/accumulator updates, update `subscription_health_state` ONLY when the capture advances state — `captured_head_seq > cur_seq`, transitions `retired: 0 → 1`, or initializes `never_fetched` at `cur_seq == 0` when not retired — NEVER regressing `last_ingested_seq` or `subscription_health_state` from a stale captured head and NEVER unretiring a retired registration!), committing and **releasing SQLite**; (c) re-acquire `.config.lock` (`LOCK_EX`), re-verify against the committed `(committed_seq, committed_retired)`, and prune:
     - Active registration: prune ONLY `<seq>.json` where `seq <= last_ingested_seq` (acknowledged) or `seq < effective_head_seq` unreachable from the committed chain (orphans); never prune any `seq > effective_head_seq` (could belong to an in-flight refresh) and never remove `head.json`/`next-seq.json`.
     - Retired registration: remove `<seq>.json`, `next-seq.json`, `head.json`, and `observations/<R>/` ONLY AFTER SQLite commits `last_ingested_seq == effective_head_seq` and `retired = 1` AND no lingering `<name>.meta.json` references `R`.

### `Subscription-Userinfo` Parsing Contract
- Inspected ONLY on the final **HTTP `200 OK`** response (matching `v0.1` `route.Fetcher.Get` status contract verbatim). `fetched_at` is captured immediately upon receiving the HTTP `200` response headers (before slow body drain/parsing completes).
- **Deterministic `userinfo_error` Precedence** (when multiple header defects occur simultaneously, record the highest-precedence code):
  1. `multiple_userinfo_headers`: **Repeated `Subscription-Userinfo` HTTP header lines** (`userinfo = null`).
  2. `header_too_large`: Header value length `> 1024` bytes (`userinfo = null`).
  3. `invalid_syntax`: Malformed semicolon-separated `key=value` structure or non-decimal / negative value on required `upload`/`download` (`userinfo = null`; unknown keys ignored).
  4. `duplicate_userinfo_key`: Duplicate recognized key (`upload`, `download`, `total`, `expire`, case-insensitive): duplicate `upload` or `download` invalidates the baseline (`userinfo = null`); duplicate optional `total` or `expire` sets that optional field to `null` and records `userinfo_error = "duplicate_userinfo_key"`.
  5. `userinfo_overflow`: Required counter overflow (`upload > math.MaxInt64`, `download > math.MaxInt64`, OR `upload > math.MaxInt64 - download`) invalidates the baseline (`userinfo = null`, `userinfo_error = "userinfo_overflow"`). Optional `total > math.MaxInt64` (while required `upload`/`download` are valid and non-overflowing) sets `total = null`, records `userinfo_error = "userinfo_overflow"`, and **still installs the new valid `upload`/`download` baseline** (replacing any prior baseline so stale limits never carry forward!).
  6. `missing_required_fields`: Missing `upload` or `download` when `Subscription-Userinfo` header is present (`userinfo = null`).
  7. `invalid_expire_timestamp`: `expire == 0` is treated as omitted (`null`, no error); any valid-syntax non-zero `expire` outside `1..253402300799` (`9999-12-31T23:59:59Z`, including values `> math.MaxInt64`) sets `expire = null`, records `userinfo_error = "invalid_expire_timestamp"` (unless a higher-precedence error such as optional `total` `userinfo_overflow` already applies), and **still installs the new valid `upload`/`download` baseline** (replacing any prior baseline!).
- **Baseline requirement**: BOTH valid non-overflowing `upload` AND `download` (with `upload <= math.MaxInt64 - download`) are required to emit a non-nil `userinfo` baseline. Missing, malformed, or out-of-range/overflowing optional `total` or `expire` is stored as `null` (`unknown` on the new observation — replacing the prior baseline rather than carrying stale limits forward). Valid proxy nodes with missing, malformed, or overflowing required `upload`/`download` keep `status = "ok"` (restoring refresh health) and `userinfo = null` (letting any prior valid quota baseline continue aging).

---

## 4. New Optional `config/notify.yaml` (`schema_version: v1`, `0600`)

When `config/notify.yaml` is absent (`ENOENT`), Hoopa runs with built-in local event recording (`terminal-log` enabled by default) and zero external webhook channels. When present, it MUST be valid `v1` YAML (`0600`, strict AST checks; empty or invalid fails with exit `3`; `channels: []` is valid with zero external channels):

```yaml
schema_version: v1
channels:
  - name: ops-dingtalk
    instance_id: "3a7bd3e2360a3d29eea436fcfb7e44c7"  # opaque 32-hex ID (prevents channel-name reuse redirecting queued deliveries)
    type: dingtalk                                    # dingtalk | webhook
    enabled: false                                    # optional bool, defaults to false (explicit opt-in required to dispatch)
    url_file: /abs/path/to/dingtalk-url.secret        # REQUIRED 0600 owner-verified file containing complete webhook URL
    secret_file: /abs/path/to/dingtalk-sign.secret    # optional 0600 owner-verified file containing DingTalk signing secret (dingtalk only)
    allow_insecure_loopback: false                    # optional bool, default false (HTTPS required); true permits HTTP ONLY on literal 127.0.0.1 / ::1 with fetch.mode == direct
    fetch:
      mode: direct                                    # direct (default) | route
      route: ""                                       # required iff mode == "route"
    timeout_ms: 5000                                  # 500..30000 (default 5000)
    max_attempts: 3                                   # 1..5 (default 3)
    max_pending_deliveries: 256                       # 16..4096 (default 256; non-recovery queue cap [opened/escalated/completed]; recovery deliveries exempt)

  - name: feishu-alerts
    instance_id: "c1b2a3d4e5f60718293a4b5c6d7e8f90"
    type: webhook
    preset: feishu                                    # generic (default) | feishu | slack | telegram | custom (webhook only)
    enabled: false
    url_file: /abs/path/to/feishu-url.secret          # REQUIRED 0600 owner-verified file
    headers_file: /abs/path/to/feishu-headers.secret  # optional 0600 owner-verified YAML/JSON key:value map (webhook only; rejects CRLF/control chars & Host/Content-Length/Transfer-Encoding)
    allow_insecure_loopback: false
    fetch:
      mode: direct
      route: ""
    timeout_ms: 5000
    max_attempts: 3
    max_pending_deliveries: 256

  # Example Telegram webhook (chat_id is REQUIRED when preset == "telegram"):
  # - name: tg-alerts
  #   instance_id: "e3f4a5b6c7d8091a2b3c4d5e6f7a8b9c"
  #   type: webhook
  #   preset: telegram
  #   chat_id: "-1001234567890"
  #   enabled: false
  #   url_file: /abs/path/to/telegram-sendmessage-url.secret

  # Example custom webhook (non-empty custom_body_template is REQUIRED when preset == "custom" and FORBIDDEN on other presets;
  # MUST include all mandatory placeholders: {{event_id}}, {{scope_name}}, {{summary}}, {{context}}, {{diagnostic_command}}, {{doctor_command}}):
  # - name: custom-hook
  #   instance_id: "d2e3f4a5b6c708192a3b4c5d6e7f8091"
  #   type: webhook
  #   preset: custom
  #   enabled: false
  #   url_file: /abs/path/to/custom-url.secret
  #   custom_body_template: '{"id":{{event_id}},"type":{{event_type}},"scope":{{scope_name}},"summary":{{summary}},"context":{{context}},"check":{{diagnostic_command}},"doctor":{{doctor_command}}}'

rules:
  - name: default-alerts
    routes: []                                        # omitted or [] = match all routes; non-empty = match listed route names
    subscriptions: []                                 # omitted or [] = match all subscriptions; non-empty = match listed subscription names
    events:                                           # omitted or [] = match ALL operational events (including recovery); non-empty = explicit subset of allowlist below
      - sub_refresh_failed
      - apply_rolled_back
      - expiry_warning
      - expiry_critical
      - expired
      - quota_warning
      - quota_critical
      - quota_exhausted
      - route_outage
      - subscription_outage
      - recovery
    min_severity: warning                             # info | warning | critical (default warning)
    channels:
      - ops-dingtalk
      - feishu-alerts
```

### Channel Field Legality Matrix (`exit 3` on violation)
| Field | `type: dingtalk` | `type: webhook` (`generic`/`feishu`/`slack`) | `type: webhook` (`telegram`) | `type: webhook` (`custom`) |
| --- | --- | --- | --- | --- |
| `name`, `instance_id` (`^[0-9a-f]{32}$`), `url_file` | Required | Required | Required | Required |
| `enabled` | Optional (default `false`) | Optional (default `false`) | Optional (default `false`) | Optional (default `false`) |
| `secret_file` | Optional | **Forbidden** | **Forbidden** | **Forbidden** |
| `preset`, `headers_file` | **Forbidden** | Optional (`preset` defaults `generic`) | `preset: telegram` required; `headers_file` optional | `preset: custom` required; `headers_file` optional |
| `chat_id` (non-empty string) | **Forbidden** | **Forbidden** | **Required** | **Forbidden** |
| `custom_body_template` (non-empty valid JSON template with all mandatory placeholders) | **Forbidden** | **Forbidden** | **Forbidden** | **Required** |

### Canonical Preset Request Bodies & Ack Policy
All outbound HTTP POSTs send `Content-Type: application/json; charset=utf-8` with redirects disabled and embed `event_id` (stable across retries for receiver deduplication), affected scope, concise summary, relevant snapshot-age/quota/route context, `diagnostic_command`, and `doctor_command`:
- **`dingtalk`**: `{"msgtype":"markdown","markdown":{"title":"[Hoopa <severity>] <event_type> (<scope_name>)","text":"...<summary>...\nContext: <context_summary>\nEvent ID: <event_id>\nCheck: `<diagnostic_command>`\nDoctor: `<doctor_command>`"}}`; signed per attempt with query `?timestamp=<ms>&sign=<urlenc(base64(hmac_sha256(secret, ts+"\n"+secret)))>` when `secret_file` is set; **ack requires HTTP `2xx` AND parsed JSON `errcode == 0`** (unreadable/non-JSON body on HTTP `200` → `unconfirmed`).
- **`feishu`**: `{"msg_type":"text","content":{"text":"[Hoopa <severity>] <event_type> (<scope_name>)\n<summary>\nContext: <context_summary>\nEvent ID: <event_id>\nCheck: <diagnostic_command>\nDoctor: <doctor_command>"}}`; ack requires HTTP `2xx`.
- **`slack`**: `{"text":"[Hoopa <severity>] <event_type> (<scope_name>)\n<summary>\nContext: <context_summary>\nEvent ID: <event_id>\nCheck: `<diagnostic_command>`\nDoctor: `<doctor_command>`"}`; ack requires HTTP `2xx`.
- **`telegram`**: `{"chat_id":"<channel.chat_id>","text":"[Hoopa <severity>] <event_type> (<scope_name>)\n<summary>\nContext: <context_summary>\nEvent ID: <event_id>\nCheck: <diagnostic_command>\nDoctor: <doctor_command>"}`; ack requires HTTP `2xx`.
- **`generic`**: `{"schema_version":"v1","event_id":"...","event_type":"...","severity":"...","transition":"...","scope_kind":"...","scope_name":"...","affected_routes":[...],"summary":"...","context":{...},"diagnostic_command":"...","doctor_command":"...","occurrence_count":N,"created_at":"..."}`; ack requires HTTP `2xx`.
- **`custom`**: Rendered JSON from `custom_body_template` using strictly allowlisted JSON-typed placeholders (JSON-encoded strings for `{{event_id}}`, `{{event_type}}`, `{{severity}}`, `{{transition}}`, `{{scope_kind}}`, `{{scope_name}}`, `{{summary}}`, `{{diagnostic_command}}`, `{{doctor_command}}`, `{{created_at}}`; JSON object for `{{context}}`; JSON integer for `{{occurrence_count}}`); **mandatory placeholders** (`{{event_id}}`, `{{scope_name}}`, `{{summary}}`, `{{context}}`, `{{diagnostic_command}}`, `{{doctor_command}}`) MUST ALL be present (`exit 3` if any is omitted), and rendering against a representative sample event MUST parse as valid JSON; ack requires HTTP `2xx`.

### State-to-Event Mapping & Rule Matching Matrix
| Operational Event Type | Default Severity | Transitions Emitted | Scope Kind | Recovery Behavior |
| --- | --- | --- | --- | --- |
| `sub_refresh_failed` | `warning` | `opened` → `recovered` | `subscription` | Recovers on next accepted valid node fetch |
| `quota_warning` / `quota_critical` / `quota_exhausted` | `warning` / `critical` / `critical` | `opened` / `escalated` → `recovered` | `subscription` | Escalates cleanly across thresholds on the same incident; recovers on billing-cycle rollover / drop below warning |
| `expiry_warning` / `expiry_critical` / `expired` | `warning` / `critical` / `critical` | `opened` / `escalated` → `recovered` | `subscription` | Escalates cleanly across thresholds; recovers on renewed `expire` above warning |
| `route_outage` | `critical` | `opened` → `recovered` or `superseded` | `route` | Recovers on 1 fresh candidate success; `superseded` (0 route recovery) on escalation to `subscription_outage` or route removal/unpublishing |
| `subscription_outage` | `critical` | `opened` → `recovered` or `superseded` | `subscription` | Recovers on 1 fresh candidate success; `superseded` (0 recovery) on subscription removal/retirement |
| `apply_rolled_back` | `warning` | `completed` (point-in-time) | `core` | Completed event only; never creates open incident or recovery |
| `notify_test` | `info` | `test` (explicit `POST /v1/notify/test` only) | `core` | Never routed via `rules[]`; dispatches directly to named channel |

- **Rule Conjunction (`AND`) & `recovery` Flag Semantics**: A rule matches an opening/escalated/completed event iff ALL four clauses hold: (1) `severity >= min_severity`, (2) `events` is omitted/`[]` OR contains `event_type`, (3) `routes` is omitted/`[]` OR (`scope_kind == "route" && scope_name ∈ routes`) OR (`scope_kind == "subscription"` and any `r ∈ affected_routes` is in `routes`), (4) `subscriptions` is omitted/`[]` OR (`scope_kind == "subscription" && subscription_name ∈ subscriptions`). `scope_kind == "core"` matches only rules with empty `routes` and empty `subscriptions`.
- **`recovery` Opt-In Flag**: `recovery` in `rules[].events[]` controls whether a channel that matched and received an opening alert (`confirmed` or `unconfirmed`) also receives the recovery notice — frozen as `send_recovery: true` in `frozen_target_json` when at least one matching rule for that channel at opening time had `events` omitted/`[]` or included `"recovery"`. A rule listing *only* `events: [recovery]` matches `0` opening events and therefore sends `0` unsolicited recoveries!

### Notification Security & Validation Rules
- **Uniqueness & Reference Integrity**: `channels[].name` and `channels[].instance_id` (`^[0-9a-f]{32}$`) MUST be globally unique across `channels[]` (`exit 3` on duplicates). Every name in `rules[].channels[]` MUST reference a defined channel in `channels[]` or `"terminal-log"`, `rules[].name` MUST be unique, `min_severity` MUST be `info|warning|critical`, and every entry in `rules[].events[]` MUST be in the supported allowlist (`exit 3` on violation).
- **Refs-Only Secret Hygiene, Single-FD Read & Recipient Binding**: Inline `url`, `secret`, or `headers` fields are **rejected** by strict YAML unknown-field validation (`exit 3`, never echoing raw input). Every secret file referenced by `url_file`, `secret_file`, or `headers_file` MUST be an absolute path to a regular file owned by the current UID with exact mode `0600` (verified via `Fstat` on the opened FD, bounded `<= 16 KiB`, identical to `v0.1` `url_file`). `headers_file` MUST be a flat string-to-string YAML/JSON map rejecting CRLF/control characters and hop-by-hop headers (`Host`, `Content-Length`, `Transfer-Encoding`). Queued deliveries freeze all delivery inputs (`origin`, `preset`, `custom_body_template`, `telegram_chat_id`, `fetch`, `allow_insecure_loopback`, `timeout_ms`, `send_recovery`) plus SHA-256 content digests (`url_file_sha256`, `secret_file_sha256`, `headers_file_sha256`) at enqueue time; on each dispatch attempt the sender opens each secret file **once** (`O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, `Fstat` `0600`), verifies its SHA-256 digest against `frozen_target_json`, and signs/renders/sends strictly from those exact in-memory bytes (stopping with `channel_secret_changed_after_enqueue` and settling `unconfirmed` if `ambiguity_flag == 1` or `failed` if `0` on mismatch).
- **Reserved Name**: `"terminal-log"` is reserved for the built-in local event log channel (type `"terminal-log"`, always active; cannot be redefined, disabled, or tested via `POST /v1/notify/test`).
- **HTTPS & Loopback Test Rule**: External webhook URLs MUST use `https://` unless `allow_insecure_loopback: true` AND the parsed URL host is strictly literal `127.0.0.1` or `::1` AND `fetch.mode == "direct"`. Embedded URL userinfo is rejected (`exit 3`) without echoing.
- **No Automatic Redirects**: All webhook POST requests disable automatic HTTP redirects (both same-origin and cross-origin `301`/`302`/`303`/`307`/`308` are treated as non-2xx errors and never followed), preventing credential leakage across origins via headers, query strings, paths, or POST bodies.
- **Custom Template Safety**: `custom_body_template` is REQUIRED when `preset == "custom"` and FORBIDDEN on all other presets (`exit 3`), MUST include all six mandatory placeholders (`{{event_id}}`, `{{scope_name}}`, `{{summary}}`, `{{context}}`, `{{diagnostic_command}}`, `{{doctor_command}}`; `exit 3` if any is missing), and MUST produce valid JSON using strictly allowlisted typed placeholders with JSON-safe encoding (zero Go `text/template` method execution!).
- **Sanitized Validation & Receiver Errors**: Malformed secret files (invalid URL, bad YAML/JSON headers, oversized file, wrong mode) and remote receiver error replies MUST NEVER echo secret-file contents, raw header values, invalid JSON tokens, or raw webhook response bodies — expose only channel name, HTTP status code/class, and typed safe reason codes.
- **Deferred Application Scope**: `rules[].applications` is NOT accepted in `v0.2` (strictly deferred until `v0.3`/`v1.0` events carry verified per-application attribution).
