# Contract: Additive v0.2 CLI Surface & Exit Codes

**Feature**: `002-metering-health-alerts` | **Compatibility**: Strictly additive over [cli-and-exit-codes.md](../../001-core-control-plane/contracts/cli-and-exit-codes.md)

Every `v0.1` command, flag, `--json` envelope, and exit code (`0, 1, 2, 3, 4, 5, 6, 7, 8, 126, 127, 130`) remains unchanged. Global flags (`--home <dir>`, `--json`) apply uniformly to all new `v0.2` commands.

---

## 1. Exit Code Mapping for v0.2 Commands

Reuses the exact `v0.1` exit code table with zero breaking changes:

| Exit Code | Meaning in `v0.2` |
| --- | --- |
| `0` | Successful query or operation (including empty history, degraded/unknown health or quota results, or completed `health check` with 0 failures) |
| `1` | General runtime/I/O error, partial `health check --all` failure, live-refused daemon TCP dial (`ErrDaemonLiveRefused`), corrupt `daemon.json`, corrupt/missing published `telemetry-ro.db` on an initialized home, or failed/unconfirmed `notify test` delivery |
| `2` | CLI syntax/argument error, invalid flag value, malformed `event-id`, or `--offline` passed to a live-only command (`health check`, `notify channels`, `notify test`) |
| `3` | Validation or precondition failure (invalid `config.yaml`/`notify.yaml`, `config_dir` / `.state-owner.json` workspace binding mismatch checked pre-RPC per `v0.1`, `< 2` independent outage targets or disallowed loopback targets, `404 not_found` unknown subscription/route/event/channel, disabled channel, built-in `terminal-log` on `notify test`, invalid secret-file permissions) |
| `4` | Live daemon required (`health check`, `notify channels`, `notify test`) and daemon is offline or draining (`503 daemon_stopping`) |
| `5` | Control API `401 unauthorized` or daemon TCP peer-identity mismatch (NEVER hidden by offline disk fallback!) |
| `6` | Explicitly configured outbound route (`--route` / `fetch.route`) for single-target subscription refresh (`health check --sub <name>`, returning HTTP `409` alone or HTTP `200` with `refreshed[].error_code == "route_unavailable"` on combined `--sub <name> --outage`) or webhook delivery (`notify test`) is unavailable/unpublished (combined `health check --sub X --outage` exact precedence: `3 > 6 > 1 > 0`; bulk `--all` partial failures exit `1`) |
| `130` | User interrupt (`SIGINT`/`SIGTERM`) during CLI execution |

(Full HTTP/error-code/reason/exit-code mapping is defined normatively in [control-api-v2.md](control-api-v2.md) §4.)

---

## 2. Online vs. `--offline` Resolution Contract

- **Explicit `--offline`** (supported on `usage`, `quota`, `health status`, `events`):
  - Never dials the daemon or creates any directory/file under `--home`.
  - Reads `<state>/telemetry-ro.db` directly via zero-write verified-FD immutable reader (immune to concurrent `unix.Renameat`; `source: "offline_snapshot"`, `daemon_state: "unknown"`, `commit_seq: N`).
  - Uninitialized/empty home → exit `0` with `has_observations: false`, `latest_observed_at: null`, `commit_seq: null`, empty arrays `[]`.
  - Initialized home (`telemetry.db` exists) missing `telemetry-ro.db`, or corrupt `telemetry-ro.db` → exit `1` with explicit error code (`telemetry_snapshot_unavailable` / `telemetry_snapshot_corrupt`).
- **Default (omitting `--offline`) on read-only history commands** (`usage`, `quota`, `health status`, `events`):
  - Attempts authenticated loopback query to the running daemon first.
  - Falls back automatically to `<state>/telemetry-ro.db` **ONLY** on verified daemon absence (`ErrDaemonAbsentOrDead`: `daemon.json` absent or recorded PID verified dead).
  - Authorization errors (`401` → exit `5`), peer-identity mismatches (`ErrPeerIdentityMismatch` → exit `5`), config/state owner mismatches (exit `3`), live-PID TCP refusal (`ErrDaemonLiveRefused` → exit `1`), and corrupt `daemon.json` (`ErrCorruptDiscovery` → exit `1`) MUST surface immediately and NEVER fall back silently to disk.
- **Live-only commands** (`health check`, `notify channels`, `notify test`):
  - Passing `--offline` fails immediately with exit `2`.
  - Daemon offline or draining fails with exit `4`.

---

## 3. Additive CLI Command Tree (`v0.2`)

### 3.1 `hoopa usage` — Cumulative Metering & Multi-Dimensional Breakdown
```text
hoopa usage [summary | by-route | by-sub | by-process | by-domain | by-node]
  [--window day|week|month]   # default: day (UTC calendar day, Monday-start week, UTC calendar month)
  [--compare]                 # compare the two most recently completed like periods
  [--offline]                 # zero-write disk-only read from telemetry-ro.db
  [--json]                    # exact GET /v1/usage data envelope
```
- Human-readable table explicitly prints: time window (UTC), `coverage` (`complete`/`incomplete`), `gap` annotations & overlapping gap spans, `proxied` / `direct` / `unattributed` totals, overflow notice when `overflow_truncated == true`, and explicit `unknown` for external routes or unattributed entries.

### 3.2 `hoopa quota` — Dual-Source Plan Quota Tracking
```text
hoopa quota [list | show <sub-name>]
  [--offline]
  [--json]                    # exact GET /v1/quota data envelope
```
- Human-readable output displays per subscription: remote snapshot used / total (`unknown` if omitted), snapshot age + stale marker, raw local attributable bytes (separately from provider units), estimated used / remaining, expiry countdown (`expired` if past), explicit **lower-bound** notice when `local_delta_is_lower_bound == true`, and **incomplete coverage** notice when `incomplete_coverage == true`.

### 3.3 `hoopa health` — Three-Signal Health & On-Demand Checks
```text
hoopa health [status] [--sub <name>] [--route <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
```
- `health status` (default when subcommand omitted) renders the three strictly separated columns: **Plan Quota**, **Refresh Health (with cache age)**, and **Live Node Availability**.
- `health check` requires the running daemon (`POST /v1/health/check`), rejects malformed inputs first (`400` → exit `2`), validates preconditions next (`422`/`404` → exit `3`), executes subscription refresh only when `--sub`/`--all` is given and an outage round only when `--outage` is given (never publishing live routes), returns `409` → exit `6` for single-sub `--sub <name>` alone with an unavailable outbound route, and maps HTTP `200` deterministically: exit `6` when single-sub `--sub <name> --outage` records `refreshed[].error_code == "route_unavailable"`, else exit `1` when `partial_failure == true` (including bulk `--all` failures, matching `hoopa sub update --all`), else exit `0` (refresh-only `--all` where all succeed yields `outage_round: null`, `partial_failure: false`, exit `0`; valid `outage_round` diagnostic outcomes exit `0` when no refresh failed).

### 3.4 `hoopa events` — Incident, Event & Delivery History
```text
hoopa events [list] [--type <event-type>] [--severity info|warning|critical]
  [--scope-kind route|subscription|core] [--scope <name>]
  [--state open|resolved|superseded|completed] [--after-seq <N>] [--limit <1..500>]
  [--offline] [--json]                     # exact GET /v1/events data envelope

hoopa events show <event-id> [--offline] [--json]
                                           # exact GET /v1/events/{event_id} data envelope (works across full retained history!)
```
- Human-readable output lists incident/event sequence, timestamp, type, severity, scope, transition (`opened`/`escalated`/`recovered`/`superseded`/`completed`/`test`), occurrence count, per-channel delivery state (`pending`/`in_flight`/`confirmed`/`failed`/`dropped`/`unconfirmed`), runnable `v0.2` `diagnostic_command`, and suggested `doctor_command` entry point — strictly redacted.

### 3.5 `hoopa notify` — Notification Channel Inspection & Testing
```text
hoopa notify channels [--json]          # GET /v1/notify/channels (live-only; --offline fails exit 2; redacted, includes built-in terminal-log & in_flight_count)
hoopa notify test <channel> [--json]    # POST /v1/notify/test (live-only; --offline fails exit 2; terminal-log fails exit 3; exit 0 confirmed, exit 1 failed/unconfirmed)
```

### 3.6 Additive Flag on Existing `hoopa sub add` (Backward Compatible)
```text
hoopa sub add <name> (--file <path> | --url-file <path>) [--direct | --route <name>] [--shared true|false|unknown] [--json]
```
- `--shared` is optional (default `unknown` → `shared_multi_device: null` → lower-bound notice active by default). All existing `v0.1` `hoopa sub` invocations remain 100% backward compatible.
