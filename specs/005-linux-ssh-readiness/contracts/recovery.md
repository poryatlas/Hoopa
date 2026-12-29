# Notification and telemetry recovery

These additions use the existing [v1 envelope and notification API](../../002-metering-health-alerts/contracts/control-api-v2.md). They preserve the SQLite schema version, disabled-by-default external delivery, and existing channel and test commands.

## Notification status

`GET /v1/status`, `hoopa status` and `hoopa doctor` can include a `notify` object. For compatibility, status omits it when no configuration or outstanding delivery requires attention. Older daemons can also omit it. No origin, secret path, recipient, payload or raw error appears in this object.

| Field | Meaning |
| --- | --- |
| `state` | `unconfigured` means no file. `disabled` means no enabled external channel is referenced. `config_error` covers invalid configuration or unreadable files on any enabled channel, including one with no matching rule. Other values are `failed`, `retrying`, `pending`, `ready` and `unknown`. |
| `delivery_known` | Whether the ledger could be read. Counts are null when unavailable. |
| `pending` / `retrying` | Pending plus in-flight deliveries / pending deliveries with a prior attempt. |
| `failed` | Failed, dropped or unconfirmed deliveries for open incidents or the latest delivery per channel instance. |

`ready` describes local configuration and ledger state. It does not prove delivery. Offline inspection uses local syntax and the last published ledger without following secret references. Run `hoopa notify channels` to investigate. `hoopa notify test <channel>` sends a real request.

## Replay after repair

```sh
hoopa notify replay --dry-run --json
hoopa notify replay --apply
```

The authenticated live-only endpoint is `POST /v1/notify/replay`. It accepts no query parameters and one JSON object with an optional Boolean `apply` (default false). Omitting both CLI flags previews. Combining them is a usage error. Invalid configuration or unreadable enabled channel files return HTTP 422 and exit 3. A successful response contains `applied`, `deliveries` (an array of `event_id` and `channel` pairs) and `deferred` (queue capacity exceeded). An applied result confirms queue processing, with delivery outcomes available through `hoopa events`.

Each request matches current rules against the latest opening or escalation of each open incident. It excludes resolved, completed and superseded incidents, tests, one-shot connection and burst audits, past UTC budget months, expired breaker and Gate warnings, and archived Gate warnings. Preview and apply evaluate expiry and the UTC month after acquiring the writer transaction. Results may change after preview.

Each event and channel instance has one delivery identity. Only missing or definitively failed or dropped deliveries qualify. A retry freezes current recipient settings and resets the bounded attempt cycle. Ambiguous, confirmed, queued and in-flight deliveries are excluded. Preview never queues. Apply wakes the existing dispatcher after commit.

## Offline telemetry maintenance

Stop the daemon first. Keep the existing state and independent breaker ledger private. All commands support `--json` and run locally without a Control API endpoint.

```sh
hoopa telemetry check
hoopa telemetry backup --dry-run
hoopa telemetry backup
hoopa telemetry restore --dry-run
hoopa telemetry restore --apply
```

* Startup distinguishes `telemetry_live_corrupt` and `telemetry_live_unavailable` (missing or empty live file beside a published image) from `telemetry_snapshot_corrupt` and `telemetry_snapshot_unavailable` on offline reads. If only the published image is damaged, back up and restart the daemon to republish it.
* Check and preview use verified descriptors without writes. Mutations hold the exclusive daemon lock and validate workspace ownership. `live` and `snapshot` describe the inputs as `ok`, `missing`, `corrupt`, `unsupported` or `unsafe`. A nonempty live WAL or rollback journal gives `journal_pending`. Preserve it for SQLite recovery. Check returns a report with exit 1 for unhealthy initialized storage and exit 0 for healthy or empty storage.
* Backup copies the live file, SQLite sidecars, published image and breaker ledger when present into a private `state/telemetry-backup-<id>/` directory. Preserve these files locally. They may contain private usage or delivery metadata.
* Restore defaults to preview. Its source is a verified published `telemetry-ro.db`. Supply `--from <backup>` with the directory name returned in `backup` to select a previous local backup's published image. Without an intact image, keep originals for manual recovery. Restore refuses healthy, unsafe, unsupported and journal-pending live stores.
* Restore requires a readable breaker ledger or evidence consistent with no restrictions. A database with no telemetry tables cannot replace an existing published image. Check and restore require a valid publication timestamp no later than the current time. Every unexpired trip in the selected image, its backup ledger or the current readable image needs a current restriction covering its lifetime or a later explicit reset watermark. Recovery closes stale occurrences without creating a recovery event. A selected backup must retain evidence that prevents replay of deliveries already confirmed, queued or uncertain in the current image. Ambiguity blocks recovery with `recovery_required` (exit 8). Restore never replaces `breakers.json`.
* Apply backs up originals before staging and atomically replacing the live database. Restored queued or in-flight deliveries become unconfirmed to prevent automatic duplicates. `gap_start` and `gap_end` bound possible lost observations. The private backup retains a recovery plan. If a metering segment exists, a discontinuous `daemon_downtime` gap marks incomplete coverage. Check `applied`, restart the daemon, and verify usage, breaker state and publication. An interrupted or uncertain restore requires a fresh check before retry.
