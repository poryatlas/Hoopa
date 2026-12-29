# Recovery on Linux over SSH

English · [简体中文](RECOVERY.zh-CN.md) · [Back to README](../README.md)

Use the same Unix account and Hoopa workspace throughout. If you normally pass `--home`, keep passing it. Keep an independent SSH session and your previous proxy setup available until the affected route works again.

| Symptom | Start here |
| --- | --- |
| A Gate may still expose a service | Check Serve before changing the daemon or its binaries. |
| The daemon fails at startup | Read the error code. For a database error, leave it stopped and check telemetry. |
| The daemon runs but the proxy is down | Compare `hoopa core status`, `hoopa deps check` and `hoopa status`. |
| A successful publication changed the wrong port | Compare runtime history before restoring a snapshot. |
| Alerts stopped arriving | Check notification health and preview eligible deliveries. |

With the daemon unavailable, start with local records.

```sh
hoopa status --offline
hoopa deps check --offline
hoopa gate list --offline
hoopa breaker list --offline
```

Offline observations cannot establish current service availability. With the daemon running, use `hoopa status --require-ready --route private-net`, replacing `private-net` with your managed route. Exit 6 means a local prerequisite is missing or unverified. An earlier `apply --require-ready` can return 6 **after publication**. Check the active snapshot before retrying. A working local listener alone cannot verify a remote destination.

## Verify Gate removal first

Hoopa schedules TTL removal of background Serve mappings. If Hoopa crashes while Tailscale keeps serving, access may continue past expiry. Startup retries overdue cleanup. For a hard cutoff, arrange an independent way to stop access before opening the Gate.

```sh
hoopa gate list
hoopa gate audit --json
```

Audit requires the live daemon. It compares recorded leases with local Serve state. Check `verified`, `cleanup_pending` and each mapping's `due` and `state`. A zero active count alone cannot establish removal. Treat `verified=false`, `unknown` or `ambiguous` as unresolved. Check the selected node, private socket or host operator permissions. Preserve the lease records and unrelated host mappings.

To end a valid lease early, use `hoopa gate close preview` and replace `preview` with the actual lease name. For overdue leases, interrupted opens or failed cleanup, retry removal and inspect the result.

```sh
hoopa gate reap
hoopa gate audit --json
```

If cleanup still fails, keep the affected service inaccessible by other authorized means. Avoid a global Serve reset. With Tailnet authorization, verify from a second device that the old endpoint is unreachable and unrelated mappings still work. Avoid sharing login URLs or raw Gate output.

## Repair storage with the daemon stopped

Graceful shutdown attempts to revoke all Gates and stops managed userspace Tailscale. This can interrupt shared outbound traffic. Plan a maintenance window. For the installed user unit run `hoopa service stop`. For a foreground daemon run `hoopa daemon stop` from another shell. Mihomo normally survives daemon shutdown. To stop it intentionally too, use `hoopa core stop` before stopping the service or `hoopa daemon stop --with-core` for a foreground daemon.

```sh
hoopa telemetry check --json
hoopa telemetry backup --dry-run
hoopa telemetry backup --json
```

Review each result separately. Check can exit 1 while still returning a report. Keep the backup directory name from `data.backup`. Its private files may contain usage and delivery metadata. Never upload the directory or remove the original database, sidecars or `breakers.json` to clear an error.

| Finding | Action |
| --- | --- |
| `telemetry_snapshot_corrupt` or `telemetry_snapshot_unavailable` with `live=ok` | Restart the daemon to publish a fresh `telemetry-ro.db`. Check `hoopa usage --offline --json`. |
| `telemetry_live_corrupt` or `telemetry_live_unavailable` | For a corrupt or missing `telemetry.db`, preview recovery from the verified read-only image. |
| `journal_pending`, `unsafe`, `unsupported`, unknown breaker state or no valid source | Keep the daemon stopped. Preserve the files for journal, permission, version or ledger repair. Hoopa refuses unsafe replacement. |

```sh
hoopa telemetry restore --dry-run --json
```

For a previous backup, set `backup` to its directory name and append `--from "$backup"` to both restore commands. Recovery uses the published image in that directory. Check `gap_start` and `gap_end`. Only if you accept this possible loss window, run `hoopa telemetry restore --apply --json`. It backs up originals again, preserves independent breaker restrictions and marks restored pending or in-flight deliveries unconfirmed. If interrupted, repeat the check first.

Hoopa checks the selected backup and the current readable snapshot against the independent breaker ledger. An active restriction must still be covered or have a later recorded reset. Recovery closes expired and reset incidents without sending a notification. If the backup could lose delivery evidence and allow duplicates, both preview and apply refuse it with exit 8. Try the current snapshot or a newer verified backup. Keep the ledger and original databases intact.

After `applied=true`, restart the daemon using its original launch method. Inspect `hoopa breaker list` and `hoopa usage --window month --json` for restrictions and gaps. Keep the recovery plan in the backup even if no prior metering segment existed.

## Restore service after SSH logout or reboot

Run `hoopa service status` for the installed user unit. Check `manager`, `active`, `enabled` and `linger`. If the user manager is unavailable, run `hoopa daemon run` in a persistent session and check the user bus with the administrator. Start only one daemon per workspace. Enabling a unit starts it with the user manager. Persistence after logout and startup before login depend on host policy and linger. Hoopa leaves linger unchanged.

For an existing Hoopa-managed unit, use `hoopa service start` to run it now and `hoopa service enable` only if you want future automatic starts. Compare `hoopa deps check --json` in the running setup for CLI and daemon PATH differences.

By default a daemon can adopt a surviving managed core. If the core is stopped, inspect `hoopa core status` and use `hoopa core start` for a verified snapshot. To opt into cold recovery on subsequent daemon starts, review and set the policy.

```sh
hoopa config set core.startup restore --dry-run
hoopa config set core.startup restore
```

A previously healthy, verified runtime is eligible for one launch attempt. An intentional core stop is respected. Review `hoopa status --json` for the startup result, reason and attempt count. Resolve ownership, port, dependency or snapshot conflicts before manual recovery. Use `hoopa config set core.startup manual` to return to manual starts.

## Choose which change to undo

**Runtime configuration.** Failed activation already uses automatic recovery. Bare `hoopa rollback` revalidates the last known good snapshot, which can be the current one. To undo a successful publication, inspect up to ten retained entries with the daemon running.

```sh
hoopa rollback list
hoopa rollback diff previous
```

Use `hoopa rollback previous` after accepting the restart impact. For a specific entry, set `snapshot` to its listed ID, inspect `hoopa rollback diff "$snapshot"` and run `hoopa rollback --to "$snapshot"`. Verify the active ID and ports. Restore leaves disk declarations unchanged and does not restore Gate leases. Reconcile the declarations and inspect `hoopa apply --dry-run` before publishing again. Keep active breakers in force. A port conflict with a Gate leaves the existing mapping in place. If the core was stopped before a failed history restore, it stays stopped. Check the cause before trying a manual start. Let the current daemon finish any pending recovery before switching back to an older version.

**Dependency selection.** If an upgrade caused the failure, inspect the selected and running versions.

```sh
hoopa deps list
hoopa deps check --json
hoopa deps rollback mihomo --dry-run
```

If the previous choice is suitable, run `hoopa deps rollback mihomo`. It may select PATH. Explicit paths still win. Restart a running managed core with `hoopa core restart` during maintenance. For the userspace pair, replace `mihomo` with `tailscale` in the rollback commands, check Gate cleanup and restart the Hoopa daemon in a maintenance window. Leave the system Tailscale service and login identity alone. Recheck dependency versions, route readiness and any authorized destination. For the Hoopa executable itself, follow the binary recovery instructions in the [README](../README.md).

## Repair notifications

```sh
hoopa notify channels
hoopa events list --state open
hoopa notify replay --dry-run --json
```

These steps need a live daemon for channel inspection and replay. Offline, use `hoopa doctor --offline` and `hoopa events list --offline` for local evidence. If status shows `config_error`, fix `config/notify.yaml` and private channel files. Check disabled channels and rules separately. Pending retries may already be scheduled.

Preview again after repair. Only with permission to contact the listed recipients, run `hoopa notify replay --apply`. It recomputes current matches, skips confirmed, ambiguous and queued deliveries, and can retry definitive failures. Inspect `deferred` and check delivery results in `hoopa events`. Queuing alone gives no delivery guarantee. `hoopa notify test` also sends a real message.

See the [recovery contract](../specs/005-linux-ssh-readiness/contracts/recovery.md) and [dependency contract](../specs/005-linux-ssh-readiness/contracts/deps.md) for automation details.
