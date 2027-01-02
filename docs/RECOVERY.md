# Recovery on Linux SSH & macOS

English · [简体中文](RECOVERY.zh-CN.md) · [Back to README](../README.md) · [Setup & Migration](LINUX-SSH.md)

Use the same Unix account and Hoopa workspace throughout. If you normally pass `--home` or `HOOPA_HOME`, keep using the exact same path. Keep an independent SSH session (on Linux) and your previous proxy setup available until the affected route works again.

| Symptom | Start here |
| --- | --- |
| Need immediate Ring cutoff or active Gate/Relay teardown | Run `hoopa ring lockdown` first, then inspect `hoopa ring status --json` and `hoopa ring audit --json`. |
| Ring refuses traffic after sleep/wake or clock jump (`clock_untrusted`) | Verify OS clock sync, inspect `hoopa ring status --json`, and reauthorize explicitly. |
| Revocation or disable returned `revocation_unconfirmed` | Verify forced plugin exit and zero surviving listeners/UDP bindings before proceeding. |
| Ring startup blocks on unexpected Relay preference | Remediate dirty on-disk Relay preference instead of editing state files manually. |
| `hoopa ring migrate --apply` stopped midway or blocked | Keep daemons stopped, check `hoopa ring migrate --dry-run --json`, and resume cleanly. |
| Daemon fails at startup with database/schema error | Leave daemon stopped and run `hoopa telemetry check --json` (note SQLite v1→v2 compatibility). |
| Daemon runs but proxy is down or wrong port published | Compare `hoopa core status`, `hoopa deps check`, and `hoopa rollback list` (note macOS controlled restart). |
| Alerts stopped arriving | Check `hoopa notify channels` and preview `hoopa notify replay --dry-run --json`. |

With the daemon offline, start with read-only local records (these never start `hoopa-ring` or send network probes):

```sh
hoopa status --offline
hoopa deps check --offline
hoopa deps check hoopa-ring --offline
hoopa ring status --offline --json
hoopa breaker list --offline
```

Offline observations report unverified live fields (such as live `effective` capabilities, `lockdown`, or active Gate counts) as `null`/`unknown` so they never falsely imply everything is stopped or unlocked. With the daemon running, use `hoopa status --require-ready --route <name>` and `hoopa ring status --require-ready --json` (exit `6` means a local prerequisite is missing or unverified).

## Offline Ring pair upgrade and rollback

Use this procedure for the **0.2.2 → 0.2.3** transition and its reversal in the same workspace. For a first install, verify the 0.2.3 release media, then use `hoopa deps install hoopa-ring --file "$RING_ARCHIVE"` and `hoopa deps check hoopa-ring --offline --strict`. The older `ring migrate` command handles retired external Gate configurations.

1. Keep an independent management channel and stop automatic restarts. Record both versions and revisions with `hoopa version --verbose --offline`. Keep the trusted release archives. Verify each archive against independently authenticated checksums. Set `OLD_SHA` to the lowercase SHA-256 of the **extracted 0.2.2 hoopa executable** from those verified media. A digest copied from the installed receipt or an unverified local binary cannot establish trust.
2. Set `CLI` to the absolute path of the installed, user-owned regular file named `hoopa`. Use a separate, verified 0.2.3 executable as `NEW` and the matching platform's local 0.2.3 companion tarball as `RING_ARCHIVE`. Use canonical paths without symlinks or hard links. The CLI must be mode 0700 or 0755. Its replacement is private (0700). Only its owner may write it or its parent directories. Use this procedure for a CLI dedicated to one workspace.
3. Before rollback, run `hoopa ring service list`. Pause then disable every approved name with `hoopa ring service pause NAME` and `hoopa ring service disable NAME`. Cancel outstanding preparation with `hoopa ring operation cancel ID`. Confirm there are no pending requests, handshakes, connections or listeners. Before either switch, close remaining Gates, run `hoopa ring down`, check the status and audit, and stop the daemon and plugin. Resolve any unconfirmed revocation first. Do not use an offline status report as proof of shutdown.
4. Run only the desired direction. Keep the same account and workspace flags or environment throughout. The command replaces the installed CLI and selects the corresponding verified plugin. It never starts either process as a daemon.

Upgrade or re-upgrade with the trusted old installation still in place.

```sh
"$CLI" deps check hoopa-ring --offline --strict
"$NEW" deps migrate hoopa-ring --to 0.2.3 --cli "$CLI" \
  --old-cli-sha256 "$OLD_SHA" --file "$RING_ARCHIVE" --json
"$CLI" deps check hoopa-ring --offline --strict
```

To roll back after the shutdown checks above, use the same separate 0.2.3 executable.

```sh
"$NEW" deps migrate hoopa-ring --to 0.2.2 --cli "$CLI" \
  --old-cli-sha256 "$OLD_SHA" --json
"$CLI" deps check hoopa-ring --offline --strict
```

The tool keeps both plugin directories. It saves the old CLI, original selection, compatible Ring declaration and migration progress privately under `state/deps/hoopa-ring/`. Rollback restores the pre-upgrade `config/ring.yaml` or its original absence. Review subsequent configuration edits before reapplying them. The procedure never restores node keys, enrollment, grants or security records from a backup. An initialized Ring stays in persistent lockdown after rollback. Check the latest stops, identity, logout and quarantine state before deliberately unlocking. Re-upgrading retains disabled services. Public certificate transparency records are permanent.

**If interrupted**, keep the daemon stopped. Rerun the interrupted migration command with identical inputs. After a verified recovery point is saved, an interrupted upgrade can also return to 0.2.2 using the rollback command. Once the `.ring-pair-migration` hard-link startup barrier is created, any **newly started** 0.2.2 or 0.2.3 daemon is refused because `.daemon.lock` no longer has a link count of 1; 0.2.3 also re-verifies the single link after acquiring `flock`. Because the released 0.2.2 binary does not re-check the link count after `flock`, an old 0.2.2 daemon that already opened `.daemon.lock` **before** migration began cannot be relied upon to block itself if migration crashes and it keeps running—you **must confirm the old daemon is fully stopped and not concurrently restarted** before running `hoopa deps migrate hoopa-ring`. Never edit the lock, journal, selection or receipts. Missing or inconsistent proof requires trusted recovery media and investigation while stopped. Restart manually only after `phase=reverified` and a successful offline strict check.

## Emergency `hoopa ring lockdown` and `unlock`

Whenever you suspect unintended Tailnet exposure, unexpected Gate activity, or unauthorized Peer access, trigger persistent lockdown immediately:

```sh
hoopa ring lockdown --json
hoopa ring status --json
hoopa ring audit --json
```

`hoopa ring lockdown` immediately seals new admission, revokes all three capabilities (`outbound`, `inbound`, `relay`), terminates active outbound streams and Gate connections within `<= 2s`, verifies 3-way Relay release (zero sessions, `RelayServerPort == nil`, OS UDP release), reaps `hoopa-ring`, and persists the lock under `state/ring/`. Persistent lockdown overrides daemon restarts, `hoopa apply`, `hoopa rollback`, and recurring schedule windows.

- **If lockdown returns `lockdown_not_durable` (exit `1`)**: Ring still shuts down immediately, but writing the durable lock marker failed (e.g., disk full or broken `0700`/`0600` permissions on `state/ring/`). Resolve the storage/permission failure and re-run `hoopa ring lockdown` before restarting the daemon or relying on restart persistence.
- **Unlocking safely**: Run `hoopa ring unlock` only after verifying `hoopa ring audit --json` and resolving the root cause. `unlock` first records durable stopping protection and then clears the lock **without** starting `hoopa-ring`. Ring stays `stopped` until you run an explicit `hoopa ring up ...` or a subsequent eligible schedule window begins.

## Recover from `clock_untrusted` and sleep-wake events

Hoopa tracks three clocks (Linux `CLOCK_BOOTTIME` or macOS `mach_continuous_time` alongside monotonic elapsed time and UTC wall time) using a 250ms 3-branch sleep-gap policy (`sleep_gap = dBoot - dMono`: gaps `>= 250ms` trigger forced suspend isolation, negative sleep gaps `<= -10ms` record a contradiction fault, and sub-250ms positive scheduling jitter does not permanently fuse the tracker) alongside wall-clock skew/rollback isolation (`utc_skew = dUTC - dBoot`: `|utc_skew| > 2s` via `ClockTolerance = 2s` — an anomaly-classification tolerance, never a deadline grace period — and any backward UTC `dUTC < 0` isolates immediately), while every deadline still independently enforces UTC, monotonic, and boot clocks. Expired Gates and temporary manual sessions never auto-recreate.

1. Confirm host time synchronization (e.g., `timedatectl status` on Linux or `sntp` / System Settings clock sync on macOS).
2. Inspect daemon and Ring state:
   ```sh
   hoopa ring status --json
   hoopa ring list --json
   hoopa ring audit --json
   ```
3. Inspect `clock_diagnostics` (`clock_fault_kind`, `recovery_state`, `recovery_blocker`, `boot_minus_mono_ms`, `utc_minus_boot_ms`, `utc_delta_ms`, `kernel_wake_counter`, `kernel_wake_known`) along with `phase`, `stop_reason`, and `stop_trigger_reason` in `hoopa ring status --json`, and confirm that expired Gates did not resurrect:
   - If `clock_diagnostics.recovery_state` is `terminal_restart_required` (for example after a backward UTC clock rollback `dUTC < 0`, wall-clock skew `|utc_skew| > 2s` via `ClockTolerance = 2s`, negative sleep gap `<= -10ms`, `wake_counter_contradiction` where a previously observed kernel wake counter vanished or regressed, `wake_unverified` when Relay was active across sleep/wake without a trusted kernel wake counter, sample failure, or failed wake quarantine where the daemon's `ClockTracker` is permanently fenced with `clock_untrusted`):
     1. First restore trusted host time (if applicable), then **restart the Hoopa daemon** (`hoopa daemon stop` followed by starting it again) to re-establish a trusted clock baseline — running `hoopa ring up` directly against a terminal tracker before restarting the daemon will continue failing with `clock_untrusted`.
     2. Confirm `hoopa ring status --json` shows healthy clock diagnostics and expired Gates remained closed, then explicitly re-authorize (`hoopa ring up` for a committed non-Relay template, or `hoopa ring relay on --for <duration>` / `hoopa ring up --mode relay-only --for <duration>` when Relay or a bounded manual session is needed) and reopen any needed Gate with a fresh bounded TTL.
   - For **non-Relay** committed policies on hosts where `kernel_wake_known` has been `false` since startup, finite counterless auto-recovery (`auto_recovering` with `1s/2s/4s` bounded retry) runs automatically only after confirmed old plugin exit, 3×500ms stability samples, fresh tracker/generation creation, and durable constraint re-verification (`limits.json`, `consumed_windows`, `lockdown`, `stop_protection`, `services.json`); temporary manual sessions and temporary Gates never auto-recreate. By contrast, **Relay never auto-recovers**:
     - **With a trusted kernel wake counter** (macOS/Linux with working wake counter): Relay strictly retains pre-sleep 3-way revocation proof and enters `recovery_state: "manual_reauth_required"` with `recovery_blocker: "relay_active"`, requiring manual re-authorization (`hoopa ring relay on --for <duration>` or `hoopa ring up --mode relay-only --for <duration>`).
     - **Without a trusted kernel wake counter** (e.g., WSL2/VM or counterless host, or when wake cannot be verified): the clock tracker enters terminal `clock_untrusted` (`clock_fault_kind: "wake_unverified"`, `recovery_state: "terminal_restart_required"`, `recovery_blocker: "relay_active"`), requiring the two-step recovery above — (1) restart `hoopa daemon` to re-establish a trusted clock baseline, then (2) manually run `hoopa ring relay on --for <duration>` (or `hoopa ring up --mode relay-only --for <duration>`) to re-authorize Relay.
   - If `clock_diagnostics.recovery_state` is `manual_reauth_required` or `healthy` (after wake reconciliation replaced the tracker and confirmed old plugin exit): confirm `stop_reason` / `stop_trigger_reason` and that expired Gates remained closed, then explicitly re-authorize with `hoopa ring up` (committed template) or `--mode ... --for <dur>` / `hoopa ring up --for <duration>` (bounded session or Relay) and reopen any needed Gate with a fresh bounded TTL.

## Recover from `revocation_unconfirmed` and forced plugin reap

If a capability disable, Gate close, `down`, or `lockdown` loses its IPC ACK or cannot confirm full teardown within the watchdog window, Hoopa returns `revocation_unconfirmed` (exit `1`), force-reaps `hoopa-ring`, and closes the exclusive parent-death pipe. `hoopa-ring` autonomously fails closed and exits within `<= 2s` on parent-death EOF (or `<= 15s` on liveness expiry).

1. Re-verify live state after the forced reap:
   ```sh
   hoopa ring status --json
   hoopa ring audit --json
   hoopa ring relay status --json
   ```
2. Confirm `plugin.state` is `stopped`, active Gate count is `0`, and (if Relay was active) `revocation.sessions_zero`, `revocation.prefs_cleared`, and `revocation.udp_released` are `true`.
3. If confirmation still fails, escalate to `hoopa ring lockdown` (or stop the daemon during a maintenance window with `hoopa daemon stop`) and independently verify with OS tools that zero `hoopa-ring` processes or Relay UDP bindings remain (`ss -lunp` on Linux; `lsof -nP -iUDP` on macOS).

## Remediate dirty Relay preferences and `relay_suspend_guard_unavailable`

- **Dirty pre-existing Relay preference**: If a persisted `state/ring/node/` identity carries an unexpected on-disk `RelayServerPort` preference not authorized by `config/ring.yaml` (for example after an unclean crash or external state mutation), Hoopa blocks startup Fail-Closed rather than silently binding a host UDP port.
  1. Inspect `hoopa ring status --json`, `hoopa ring relay status --json`, and `config/ring.yaml`.
  2. Do **not** hand-edit opaque state files under `state/ring/node/`. Instead, reconcile `config/ring.yaml` to match your intended policy and run `hoopa ring lockdown` followed by clean logout/re-enrollment (`hoopa ring logout` when running, or confirm remote node retirement in your Tailnet admin console and enroll a fresh identity after archiving/removing the tainted `state/ring/node/` directory while the daemon is stopped).
  3. Confirm `revocation.prefs_cleared: true` and zero unwanted UDP listeners before re-enabling Ring.
- **`relay_suspend_guard_unavailable` (exit `6`)**: On any Linux or macOS host where pre-sleep 3-way Relay revocation cannot be proven, Hoopa refuses to bind the Relay UDP port. Keep `relay.enabled: false` on that host; `outbound` and `inbound` Gates remain unaffected.

## Recover an interrupted v0.3 migration

`hoopa ring migrate --apply` runs strictly offline (with both old and new daemons and managed cores stopped), writes an intent journal, backs up private files, atomically replaces desired configuration, and writes the completion marker last. If interrupted midway, Hoopa stays safely blocked until the transaction commits cleanly.

1. Keep both old and new daemons stopped (`hoopa daemon stop --with-core`, and on Linux `hoopa service stop` if a legacy unit existed).
2. Inspect the exact migration status without modifying disk state:
   ```sh
   hoopa ring migrate --dry-run [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX] --json
   ```
3. Resolve every reported blocker before retrying (there is **zero `--force` bypass**):
   - `legacy_serve_present` / `legacy_serve_unverified` / `legacy_cleanup_pending`: Use the transition v0.3 release in a maintenance window to run `hoopa gate close --all --seal-migration`, verify zero Hoopa-owned mappings remain (leaving unrelated host mappings `externally_managed`), stop legacy services, and re-run `--dry-run`.
   - `ring_suffix_required` or missing coexistence route choice: Pass explicit `--coexistence-route ROUTE=auto|off` for every legacy host-coexistence route and `--magic-dns-suffix <tailnet>.ts.net` whenever any route uses `auto`.
   - Unsupported legacy options (Exit Node, subnet routing, HTTP/HTTPS/path Serve, extra native `type: tailscale` outbounds): Remove or explicitly rewrite them before retrying.
4. Once `--dry-run` reports `ready: true`, re-run `hoopa ring migrate --apply` with the exact same `--coexistence-route` and `--magic-dns-suffix` flags. It recovers cleanly from the validated backup, writes `config/ring.yaml` in `stopped` mode, and never copies legacy `tailscaled.state`.
5. **Downgrading back to v0.3** (only if required): Persist `hoopa ring lockdown`, confirm plugin exit and Relay UDP release, run `hoopa daemon stop --with-core`, isolate v1.0 configs, and restore only an audited disabled legacy backup with a compatible schema-1 telemetry backup (never copy an upgraded v2 `telemetry.db` back to v0.3).

## Repair storage and SQLite v1→v2 telemetry with the daemon stopped

Plan a maintenance window before stopping the daemon. Graceful shutdown (`hoopa service stop` on Linux user units, or `hoopa daemon stop` for a foreground daemon on Linux/macOS) revokes active Ring sessions/Gates/Relay and reaps `hoopa-ring`. Mihomo normally survives daemon shutdown; to stop it intentionally too, run `hoopa core stop` first or pass `hoopa daemon stop --with-core`.

**SQLite v1→v2 upgrade & downgrade compatibility**: On first v1.0 startup against an existing v0.x database, Hoopa creates a verified pre-upgrade backup and transactionally upgrades `telemetry.db` from `TelemetrySchemaVersion = 1` to `2` (expanding scope `CHECK` constraints to accept `ring` and `ring_peer` while preserving IDs, foreign keys, triggers, indexes, sequences, breaker ledger, and read-only historical `gate` queries). Older v0.x schema-1 writers strictly refuse an upgraded v2 database (`unsupported telemetry schema_version 2 (want 1)`), so keep the pre-upgrade v1 backup intact if you ever need an isolated downgrade.

```sh
hoopa telemetry check --json
hoopa telemetry backup --dry-run
hoopa telemetry backup --json
```

Review each result separately (`check` may exit `1` while still returning a structured report). Record the backup directory name from `data.backup` and keep it private (never upload backups or delete original databases, WAL sidecars, or `breakers.json` to clear an error).

| Finding | Action |
| --- | --- |
| `telemetry_snapshot_corrupt` or `telemetry_snapshot_unavailable` with `live=ok` | Restart the daemon to republish a fresh `telemetry-ro.db`, then verify `hoopa usage --offline --json`. |
| `telemetry_live_corrupt` or `telemetry_live_unavailable` | Preview recovery from the verified read-only image with `hoopa telemetry restore --dry-run --json`. |
| `journal_pending`, `unsafe`, `unsupported`, unknown breaker state, or no valid source | Keep the daemon stopped and preserve all files for journal, permission, schema-version, or breaker-ledger repair. Hoopa refuses unsafe replacement. |

```sh
hoopa telemetry restore --dry-run --json
```

To restore from an earlier backup, set `backup` to its directory name and append `--from "$backup"` to both `--dry-run` and `--apply`. Check `gap_start` and `gap_end`; only if that possible loss window is acceptable, run `hoopa telemetry restore --apply --json`. Hoopa backs up originals again, validates the backup against the independent breaker ledger (refusing exit `8` if restoring would drop delivery evidence or bypass an active breaker), and marks restored pending deliveries unconfirmed.

After `applied=true`, restart the daemon using its normal launch method and verify `hoopa breaker list`, `hoopa usage --window month --json`, and `hoopa events list --scope-kind ring`.

## Restore service after SSH logout, reboot, or macOS restart

- **Linux (`systemd --user` or foreground)**: Run `hoopa service status` to inspect `manager`, `active`, `enabled`, and `linger`. If `manager=unavailable`, run `hoopa daemon run` in a persistent terminal session. Use `hoopa service start` to start an existing unit and `hoopa service enable` only for future user-manager autostart (Hoopa leaves `linger` unchanged).
- **macOS (foreground supervision)**: Restart `hoopa daemon run` in your persistent terminal session. Hoopa never installs or starts an automatic LaunchAgent.

By default, a restarted daemon adopts a surviving verified managed Mihomo core. If Mihomo is stopped, check `hoopa core status` and run `hoopa core start` for a verified snapshot. To opt into single-attempt cold restoration on future daemon starts (respecting deliberate `hoopa core stop`), set:

```sh
hoopa config set core.startup restore --dry-run
hoopa config set core.startup restore
```

Use `hoopa config set core.startup manual` to return to manual core startup. Persistent `hoopa ring lockdown` and per-window idle suppression survive every daemon restart and reboot.

## Choose which change to undo (rollback, legacy snapshot refusal & macOS recovery)

**Runtime Mihomo configuration**:
- Failed live activation already triggers automatic LKG rollback (`exit 7` for verified rollback; `exit 8` if recovery fails and unverified listeners are isolated).
- **macOS controlled Mihomo restart & LKG recovery**: On macOS, same-PID Mihomo reload is deferred in v1.0, so ordinary core topology changes execute a verified controlled Mihomo restart with automatic LKG rollback if post-checks (controller API + `libproc` listener ownership) fail. Toggling Ring capabilities does **not** restart Mihomo.
- **Legacy `DIRECT` coexistence snapshot refusal**: Bare `hoopa rollback`, `hoopa rollback previous`, `hoopa rollback --to <id>`, adoption, and cold recovery **strictly refuse** any legacy v0.3 `DIRECT` coexistence snapshot or retired native `type: tailscale` outbound. Rollbacks never broaden Ring grants, resurrect closed/expired Gates, or clear persistent `lockdown`.

To inspect and undo a recent successful publication (up to ten retained verified snapshots):

```sh
hoopa rollback list
hoopa rollback diff previous
hoopa rollback previous
```

For a specific retained snapshot ID, inspect `hoopa rollback diff "$snapshot"` before running `hoopa rollback --to "$snapshot"`. Rollback leaves disk declarations unchanged; reconcile `config/` files and run `hoopa apply --dry-run` before publishing again.

**Dependency selection**:
If an upstream Mihomo or companion plugin upgrade caused a regression, inspect disk vs. running versions:

```sh
hoopa deps list
hoopa deps check --json
hoopa deps check hoopa-ring --strict --json
hoopa deps rollback mihomo --dry-run
```

Run `hoopa deps rollback mihomo` if appropriate and restart Mihomo with `hoopa core restart` in a maintenance window. For `hoopa-ring`, install or upgrade only a release-matched archive verified for your current `hoopa` version (`hoopa deps install hoopa-ring --file ARCHIVE` / `hoopa deps upgrade hoopa-ring` / `hoopa deps prune hoopa-ring`); mismatched CLI/daemon/plugin versions refuse new Ring grants while preserving status queries and revocation. For the `hoopa` executable itself, follow the binary restore procedure in [README](../README.md#install-a-prebuilt-binary).

## Repair notifications

```sh
hoopa notify channels
hoopa events list --state open
hoopa events list --scope-kind ring --offline
hoopa notify replay --dry-run --json
```

Channel inspection and replay require the live daemon. Offline, inspect `hoopa doctor --offline` and `hoopa events list --offline`. If status reports `config_error`, fix `config/notify.yaml` and its referenced `0600` secret files (note Ring webhook deliveries enforce the strict redacted field allowlist on both initial send and replay).

Re-run `hoopa notify replay --dry-run --json` after repair, and run `hoopa notify replay --apply` only with permission to contact the listed recipients.

See the [recovery contract](../specs/005-linux-ssh-readiness/contracts/recovery.md) and [Ring v6 configuration & migration contract](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md).
