# Linux SSH CLI and Control API addendum

This extends the [CLI](../../001-core-control-plane/contracts/cli-and-exit-codes.md), [configuration](../../001-core-control-plane/contracts/config-schemas-v1.md), [Control API](../../001-core-control-plane/contracts/control-api-v1.md), [doctor](../../003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md) and [Gate](../../004-userspace-tailscale/contracts/control-api-v4.md) contracts. See also [dependencies](deps.md) and [notifications and telemetry](recovery.md). Keep the existing v1 success and error envelopes, loopback authentication and global `--json` and `--home` flags. New response fields are optional when reading older servers. No new installer, arbitrary file operation or service manager is exposed over HTTP.

## First use and settings

```sh
hoopa setup [--interactive] [--scenario auto|external|managed|gate|outbound|host] [--install-deps] [--shell bash|zsh|fish] [--service] [--dry-run]
hoopa config set KEY VALUE [--dry-run]
hoopa service render systemd [--listen ADDR]
hoopa service install|enable|start|restart|status|stop|disable|uninstall [--dry-run]
hoopa version --verbose [--offline]
hoopa diagnostics [--offline]
```

Setup defaults to `auto`. It initializes missing configuration and preserves existing declarations. Scenario controls dependency planning only. Interactive setup consumes text input before applying changes and rejects JSON. The shell block, downloads and unit are independent explicit choices. Preview checks inputs without mutation. Real actions are sequential and individually repeatable. A later failure can leave earlier steps completed. Inspect before retrying. Output includes `options`, `config_created`, `dependencies`, `packages`, `unit` and `next`. No automatic login, Gate, route, apply or service activation follows.

`config set` validates a whole configuration under the configuration lock. It accepts these scalar keys.

| Values | Keys |
| --- | --- |
| Loopback endpoint | `daemon.listen`, `core.controller_listen` |
| Loopback address | `core.listener_bind` |
| Name or absolute executable path | `core.binary` |
| Supported level or policy | `core.log_level`, `core.startup` |
| Integer | `probe.timeout_ms`, `probe.concurrency` |
| `true` or `false` | `metering.enabled`, `health.refresh.enabled`, `health.outage.enabled` |

Return `key`, `changed`, `dry_run`, and `applied=false`. Values and credential-bearing settings are excluded. Persistence is atomic. YAML formatting may change. Use `core.startup manual` to remove the optional field before using older readers. The default remains manual. Use the existing lifecycle commands to pick up changes.

Service actions address one user unit, `hoopa.service`. The unit pins the executable, workspace and service PATH. An existing different unit is a conflict. Previews skip the manager. Installation writes the unit without enabling or starting it. If the manager is unreachable, install and status report `manager=unavailable`. Other real actions require confirmation from the user manager. Stop and disable before uninstall. `active`, `enabled` and `linger` can be unknown. No system unit, privilege change or linger mutation is supported.

The short version response remains unchanged. Authenticated `GET /v1/version` returns `version`, `revision` (possibly `unknown`), `modified`, `platform` and `go`. Both verbose CLI forms produce a local preview containing available build and dependency summaries, last verification time, readiness counts, notification health and cleanup warnings. They omit paths, route names, endpoints, environment and raw logs. Offline mode skips the daemon. No uploads occur.

## Publication and local readiness

```sh
hoopa apply [--dry-run | --require-ready [--route NAME]]
hoopa status [--offline] [--require-ready [--route NAME]]
hoopa doctor [--offline] [--route NAME] [--require-ready] [--tailscale]
```

A committed `POST /v1/apply` retains its action, generation, verified listeners and optional `gate_reconcile_error`. Its optional `readiness` map is keyed by managed route name, as is the local dry-run report. `GET /v1/status` and `GET /v1/routes` add `routes[].readiness`. Doctor projects matching observations into inspected rows. Dry run uses the CLI's environment. Live status uses daemon evidence. No default destination probe is added.

| Field | Contract |
| --- | --- |
| `state`, `reason` | `ready`, `partial`, `blocked` or `unknown` and a machine-readable reason |
| `listener` | `planned`, `verified`, `unverified` or `unknown`. Live proof requires process and TCP socket ownership. |
| `dependency` | Userspace executable discovery as `present`, `missing`, `unknown` or `not_required`. Use `deps check` for detailed file inspection. |
| `authentication` | `authenticated`, `needs_login`, `unknown` or `not_required` |
| `outbound` | `locally_ready`, `inactive` or `unknown`. Remote reachability remains untested. |
| `eligible`, `candidates` | Counts of locally eligible and distinct compiled proxy leaves. Evaluate referenced groups only. Unknown or stale evidence cannot establish eligibility. |

Examples of reasons include `tailscale_binary_missing`, `needs_login`, `outbound_inactive`, `selected_member_unverified`, `some_members_unverified`, `breaker_tripped`, `external_unprobed` and `stale`. A verified listener may coexist with a blocked outbound. Mixed groups distinguish an unverified current selection from other unverified members. Each rule mode uses only the proxy targets referenced in compiled sub-rules. Unconfirmed selector writes invalidate the affected selection chain until reconciled. A userspace candidate requires a live private bridge matching the binding loaded by the core. No automatic reselection occurs. External, native Tailscale without proof, offline and no-proxy cases cannot certify an exit. Pinned routing remains fail-closed.

Strictness is a CLI postcondition. A successful operation still prints one success envelope. Exit 6 indicates a missing route, no rows or any checked row other than `ready`. Doctor additionally requires verified ingress. Normal validation, transport and publication errors retain their existing codes. The optional route name limits the check on apply and status. It never limits publication. Doctor retains its route scope. Do not retry a committed mutation based only on exit 6.

## Verified history and startup

| Command | Authenticated request | Behavior |
| --- | --- | --- |
| `rollback` | `POST /v1/rollback` with `{}` | Revalidate the current LKG. `already_lkg` can indicate the active snapshot was already that target. |
| `rollback list` | `GET /v1/history` | Generation, active and last good IDs, core health and newest-first `history` of IDs and verification times |
| `rollback diff [previous\|ID]` | `GET /v1/history?target=previous` or a retained ID | Target, route diff and current and target ports without compiled configuration |
| `rollback previous`, `rollback --to ID` | `POST /v1/history/restore` with `{"target":"previous"}` or a retained ID | Verified start or restart. An optional numeric `generation` precondition rejects stale requests. |

The runtime commit rotates a maximum of ten distinct prior verified references. Legacy state starts with no prior history. Failed candidates, same-snapshot restarts and unindexed directories cannot create a restore target. This bounds selectable history, without deleting content-addressed files potentially referenced elsewhere. History operations return `disk_config_changed=false`. Restoring leaves desired declarations, credentials and Gate leases untouched. Publishing again uses disk declarations. Restoration rechecks integrity, current subscription registrations, outbound authorization, executable identity, port ownership, Gate conflicts and active breakers. A conflicting Gate remains in place. A failed restore from a stopped core leaves it stopped, including during transaction recovery. A previously running core can fall back to its prior LKG only if the necessary references and restrictions still permit it.

With `core.startup: restore`, startup first tries normal adoption and crash settlement. Only a previously healthy verified runtime with missing core can trigger one launch attempt. Intentional stops, unverified ownership, pending recovery and incompatible inputs inhibit launch. The startup report in status includes `policy`, `result` (`adopted`, `restored`, `skipped`, `failed`), optional `reason` and `attempts`. There is no perpetual restart loop.

## Gate observation and removal

`tailscale login|logout|status|logs` aliases the corresponding Gate command. Opening a Gate returns `scope=private_tailnet` and `revocation=daemon_scheduled`. A surviving background Serve mapping can remain accessible beyond expiry while the daemon is down. Status can report `overdue_gate_leases` and `gate_cleanup_overdue` independently of cleanup failure.

`gate audit` calls `GET /v1/gate/audit`. `gate reap` calls `POST /v1/gate/reap` with `{}` to retry due removals using the same ownership and expiry checks as the scheduler. Both return `mode`, `observed_at`, `verified`, `cleanup_pending` and `mappings` for recorded leases only. Per-name states are `present`, `absent`, `ambiguous`, `pending_removal` or `unknown`, with a `due` flag. Verification means Serve was readable with stable ownership. It cannot establish remote reachability. Unconfirmed host removal retains retryable ownership. Check access separately when a hard cutoff is required.
