# Contract for Ring CLI Grammar, JSON and Exit Codes (v6)

**Feature** [spec.md](../spec.md) · **Configuration** [config-schemas-v6.md](config-schemas-v6.md) · **Control API** [control-api-v6.md](control-api-v6.md)

## Command Tree

All commands accept global `--home DIR`, `--json` and `--help`. Unknown flags, extra positional arguments, duplicate scalar flags, conflicting options and missing required arguments exit 2 before making changes. `MODE` is one of `stopped`, `outbound-only`, `inbound-only`, `relay-only`, `bidirectional`. `BOOL` is `true` or `false`. Durations are positive whole-second Go duration strings with operation-specific bounds. `PEER` is a stable ID or exact authorized Peer reference (IP, unique short name, MagicDNS FQDN or configured exact alias). Peer reference resolution never falls back to host DNS.

```text
hoopa ring up [--mode MODE | --outbound=BOOL --inbound=BOOL --relay=BOOL] [--for DUR]
hoopa ring down
hoopa ring mode MODE [--for DUR]
hoopa ring outbound enable [--for DUR]
hoopa ring outbound disable
hoopa ring inbound enable [--for DUR]
hoopa ring inbound disable
hoopa ring relay enable [--for DUR]
hoopa ring relay disable
hoopa ring relay status
hoopa ring relay on [--for DUR]
hoopa ring relay off
hoopa ring lockdown
hoopa ring unlock
hoopa ring login [--auth-key-stdin] [--confirm-tailnet ID]
hoopa ring login --confirm-tailnet ID --operation-id OPERATION
hoopa ring login --cancel OPERATION
hoopa ring logout

hoopa ring open NAME [--target ADDR:PORT --port PORT] [--ttl DUR]
                     [--allow-peer ID]... [--allow-tag TAG]...
hoopa ring list
hoopa ring extend NAME --ttl DUR [--lease-id ID] [--revision REV]
hoopa ring close (NAME [--lease-id ID] [--revision REV] | --all)
hoopa ring audit

hoopa ring status [--offline] [--require-ready]
hoopa ring watch [--peer PEER] [--since CURSOR]
hoopa ring peers
hoopa ring ping PEER [--method disco|tsmp] [--samples N | --count N]
hoopa ring netcheck [--standalone | --active]
hoopa ring doctor [--offline | --peer PEER [--port PORT [--route ROUTE]]]
hoopa ring history [--peer PEER] [--since DUR|RFC3339] [--limit N]
hoopa ring logs [--lines N]

hoopa ring migrate (--dry-run | --apply) [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX]
hoopa deps install hoopa-ring [--file ARCHIVE] [--dry-run]
hoopa deps check hoopa-ring [--offline] [--strict]
hoopa deps upgrade hoopa-ring [--file ARCHIVE] [--dry-run]
hoopa deps prune hoopa-ring [--dry-run]
hoopa route add ROUTE --type pinned --port PORT --target ring
hoopa route set ROUTE --ring auto|off [--ring-domain NAME]... [--clear-ring-domains]
hoopa select ROUTE ring
```

Read-only online commands and lifecycle mutations use only the authenticated local daemon. Offline status/doctor, local migration, config edits and dependency installation have their own local entry points. Unknown daemon identity aborts the request. Help, reads, route selection, dry runs and diagnostics never install or cold-start Ring.

## Lifecycle and Security

- `up` takes one shortcut, all three booleans, or neither. Neither selects the current window or root template, falling back to outbound-only if it is zero. An explicit 000 or `mode stopped` means down and rejects `--for`. Other manual grants require `1m..schedule.max_session`, defaulting to `min(2h, max_session)`. `mode` switches the complete runtime vector. These commands edit no YAML.
- Each `enable` explicitly requests one bit with the currently effective other bits preserved and binds an independent per-capability deadline (`outbound.deadline`, `inbound.deadline`, or `relay.deadline`) bounded by the outer session/window limit. It may clear manual stop or current idle suppression after successful admission. Its bounded override may not extend any retained bit's deadline; when an individual capability's deadline expires, ONLY that bit autonomously revokes and records durable per-capability stopping protection while remaining active bits continue (and if all three bits become inactive, the plugin exits). `disable` immediately revokes one bit and persists that bit's stopping protection (for any of `outbound`, `inbound`, or `relay`) until specifically reauthorized or an eligible next window. Equivalent authorized streams and leases rebind without interruption. Disabling the last bit stops and reaps the plugin. `relay on/off` are aliases for `relay enable/disable`. Relay admission also requires its configured port, verified Grants, socket ownership and the pre-sleep revocation guard. Relay status separately reports configured, effective, authorized, bound and active evidence.
- `down`, `lockdown` and `unlock` are idempotent. Lockdown immediately seals local admission and returns success only after durable persistence, completed revocation, confirmed Relay release where applicable and child reap. If persistence fails, stop and return `lockdown_not_durable`. Unlock first records stopping protection, then releases the lock without activating Ring. Repeating unlock never clears stopping protection.
- On a running, unlocked daemon with no local binding or configured `node.tailnet_id`, a bare `login` can prepare an enrollment request using configured capabilities, or outbound-only if none are enabled. Its duration is capped at `min(2h, schedule.max_session)`. An explicit `up --mode MODE --for DUR` that returns `needs_login` keeps its original request for `login`. All business access stays closed throughout enrollment, which retains the original `min(5m, remaining request duration)` deadline.
- Bare interactive `login` displays the one-time URL and waits. After browser sign-in for an unbound identity without a trusted expected StableID, it displays the candidate Tailnet StableID and MagicDNS suffix in the `needs_confirmation` phase. An explicit matching confirmation is required before binding and committing the original policy. Inbound Gates require a separate open request.
- Without a TTY or with `--json`, `login` returns immediately. JSON emits one envelope, with any new URL confined to the initiating response. After browser sign-in, call `login` or `login --json` again for the candidate and run `login --confirm-tailnet ID --operation-id OPERATION` with the verified StableID and the operation ID returned for that candidate. A missing or stale operation ID cannot approve a pending candidate. Public status shows the login phase and operation ID. The candidate network details are available from login only.
- An explicitly supplied `--confirm-tailnet ID` may still preconfirm the expected StableID. A preconfigured identity is checked against the observed identity. For automation, `--auth-key-stdin` requires an expected StableID and reads one bounded key (at most 16 KiB) through stdin for one transfer over the authenticated channel. Keep URLs and keys out of status, logs, watch, history and persisted state. `login --cancel OPERATION` cancels the named attempt. `down`, timeout, restart and higher-priority revocation also stop enrollment. Interrupting a waiting login cancels only its current attempt.
- `logout` first confirms all business rights revoked, performs bounded official logout on the running identity, then exits and reaps the plugin. Success clears the local binding. An unconfirmed remote logout returns an error with an unknown remote outcome and still exits locally. Logout never starts a stopped node. Ordinary down preserves the binding.

> **Superseded / Revised by Feature 008**: See [Feature 008 Spec](../../008-ring-session-ergonomics/spec.md) for intentional revisions to `up`, `login`, `mode`, `enable`, and `relay on`: (1) `ring login` is AuthN-only (leaves phase `stopped`, `template_armed=false`, zero capabilities); (2) bare `ring up` activates only a non-zero committed template (rejecting all-zero templates with `template_empty` / exit 6 and outside-window starts with `outside_window` / exit 6, without falling back to `outbound-only`); and (3) explicit non-zero capability overrides (`--mode`, `--outbound/--inbound/--relay`, `enable`, `relay on`) require `--for` (omitting `--for` exits 2 with `invalid_request`; no implicit `2h` fallback).

## Inbound Gates

- `open NAME` uses the preset if the name matches. In that case its target and port are fixed. An ad hoc name requires both `--target` and `--port`. Use `127.0.0.1:<p>` or `[::1]:<p>` as a TCP target, with both ports in 1–65535. TTL defaults to preset TTL or `inbound.default_ttl`. Source flags provide the invocation layer, with OR within a layer and AND across the global, preset and invocation layers. Admission requires effective inbound capability, at least one accepted non-empty source layer and no explicitly empty layer.
- Open returns a unique `lease_id`, revision, requested and effective deadlines, any reason for shortening (`max_ttl`, `inbound_deadline`, `session_deadline`, `window_end`, `identity_expiry`), and redacted source summary. Effective expiry is bounded by the requested TTL, first-open maximum, independent `inbound.deadline`, applicable outer session/window authorization boundary and identity validity. A same-name or same-port active lease conflicts.
- `extend` sets a TTL measured from now. When `--revision` is supplied, the CLI sends `expected_lease_revision` verbatim (using the supplied `--lease-id` or the live lease's ID). When `--revision` is omitted (whether `--lease-id` is supplied or omitted), the CLI queries `GET /v2/ring/inbound/list`, locates the matching live lease (preserving any explicitly supplied immutable `--lease-id` and failing with `lease_not_found` if that ID is no longer active rather than switching to a replacement), and sends its current `lease_revision` as `expected_lease_revision` (returning `lease_revision_mismatch` on concurrent change). It must increase the live lease's deadline within the first-open maximum, independent `inbound.deadline`, and applicable outer authorization (recording `shortened_by` if capped). `close` revokes exactly the named lease or the set present when `--all` is admitted. When `--lease-id` is omitted, the CLI reads the current `lease_id`; unless `--revision` is explicitly passed, `expected_lease_revision` is omitted so stale revisions never obstruct revocation. A replaced lease is never affected by the older request. A replay of the same close is idempotent.
- `list` is read-only and returns just active leases, with an empty array when there are none. `audit` compares current listeners, port ownership, generations and Relay evidence without probing or performing legacy Serve cleanup.

## Diagnostics and Monitoring

| Command | Defaults and behavior |
| --- | --- |
| `status` | Reports desired/effective vectors, phase, mode, generation, plugin and bridge state, independent control connectivity (`control_connected` + `control_observation`), evidence, lockdown, stop reason, session and per-capability deadlines, window and suppression, home DERP, key-expiry countdown, peer path summary, bounded active degradation warnings (up to 16, including observed path transition, RTT delta, region, observed NAT evidence, separate confidence-rated possible causes and suggested verification command), Gate count plus bounded redacted active Gate summary (up to 16 online, `null` when offline/unverified; directing to `hoopa ring list` if truncated), Relay and bounded legacy exposure summary. Explicit offline reads local cache and marks unverified live fields unknown/`null`. Stopped status succeeds. `--require-ready` fails with the typed blocker unless the requested vector is nonzero and fully confirmed. |
| `watch` | Cancellable live view. Optional Peer filter and opaque resume cursor. JSON is NDJSON using the [watch frame schema](control-api-v6.md#watch-framing). Emits gap and snapshot after lost coverage. Interrupting monitoring never cancels policy or renews a session. |
| `peers` | Read-only authorized directory projection with identity, path, evidence time and freshness. Stale observations are labeled. Reading a peer entry does not authorize a dial. |
| `ping` | Default Disco, five samples. `--samples` or alias `--count` accepts 1–10. TSMP is opt-in and reports overlay reachability independently of path. Each sample is bounded and authorized. A probe may change the observed path. |
| `netcheck` | Default cached node report. `--standalone` (alias `--active`) explicitly requests a host underlay probe, default timeout 8s, maximum 10s, subject to the diagnostic state and budget. Source is explicit. |
| `doctor` | Default passive L0–L3 and applicable Relay observations. `--peer` requests L4, `--port` adds L5 for that Peer, `--route` adds L6 for the same Peer and port through a verified winning Ring route (separating ingress, client-path attribution including `client_path_unknown`, and invalid-port self-check verdicts, and performing zero-payload TCP handshake verification by default on arbitrary ports such as `:22` with `application_outcome: "inconclusive_no_app_probe"`). Offline performs only local checks and reads cache, and rejects active flags. Findings and denial retain layer-specific typed observed facts, separate confidence-rated possible causes and suggested verification commands. |
| `history` | Filter by Peer and/or lower time bound. Relative `--since` is converted once to UTC before request, absolute RFC3339 is also accepted. Limit defaults to 100, range 1–1000. Return retained path transitions, RTT/delta, region, duration, coverage and gaps. |
| `logs` | Last 100 redacted lines by default, range 1–1000. Bounded rotating logs, indexed in chronological order within the returned tail. |

The [diagnostic permission matrix](control-api-v6.md#diagnostic-permission-matrix) applies even to an explicitly requested probe. Passive queries may succeed with unknown data. A denied, partially failed or unsuccessful active check reports the available evidence and returns the appropriate nonzero code.

## Migration, Dependencies and Route Edits

- `migrate --dry-run` runs the [read-only legacy checks](config-schemas-v6.md#legacy-migration), including validation of local proof, any required per-route `--coexistence-route ROUTE=auto|off` choices for legacy host-coexistence routes, and explicit `--magic-dns-suffix <tailnet>.ts.net` whenever any route converts to `auto` (even if a legacy file previously contained a suffix, ensuring identical validation rules between `--dry-run` and `--apply`). A blocker, missing coexistence choice, or missing suffix (`ring_suffix_required`) exits 3. `--apply` is an exclusive offline transaction, requires stopped legacy services, explicit `--coexistence-route ROUTE=auto|off` entries for every detected legacy host-coexistence route, and explicit `--magic-dns-suffix` for any `auto` conversion (persisting `ring: auto|off` into `routes.yaml` and `node.magic_dns_suffix` into `ring.yaml` without altering the pre-shutdown v0.3 cleanup receipt digest), and writes converted desired state and receipt. It leaves Ring stopped and does not substitute for live apply.
- `route add ROUTE --type pinned --port PORT --target ring` and `route set ROUTE --ring auto|off [--ring-domain NAME]... [--clear-ring-domains]` edit desired `config/routes.yaml` under the configuration lock (re-validating normalized `ring_domains` and rejecting invalid pinned fields) without mutating running state until verified `hoopa apply` publishes the change; `hoopa select ROUTE ring` performs the separate live selector operation defined in [Routing Additions](config-schemas-v6.md#routing-additions).
- `deps install` and `deps upgrade` use the release-matched trusted catalog and may download only on explicit invocation. `--file` accepts a local archive with the same archive, binary, ownership, architecture and digest checks. Installation is atomic and reuses a verified copy. Upgrade changes the verified disk selection without replacing a running plugin. Mismatched CLI/daemon/plugin versions refuse new grants while preserving query and revocation.
- `deps check` verifies disk, CLI and any locally observed daemon/plugin release, source, architecture and digest without executing the candidate. Offline runtime is unknown. Non-strict checks may return success with `ready: false`. In strict mode, mismatch, missing artifacts or unverifiable required evidence exits 3. Use Ring status to check Tailnet login separately.
- `deps prune` is local and takes the workspace and dependency write locks. It retains the current, previous verified, live or possibly live installations. It only removes verified unused workspace-owned versions. Dependency dry runs perform no network, writes or launches.

### Retired Commands

Any `hoopa tailscale ...`, `hoopa gate ...` and retired diagnostic flags such as `hoopa doctor --tailscale` return `migration_required` with exit 3 and a safe Ring command hint. Former authenticated Gate/Tailscale API paths return HTTP 410 with the same stable code. They cannot call a legacy daemon, clean up Serve, alias an old operation or bypass migration. Old-version maintenance is an explicit separate step. Historical events remain queryable through the existing event interface.

## JSON Output

The Ring command tree uses the same `schema_version: "v2"` success/error envelope as the [public Control API](control-api-v6.md#transport-and-envelope). Structured output goes to stdout. Ordinary progress and human diagnostics go to stderr. Except for watch, emit one UTF-8 JSON object plus a newline. Query and operation data schemas are defined by the associated Control API response. Online CLI supplies request IDs and expected generation where required, and uses compare-by-ID for named Gate mutations. It never refreshes a failed generation and silently reissues a stale grant.

```json
{"schema_version":"v2","ok":false,"error":{"code":"lockdown","message":"Ring is locked down","exit_code":6,"details":{"hint":"Run hoopa ring unlock before requesting a new session"}}}
```

For local operations, dependency data is `{operation, ready, dry_run, disk, cli_version, daemon, plugin, actions}`. `operation` is install/check/upgrade/prune. `disk` is null or `{version, os, arch, source, digest_verified}`, with source catalog/file. `daemon` and `plugin` are `{state, version}`, with state matching/mismatched/absent/unknown and nullable version. `actions` is an array of `{kind, version}` for planned/completed installation, selection, pruning or reuse, without local paths. `ready` is boolean and `dry_run` describes the invocation. Offline status and doctor reuse their public schemas with local/cache evidence and unknown runtime fields. Local migration uses the [migration report](control-api-v6.md#diagnostic-and-migration-requests). A route edit returns `{route, ring, changed}` (two strings and a boolean) within the existing route command envelope. Existing non-Ring command schemas and envelopes otherwise continue as before.

## Exit Codes

Mappings follow [existing exit constants](../../../internal/cli/exitcode.go). Use the typed code for diagnosis, as one exit number covers multiple causes.

| Exit | Meaning and examples |
| ---: | --- |
| 0 | Successful read, confirmed requested state, or explicitly non-strict dependency check. Empty results and explicitly unknown passive evidence are valid. |
| 1 | Runtime error or confirmed diagnostic failure. Includes `diagnostic_failed`, `operation_timeout`, `request_timeout`, `lockdown_not_durable`, `revocation_unconfirmed`, `socket_path_unusable`, `logout_unconfirmed` and corrupt runtime/discovery. |
| 2 | Usage or malformed request. Includes `invalid_request` and invalid flag combinations. |
| 3 | Semantic validation, missing named record, invalid dependency or migration. Includes `invalid_ring_config`, `unsupported_schema`, `capability_conflict`, `invalid_reference`, `validation_failed`, `reserved_port`, `ring_suffix_required`, `plugin_missing`, `plugin_incompatible`, `plugin_unverified`, `uds_path_too_long`, `identity_mismatch`, `lease_not_found`, `migration_required`, `legacy_serve_present`, `legacy_serve_unverified` and `legacy_cleanup_pending`. |
| 4 | Required daemon is offline or stopping (`daemon_offline`, `daemon_stopping`). |
| 5 | Local control access or verified daemon identity failed (`unauthorized`, `peer_identity_mismatch`). |
| 6 | Capability, lease, probe or route unavailable or conflicting. Includes `lockdown`, `needs_login`, `needs_confirmation`, `login_not_confirmed`, `capability_disabled`, `window_closed`, `peer_denied`, `target_denied`, `tailnet_acl_reject`, `clock_untrusted`, `netstack_unavailable`, `peer_view_stale`, `relay_unavailable`, `relay_suspend_guard_unavailable`, `lease_conflict`, `lease_expired`, `lease_revision_mismatch`, `auth_generation_conflict`, `identity_in_use`, `request_id_conflict`, `budget_exhausted` and `route_unavailable`. |
| 7 | `apply_rolled_back`, reserved for a verified live apply rollback. |
| 8 | Existing live apply recovery/isolation failure. |
| 130 | User interruption. A revocation already begun still completes server-side. |

Keep `hoopa run` child exit propagation verbatim, including existing 126/127 behavior. A Ring grant denial cannot be reported as a verified core rollback. An authenticated client uses exit/code from the response, never only the HTTP status.

## Examples

```bash
hoopa ring migrate --dry-run --json
hoopa deps check hoopa-ring --strict
hoopa route set daily --ring auto
hoopa apply --dry-run
hoopa apply
hoopa ring up --mode outbound-only --for 2h
hoopa select daily ring
hoopa ring ping build --method disco --samples 5 --json
sleep 31 # wait out the 30s per-peer active probe budget before active doctor on the same peer
hoopa ring doctor --peer build --port 22 --route daily # zero-payload transport L6 on :22 (application_outcome: inconclusive_no_app_probe)
hoopa ring inbound enable
hoopa ring open demo --target 127.0.0.1:8080 --port 18080 --allow-peer n-admin --ttl 30m
hoopa ring extend demo --ttl 45m
hoopa ring list --json
hoopa ring close demo
hoopa ring watch --peer build --json
hoopa ring history --peer build --since 2h --json
hoopa ring relay status --json
hoopa ring lockdown
hoopa ring unlock
```

After configuration and migration checks, successful Peer operations require a verified release-matched plugin, a confirmed identity and current authorization. Standalone diagnostics require an eligible outbound state and a valid diagnostic schedule window.
