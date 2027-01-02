# Contract for Ring Configuration, Routing, Storage and Migration (v6)

**Feature** [spec.md](../spec.md) · **Governance** [Constitution v2.0.0](../../../.specify/memory/constitution.md) · **Interfaces** [CLI](cli-and-exit-codes-v6.md) · [Control API](control-api-v6.md)

## Backward Compatibility

A workspace with no `config/ring.yaml`, no Ring route references, and no legacy Ring/Tailscale ownership or migration evidence behaves as stopped. It requires no plugin or bridge. For the same compiler version and ordinary inputs, Mihomo YAML, runtime snapshots, provenance and desired-input digests retain their existing bytes. Existing v1/v2/v3 CLI JSON, configuration, Control API and regression fixtures retain their existing shapes and behavior. Ordinary status and doctor omit Ring data. Explicit Ring queries can report stopped or unknown. The retirement behavior applies to legacy Tailscale/Gate surfaces and workspaces as described under [Legacy Migration](#legacy-migration).

A reference to Ring requires a valid Ring v2 file. A stopped Ring declaration is valid and preserves route intent. Removing the file requires removing references and confirming revocation first. Installation, authentication and verified live reachability are separate from declarative validation.

## File and Storage Layout

Resolve the workspace using `--home` > `HOOPA_HOME` > existing XDG defaults. Private directories are `0700` and private files `0600`. Reject symlinks, untrusted owners and out-of-bound managed paths.

| Path or role | Writer and contract |
| --- | --- |
| `config/ring.yaml` | Desired policy under the configuration lock. CLI may edit desired inputs while offline. |
| `state/ring/` | Daemon-owned authorization high-water mark, lockdown, manual stopping and suppression records, migration markers and bounded audit. Durable safety records are separate from core snapshots. |
| `state/ring/node/` | One private persistent identity per home under an exclusive identity lock. New enrollment binds to the confirmed Tailnet StableID. |
| Core configuration snapshots | Daemon publishes verified intent. Snapshots persist the reject proxy, frozen suffix and Ring references. |
| Gate and manual session records | Temporary authorization lives in memory. Persisted records support audit and preventing replay. Restart marks old Gates interrupted and never restores temporary grants. |
| Plugin runtime sockets | Private per-instance short-path directory independent of the workspace path. See [Private IPC](plugin-ipc-v1.md#bootstrap-and-process-identity). |

The daemon reads consistent desired inputs under one configuration lock and atomically publishes only verified policy. Lockdown, stopping protection, suppression, migration and authorization high-water state survive apply, rollback and dependency upgrade. Missing safety state after initialization, damage or generation overflow fails closed. A dry run checks local inputs and marks missing live identity, ACL, and reachability evidence unverified.

## Ring YAML v2

Ring YAML is a single UTF-8 mapping of at most 1 MiB. Reject unknown and duplicate keys, multiple documents, anchors, YAML aliases, merge keys, custom tags, implicit type conversion and null except at `outbound.allowed_peers`. Port values are decimal integers, booleans are `true` or `false`, and durations are Go duration strings of whole-second precision. Reject negative durations, overflow and zero outside explicit exceptions. Missing optional maps act as empty maps. Normalize and stably order unordered lists, rejecting duplicate entries after normalization.

Names use 1–63 lowercase ASCII letters, digits, dots, underscores and hyphens, starting with a letter or digit and with no path semantics. Stable device and Tailnet IDs are case-sensitive opaque printable ASCII strings of 1–128 bytes, excluding whitespace, wildcards, path separators and commas. Tags are `tag:` plus a valid lowercase tag name. ID and tag lists take at most 256 entries. Exact IDs and verified tags govern authorization. Display names, usernames and mutable addresses can never act as source selectors. Preflight validation (`apply`, live policy preparation, and Gate open/extend) MUST also verify that the canonical normalized `POST /v1/policy/prepare` payload (combining `allowed_peers`, `aliases` up to 256 entries, `active_leases` up to 64 concurrent Gates, `denied_targets`, and `relay`) does not exceed the bounded 256 KiB IPC Prepare limit, rejecting oversized configurations or Gate additions with `validation_failed`.

```yaml
schema_version: v2
node:
  hostname: hoopa-ring
  identity_mode: persistent
  tailnet_id: tn-example
  magic_dns_suffix: lab-example.ts.net
  udp_port: 0
outbound:
  enabled: true
  allowed_peers: [n-build, n-db]
  aliases:
    db.corp.internal: n-db
inbound:
  enabled: true
  default_ttl: 2h
  max_ttl: 12h
  warn_before: 15m
  allow_peers: [n-admin]
  allow_tags: [tag:ops]
  presets:
    ssh:
      target: "127.0.0.1:22"
      port: 2222
      ttl: 1h
      allow_peers: [n-admin]
      allow_tags: []
relay:
  enabled: false
  port: 41000
  static_endpoints: ["192.0.2.10:41000", "[2001:db8::10]:41000"]
schedule:
  timezone: Asia/Shanghai
  max_session: 12h
  idle_timeout: 30m
  windows:
    - id: weekdays
      days: [mon, tue, wed, thu, fri]
      start: "09:00"
      end: "21:00"
      mode: bidirectional
diagnostics:
  passive: true
  active_probes: false
  alerts: false
```

| Field | Type and default | Validation and meaning |
| --- | --- | --- |
| `schema_version` | Required string | Exactly `v2`. This field alone is a valid stopped file. |
| `mode` | Optional enum | A complete shortcut vector. Mutually exclusive with any explicit `outbound.enabled`, `inbound.enabled` or `relay.enabled`. Other policy fields may coexist. |
| `node.hostname` | String, `hoopa-ring` | One DNS label, 1–63 lowercase ASCII letters, digits and internal hyphens. |
| `node.identity_mode` | Enum, `persistent` | Only `persistent` is supported. Before changing the binding, explicitly revoke, log out and stop the old identity. |
| `node.tailnet_id` | Optional stable ID | Must match an existing local binding. When omitted, an unbound workspace requires explicit confirmation of the observed identity, either with an expected StableID supplied to login or after browser sign-in. Later starts use the private binding. |
| `node.magic_dns_suffix` | Optional exact DNS suffix | A normalized specific `<tailnet>.ts.net`, with no wildcard or bare `ts.net`. Passed to the plugin as `expected_magic_dns_suffix` in `POST /v1/up`; auto outbound requires a configured suffix or one confirmed and frozen for the same identity, and live mismatch blocks outbound admission and requires recompilation. |
| `node.udp_port` | uint16, `0` | Zero delegates assignment. Explicit port is 1024–65535, distinct from the Relay port, and passed to the plugin as `udp_port` in `POST /v1/up`. |
| `outbound.enabled` | Bool, `false` | Enables authorized same-Tailnet Peer TCP. Turning it off also prohibits active Peer diagnostics. |
| `outbound.allowed_peers` | List of stable IDs or null, omitted by default | Omitted or null means current visible, valid non-self peers (`all_visible`). Explicit `[]` denies all (`allowlist` with an empty array). A non-empty list permits its intersection with current eligible peers (`allowlist`). Never infer the mode from length or replace a missing ID by a same-named device. |
| `outbound.aliases` | Map from exact DNS or short name to stable ID, empty | At most 256 entries. Normalize names to lowercase ASCII, remove one terminal dot and validate each DNS label. Reject normalized duplicates or a name that ambiguously identifies another Peer. Aliases never enlarge the allowlist. |
| `inbound.enabled` | Bool, `false` | Makes explicit temporary Gate creation possible. Startup does not open presets. |
| `inbound.default_ttl` | Duration, `2h` | From 1m to `max_ttl`. Open resolves a definite deadline. |
| `inbound.max_ttl` | Duration, `12h` | From 1m to 12h. Bounds total time since first open. Reducing the limit immediately shortens or closes affected Gates and does not restore time. |
| `inbound.warn_before` | Duration, `15m` | Zero disables warnings. Otherwise the value must be less than `max_ttl`. A lease shorter than the lead time reports remaining time on open. |
| `inbound.allow_peers`, `inbound.allow_tags` | Optional ID and tag arrays | Preserve presence. They form the global source layer. Two omissions mean no global layer. Presence with an empty union denies all. |
| `inbound.presets` | Map keyed by name, empty | At most 64 entries. Each preset is a template. Concurrent leases cannot share a Tailnet exposed port. |
| `inbound.presets.<name>.target`, `.port` | Required string and uint16 | Target is the literal `127.0.0.1:<port>` or `[::1]:<port>`. Exposed Tailnet TCP port and target port are in 1–65535. The target must pass the reserved-port and ownership checks below. |
| `inbound.presets.<name>.ttl` | Duration, inherits `default_ttl` | From 1m to `max_ttl`. No scheduled or automatic Gate open. |
| `inbound.presets.<name>.allow_peers`, `.allow_tags` | Optional ID and tag arrays | Omitting both skips the preset layer and preserves higher-layer constraints. Presence of either creates an independent layer. An omitted sibling counts as empty within that layer. |
| `relay.enabled` | Bool, `false` | Explicitly requests official private Peer Relay. Inbound and bidirectional confer no Relay rights. |
| `relay.port` | Optional uint16 | Explicit 1024–65535 required whenever a root vector, window or runtime request enables Relay. Reject 0, collision with node transport or another reserved port, or unverifiable ownership on bind. |
| `relay.static_endpoints` | String array, empty | At most 16 literal IP:port values, IPv6 in brackets, port 1–65535. Reject hostname, unspecified, multicast, loopback, zone and IPv4-mapped addresses. External NAT port may differ. Empty means no static advertisement. |
| `schedule.timezone` | String, `UTC` | Loadable IANA name or UTC. Reject `Local` and floating abbreviations. Include timezone-rule version in the plan digest. |
| `schedule.max_session` | Duration, `12h` | From 1m to 12h. Bounds manual overrides independently of Gate TTL limits. |
| `schedule.idle_timeout` | Duration, `0` | Zero disables suppression. Otherwise 1m–24h. Applies only to recurring-window baseline. |
| `schedule.windows` | Object array, empty | At most 64 entries. Reject duplicate IDs and intersecting expanded intervals. See [Schedule and Runtime Precedence](#schedule-and-runtime-precedence). |
| `diagnostics.passive` | Bool, `true` | Controls optional passive sampling and path history. Authorization, revocation, health, audit and required Relay idle evidence remain available. |
| `diagnostics.active_probes` | Bool, `false` | Enables separately budgeted background active probes where the diagnostic matrix permits. Explicit authorized diagnostics work with the default. |
| `diagnostics.alerts` | Bool, `false` | Enables redacted Ring health alerts through the existing asynchronous notification pipeline. Confers no probe rights. |

The three bits are always ordered outbound, inbound, relay. Independent booleans express all eight combinations. Report all three values and return `mode: null` for a mixed vector without a shortcut.

| Mode | Bits | Effective rights when all prerequisites are met |
| --- | --- | --- |
| `stopped` | 000 | No business rights or plugin listeners. Existing bridges reject. Explicit startup authentication can temporarily hold a zero-business-rights instance. |
| `outbound-only` | 100 | Authorized Peer TCP. |
| `inbound-only` | 010 | Explicit temporary Gates. |
| `relay-only` | 001 | Official authorized UDP Peer Relay. |
| `bidirectional` | 110 | Peer TCP and temporary Gates. |
| Independent bits | 101, 011, 111 | Exactly the corresponding enabled capabilities. |

### Validation Errors

| Code | Condition |
| --- | --- |
| `invalid_ring_config` | Structure, type, unknown field, malformed value or invalid duration/range. |
| `unsupported_schema` | Unsupported declared schema version. |
| `capability_conflict` | Conflicting capability forms or invalid combined settings. |
| `invalid_reference` | Missing configuration or referenced target, disallowed route placement, or ambiguous binding. |
| `reserved_port` | Forbidden Gate target or port collision in the candidate policy. |
| `ring_suffix_required` | Auto route without a concrete configured or verified frozen suffix. |
| `migration_required` | A retired command or configuration requires explicit migration. |

Validation failures exit 3 without publishing or changing running state. Error details include a field path, optional 1-based line and column and a safe remediation hint. Do not echo rejected values. Configuration cannot carry credentials, login URLs, keys, free commands, private socket paths, manual fingerprints or active leases.

### Inbound Target and Source Validation

The global, preset and invocation layers preserve independent field presence. Every present layer must match. Within a layer, exact Peer ID or any verified tag matches. A present empty layer or three omitted layers denies all. Reject an open without a usable source policy. The plugin rechecks WhoIs and all applicable layers on each accept, and revalidates existing flows when source or Tailnet policy changes.

Reject URLs, `localhost`, DNS, mapped IPv4, zones, wildcard hosts, paths and route forwarding. Compare prohibited target port numbers across both families against the union of current and candidate configuration, live snapshots, reservations and actual listeners. The union includes the Control API, bridge, proxy/controller/DNS/diagnostic listeners, known external proxies, Gate exposures, node transport, Relay and other managed endpoints. Stale or missing ownership evidence denies the target. Before reserving or binding a protected port, revoke and confirm closure of Gates targeting it. Failed publication cannot reopen those Gates.

## Schedule and Runtime Precedence

Each window requires `id`, non-empty unique `days` (`mon` through `sun`), and quoted `start` and `end` in `HH:MM` (00:00–23:59). It is half-open in the configured timezone. End before start crosses midnight and belongs to the start day. Equal boundaries are invalid. Choose one vector form per window. Omit all capability fields to inherit the root, specify `mode`, or specify window booleans `outbound`, `inbound`, `relay` (omitted bits are false). Reject a resolved 000 window and mutually exclusive forms.

Expand local weekly intervals, splitting at the week boundary for overlap checks. Adjacent intervals are allowed. In DST gaps skip the affected occurrence and audit. For repeated time boundaries use the later start and earlier end UTC instant, and skip nonpositive intervals. Reject ambiguous overlapping expanded authorizations. Window identity binds workspace scope, window ID, start date and UTC start/end milliseconds. Configuration and timezone edits cannot revive an overlapping suppressed occurrence. Carry suppression conservatively through its original cutoff and overlapping replacement. The next normal occurrence has a new ID.

Apply the first applicable priority and intersect it with trusted time, migration, identity, plugin and policy prerequisites. Requested and confirmed effective vectors are independent.

| Priority | Effect and clearing condition |
| --- | --- |
| 1. Durable lockdown | All capabilities closed. Explicit unlock first records stopping protection, then clears the lock without starting service. |
| 2. Manual stop, per-capability stop mask, or expiry | Global `down`, `stopped` mode, or outer session expiry closes all capabilities (`000`). Independent single-bit `disable` (`outbound`, `inbound`, `relay`) or independent per-capability deadline expiry records a durable per-capability stop mask for ONLY that bit while remaining active bits continue (all-three-off exits the plugin). A fresh explicit start/enable for the masked bit(s) or the next valid recurring boundary clears the applicable stop mask(s). With no windows wait for explicit start/enable. Expiry coinciding with a window start takes precedence over that occurrence for the affected bit(s) or full vector. |
| 3. Idle suppression of current window | All capabilities closed for that occurrence across restarts, wake and applies. Cleared by a new explicit start or a new eligible window ID. |
| 4. Bounded manual override | Full-vector override (`up`/`mode --for`) replaces all bits, while single-bit enable (`outbound\|inbound\|relay enable --for`, `relay on --for`) activates that bit with its own independent per-capability deadline (`1m..max_session`, default `min(2h, max_session)`) while preserving currently effective other bits and their existing deadlines. May run outside configured windows. Diagnostics remain subject to the [window guard](control-api-v6.md#diagnostic-permission-matrix). Full-vector expiry creates priority 2 global stop (`000`); single-bit expiry creates a priority 2 durable stop mask for ONLY that bit. |
| 5. Persistent baseline | Use the current configured window vector. With configured windows, the baseline outside all windows is 000. With no windows, use the root vector continuously. |

A no-vector `up` uses the current-window template, else the root, and falls back to outbound-only if the template is zero. Failed starts preserve stopping protection. On window rollover without a manual override, old Gates do not carry across the boundary, even into an adjacent window with the same vector. Gate expiry revokes only its own lease. Apply tightening cancels conflicting authorizations and overrides before re-evaluating the baseline. Diagnostics-only edits never clear protection or extend deadlines. Reboot re-evaluates verified persistent policy only after checking all durable negative state.

> **Superseded / Revised by Feature 008**: See [Feature 008 Spec](../../008-ring-session-ergonomics/spec.md). Bare `up` no longer falls back to `outbound-only` on a zero template (returns `template_empty`, HTTP 409 / exit 6) or outside configured windows (returns `outside_window`, HTTP 403 / exit 6); explicit non-zero manual overrides require `--for` (removing the implicit `2h` default); `schedule.max_session` defaults to `12h` and is configurable from `1m` to `72h` (whole seconds), decoupled from `<= 12h` wire slices and `inbound.max_ttl <= 12h`; and service consent digests use `DigestVersion: 2` (excluding `schedule.max_session`, while full config commit digests retain it and legacy v1 approvals are checked against the v1 digest).

Window idle suppression requires continuous reliable proof of no pending or live outbound connection, no active or pending Gate, and no active Relay session or forwarding. When Relay contributes to this decision sample every 5s even with passive diagnostics disabled. Missing baseline, stale sample, gap or partial coverage resets idle accumulation. Probes, heartbeats and watchers do not count as business activity. Persist suppression before stopping. A write failure still stops and enters storage protection. Traffic, selector changes and diagnostics never cold-start the plugin.

## Routing Additions

`config/routes.yaml` and `config/routing.yaml` retain `schema_version: v1`. Ring uses the reserved logical target `ring` and the single internal proxy `hoopa-ring-default`. Only trusted local routing policy may declare Ring targets. Reject upstream or override declarations, reserved-name collisions, pool membership, tiers, fallback, load balancing, latency selection and internet health checks involving Ring.

```yaml
schema_version: v1
routes:
  - name: daily
    type: rule-routed
    listen_port: 28080
    subscriptions: [primary]
    ring: auto
    ring_domains: [build, db.corp.internal, "*.office.internal"]
  - name: private-net
    type: pinned
    listen_port: 28081
    target: ring
  - name: dispatch
    type: rule-routed
    listen_port: 28082
    rule_mode: rules
    default_target: DIRECT
    ring: auto
```

In `routing.yaml`, an explicit local rule may be `{type: domain, value: db.corp.internal, target: ring}`. It selects Ring for that name without granting a Peer authorization.

| Route declaration | Rules |
| --- | --- |
| Rule-routed `ring: auto` | Emits the protected prefix below. May have `ring_domains` with at most 256 exact names and suffix entries. Append Ring once at the end of an eligible manually selectable group with ordinary candidates. |
| Rule-routed `ring: off` (default) | No auto prefix or automatically appended selector member. Explicit local rules and `default_target: ring` can still refer to the bridge. Without explicit rules this route has no Ring classification protection. |
| Pinned `target: ring` | Dedicated mixed TCP listener with `udp: false`, bound exclusively to `hoopa-ring-default` (or explicit reject on breaker). Forbid subscriptions, tiers, filter, strategy, strategy_options, rule_mode, rule_source, default_target, ring, ring_domains and legacy tailscale fields. This route requires no subscription. Any unapproved destination arriving at it is rejected, including loopback and public destinations. |
| External | Ring fields are invalid. |

`ring_domains` requires auto. Normalize ASCII DNS names to lowercase and strip one terminal dot. Validate labels and lengths. Reject IPs, empty labels, spaces, commas, port/path syntax, arbitrary glob and overbroad suffixes including bare `*`, `*.ts.net` and public top-level suffixes. An exact short name or FQDN generates a DOMAIN rule. A leading `*.` suffix entry generates DOMAIN-SUFFIX and includes the suffix apex. Steering does not synthesize aliases or authorize destinations. An alias must resolve uniquely through the verified directory or `outbound.aliases`.

For protected routes reject effective `no_proxy/NO_PROXY` entries that bypass their protected destinations. Pinned keeps only existing exact loopback exceptions at the client. Use HTTP CONNECT with the original host or SOCKS5h. Client-side DNS or traffic that ignores the proxy is outside this protection.

### Compiler Rule Ordering and Reject Snapshot

Emit this common prefix for auto before all redirecting or terminating rules, using `REJECT` as the target on a tripped route breaker. The compiler, policy simulator, pure dispatcher, empty-candidate handling and rollback validator use the same guard construction.

```text
IP-CIDR,100.64.0.0/10,hoopa-ring-default,no-resolve
IP-CIDR6,fd7a:115c:a1e0::/48,hoopa-ring-default,no-resolve
DOMAIN-SUFFIX,ts.net,hoopa-ring-default
DOMAIN,build,hoopa-ring-default
DOMAIN,db.corp.internal,hoopa-ring-default
DOMAIN-SUFFIX,office.internal,hoopa-ring-default
```

Emit `DOMAIN-SUFFIX,ts.net` unconditionally in the `ring-auto` protected prefix (matching FR-007 so no alternate Tailnet suffix ever escapes to ordinary rules or subscriptions), while retaining the frozen specific Tailnet suffix (`expected_magic_dns_suffix`) in snapshot metadata and `POST /v1/up` so plugin outbound admission strictly enforces exact authorized peer matching within the enrolled Tailnet. Never perform an online discovery attempt at compile time. Sort custom exact names and suffixes separately and deduplicate emitted rules preserving first match and provenance. All IP matching is `no-resolve`. Verify mapped-IP, case and trailing-dot equivalence with official Mihomo or reject ambiguities at ingress. Reject provable conflicts with explicit user REJECT. Disclose prefix precedence when an opaque rule prevents validation. Any DNS override that resolves protected names externally before classification is invalid.

| `rule_mode` | First-match ordering after the auto prefix |
| --- | --- |
| `custom` or default | Whitelist → reject → blacklist → GFWList direct → GFWList proxy → MATCH DIRECT. |
| `hybrid` | Whitelist → reject → blacklist → subscription nonterminal entries → first subscription MATCH or default DIRECT. |
| `subscription` | Subscription nonterminal entries → first subscription MATCH or default DIRECT. |
| `rules` | Expand `routing.yaml.rules` and rule sets in order → MATCH `default_target`. Resolve `ring` before pool lookup. Pure dispatch may use Ring without subscriptions but cannot target PROXY without ordinary candidates. |

Label guards `source=ring-auto` and explicit Ring rules `source=ring-rule` in policy simulation. Explicit rules use normal first-match order and off may allow an earlier rule to win. Remove legacy host coexistence-generated CGNAT/ULA/ts.net DIRECT rules in every compiler and simulator path, and remove old native proxies and ts:// DNS injection. User-authored ordinary DIRECT policy remains valid subject to the protected prefix.

`hoopa select <route> ring` is admitted only for a non-broken auto rule-routed group with eligible ordinary candidates. Empty ordinary candidate groups retain existing block/reject behavior. Verify the selector with official controller PUT then GET. Keep the selection on stop and restore and verify it after restart. Failed restoration rejects PROXY for that group. It changes subsequent group PROXY requests, leaving DIRECT and the auto prefix unchanged. Selection of Ring still enforces Peer-only traffic and never installs or starts the plugin.

Every persisted snapshot that references Ring keeps `hoopa-ring-default` at `type: reject`, with intent hash, frozen suffix and references but without bridge secrets or usable endpoint. Only live activation may substitute the verified fixed local TLS-pinned bridge and its private client credential. Validate the resulting configuration with official `mihomo -t` and verify controller and listener ownership before publishing. Separate core topology and authorization digests. Authorization-only changes, plugin restarts and Ring capability changes trigger zero core reloads/restarts. Adoption requires proof of the existing bridge address, credential and certificate ownership. Failure stays closed pending verified core recovery. No LKG, undo, rollback, adoption or recovery may load a legacy coexistence DIRECT snapshot, broaden Ring grants or resurrect a Gate.

## Notification Scopes and Redaction

Extend the existing `config/notify.yaml` schema and event mapping additively. `rules[].events` accepts `ring_control_disconnected`, `ring_peer_unreachable`, `ring_path_degraded`, `ring_path_flapping`, `ring_latency_high`, `ring_key_expiring`, `ring_observation_gap`, `ring_plugin_failed`, `ring_relay_unavailable`, and `ring_gate_expiring` (emitted on the `ring` scope when an active Gate enters `inbound.warn_before`, at most once per `(lease_id, lease_revision)`). `ring` scopes cover workspace/node, local Gate and Relay evidence. `ring_peer` scopes cover per-Peer path and reachability. Preserve `gate` as a read-only historical scope with existing event and query filters, including `rules[].gates` where reading legacy configuration. Current Ring observations and Gate actions never write legacy `gate` scope. For `ring` and `ring_peer` events, match an eligible notification rule by its existing `events` and severity criteria when its `routes`, `subscriptions` and `gates` filters are empty. Existing route, subscription, pool and core filters retain their semantics. Accept `ring`, `ring_peer` and historical `gate` on existing event and incident scope filters, including `hoopa events list --scope-kind` and `GET /v1/events?scope_kind=...`. Event and incident query mappings and retained historical replay apply the same redaction rules.

Extend SQLite event and incident scope CHECKs transactionally with a verified backup, preserving IDs, dependencies, trigger and index definitions, sequence high-water marks and replay links. Verify foreign keys before incrementing the commit sequence once and republishing the read-only mirror. Bump telemetry schema version from 1 to 2 (`TelemetrySchemaVersion = 2`) for the expanded CHECK constraints so older v0.x writers strictly refuse the upgraded DB via existing `snapshot_meta.schema_version` validation; downgrades must restore the verified pre-upgrade v1 backup into isolated storage. Ring counters stay separate from Mihomo subscription usage, quota and pool accounting. Gaps and counter resets never create synthetic deltas.

The webhook body is restricted to applicable fields from the following set. `schema,event_id,occurred_at,transition,severity,scope_kind,scope_alias,code,region,previous_path,path,rtt_ms,delta_ms,duration_ms,coverage,action`. Use stable workspace-local opaque aliases and fixed safe action templates. Strip keys, hashes used as credentials, tokens, auth URLs, raw endpoints and port pairs, real destination names/IPs, raw Relay identifiers, absolute paths, tags, raw upstream Health and error text before logging, persistence, delivery and replay. Verify stored and frozen retry payloads against the same whitelist. Ring alert limits and evidence requirements are specified in the [Control API](control-api-v6.md#diagnostic-evidence).

## Legacy Migration

`hoopa ring migrate --dry-run` reads a consistent local view of old configuration, snapshots, ownership and deferred cleanup, trusted old-daemon audit and verified local Serve state. It never starts or changes a node, writes a receipt, reads out private keys or edits mappings. Report `legacy_present`, `scopes`, `verified_at`, `blockers`, `manual_actions`, sanitized `preview`, and `ready`. An evidenced new workspace is clean. Existing scopes require positive verification even with zero listed leases. Track all affected host/socket/identity scopes separately and compare verified ownership, process identity and Serve configuration before and after reading. Verify TCP, Web, HTTPS, path, Funnel, foreground and background mappings. Mark proven unrelated host mappings `externally_managed` and leave their control with the host service.

| Legacy input or evidence | Action |
| --- | --- |
| v1 disabled or single userspace node | Generate stopped v2. Copy only valid hostname, node transport port and compatible or tightened TTL fields. New enrollment in a new directory is required. |
| Host mode and coexistence flags | Remove automated host DIRECT and host management. Affected routes require an explicit per-route CLI choice `--coexistence-route <route>=auto\|off` passed to `hoopa ring migrate --dry-run` / `--apply` (persisted as `ring: auto\|off` in converted `routes.yaml`). Whenever any route converts to `auto`, also require an explicit `--magic-dns-suffix <tailnet>.ts.net` (persisted into converted `ring.yaml`'s `node.magic_dns_suffix` so subsequent `hoopa apply --dry-run` and `hoopa apply` succeed before fresh enrollment) or block with `ring_suffix_required` (exit 3). Reject missing, unknown or conflicting route choices with exit 3 (`migration_required` / `invalid_reference`). Coexistence route and suffix choices govern v2 target conversion only and never alter the pre-shutdown v0.3 Serve cleanup receipt digests. |
| Pure pinned route using only default Tailscale outbound | Convert to `target: ring`. Mixed groups, pools, extra identities and naming conflicts require manual restructuring first. |
| Fixed TCP loopback preset | Convert template after target/port validation and explicit source policy. Never copy active Gate leases. |
| Exit Node, subnet/accept-routes, extra native outbounds, HTTP/HTTPS/path or route Gates, public local SOCKS, routed control proxy | Report incompatible inputs individually. Require removal or explicit rewrite before retry. Never silently discard active unsupported intent. |
| Hoopa-owned legacy Serve exposure, conflicting port or uncleared mapping | `legacy_serve_present`. Block until verified removal. |
| Corruption, missing or drifting proof, stale/unreachable socket, insufficient permissions or ambiguous ownership | `legacy_serve_unverified`. Block until verified. |
| Active or expired uncleared leases, pending open/close, pending reset/mappings, deferred cleanup or process cleanup failure | `legacy_cleanup_pending`. Block until verified cleanup. |

In a separate maintenance window, run the approved transition release command `hoopa gate close --all --seal-migration` (under the exclusive workspace lock): it seals new Gate opens (persisting the maintenance seal until clean shutdown or explicit retry after fixing blockers), audits all known scopes, closes only proven owned Gates, reaps deferred cleanup, independently rechecks Serve via the verified local socket, and — ONLY when zero owned mappings remain open or unverified — writes the one-time locked `cleanup_receipt` binding home, identity, live transition-daemon process digest, sealed-maintenance marker, clean ownership/Serve config digests, and verification time (failing without writing a receipt on any blocker so the operator can resolve it and retry safely). Next, disable legacy autostart and run `hoopa daemon stop --with-core`. Never reset a shared host or stop an unrelated system service. An offline legacy userspace identity without trusted cleanup evidence requires controlled old-release verification or administrator-verified retirement. The new release independently verifies BOTH the sealed `cleanup_receipt` (origin, permissions, clean digests, sealed marker, absence of later writes or reused identity) AND live post-exit shutdown proof (recorded legacy daemon and core processes have exited and old sockets are absent/unowned) under the exclusive workspace lock, plus a fresh live local check for host scopes. Process disappearance alone supplies no receipt.

`hoopa ring migrate --apply` is explicit and offline with the old daemon and managed core stopped and autostart isolated. Before committing, recheck proof under exclusive workspace and configuration locks, write an intent journal, back up private inputs, fsync and atomically replace files, and write the completion marker last. Interrupted runs can recover from the same validated backup and stay blocked until commit. This only converts desired configuration and records migration. For routes with Ring references, publish the fixed bridge through verified live apply before explicit Ring authorization. A standalone inbound-only or Relay-only setup needs no Mihomo listener. Startup, first live apply and every stopped-to-enabled transition recheck migration and newly discovered legacy traces. Read-only diagnosis, revocation and nonconflicting ordinary operations remain possible when blocked. No force, plaintext state copy, legacy auth key import, YAML deletion or rollback bypasses the interlock.

For downgrade, persist lockdown, confirm plugin exit and Relay UDP release, stop the new core and isolate the new configuration. Restore an audited disabled legacy backup only, preserving the telemetry compatibility boundary. Keep Serve, expired Gates, legacy DIRECT snapshots and old grants closed. Re-audit before upgrading again.
