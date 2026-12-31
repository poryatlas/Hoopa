# Data Model: Hoopa Ring and Cross-Platform Support

**Feature** [006](spec.md) · **Research** [Phase 0](research.md) · **Governing rules** [Constitution 2.0.0](../../.specify/memory/constitution.md)

The [configuration contract](contracts/config-schemas-v6.md) and [public Control API](contracts/control-api-v6.md) define the serialized forms. The CLI may edit desired configuration under the configuration-directory lock. The daemon alone publishes verified policy, owns processes, increments generations and writes live audit and telemetry. The plugin enforces grants and independently revokes them. It never grants access from disk. Persistent data paths below are relative to the resolved workspace (`--home` > `HOOPA_HOME` > defaults). Private directories use `0700`, private files `0600`. Reject untrusted owners, symlinks and path escapes. Short-lived IPC paths follow [R2](research.md#r2-stable-bridge-and-private-ipc).

Field tables describe logical records. Public UTC timestamps use RFC3339 and durations use strings. Private protocol 1 carries integer milliseconds. Never serialize live handles, private keys, login URLs, raw WhoIs/netmap responses or bridge credentials into public projections, snapshots or history.

---

## 1. RingConfiguration

`config/ring.yaml` is independent of route schemas. With no references, an absent file means stopped. Every Ring route reference requires a valid file, even while stopped. The minimal file is `schema_version: v2`.

### 1.1 Parsing and identity

Read a single UTF-8 YAML mapping of at most 1 MiB. Reject duplicate or unknown keys, anchors, aliases, merges, custom tags, multiple documents, implicit coercion and null except for `outbound.allowed_peers`. Default omitted mappings field by field. Use literal booleans, decimal integer ports and nonnegative whole-second Go durations within each range. Reject undefined zero, overflow and duplicates after normalization. Encode sets in stable order.

Names are 1–63 lowercase alphanumerics, dots, underscores or hyphens, starting alphanumeric and without path semantics. Stable IDs are opaque, case-sensitive printable ASCII of 1–128 bytes excluding whitespace, wildcards, path separators and commas. Tags use `tag:` plus a valid lowercase label. Lists allow at most 256 items unless narrowed below. Check syntax offline and exact trusted identity at use time.

| Field | Type and default | Validation and meaning |
| --- | --- | --- |
| `schema_version` | string, required | Exactly `v2`. Reject old fields with `migration_required`. |
| `mode` | optional enum | One shortcut below. Mutually exclusive with **any** explicit capability `enabled` key, including false. Other policy fields remain valid. |
| `node.hostname` | string, `hoopa-ring` | Single lowercase DNS label, 1–63 letters/digits or internal hyphens. |
| `node.identity_mode` | enum, `persistent` | Only persistent. One identity and one official tsnet server under the lifetime lock on `state/ring/node/`. |
| `node.tailnet_id` | optional StableID | Verify configured or explicitly confirmed first enrollment. Persist binding separately. Reject conflicts and require verified logout before changing networks. |
| `node.magic_dns_suffix` | optional string | Specific normalized `<tailnet>.ts.net`. Reject bare suffix, wildcard and IP. Auto needs this or an already verified, frozen suffix for the same identity. Online mismatch closes outbound pending recompilation. |
| `node.udp_port` | uint16, 0 | Zero selects automatic node transport. Otherwise 1024–65535, distinct from Relay. |
| `outbound.enabled`, `inbound.enabled`, `relay.enabled` | independent bool, false each | Respectively permit authorized peer TCP, creation of temporary Gates and private UDP Relay. No bit implies another. |

Reject structural, version, combination, reference and port errors with `invalid_ring_config`, `unsupported_schema`, `capability_conflict`, `invalid_reference` or `reserved_port`. Return a sanitized field path and remediation, exit 3 and leave live state unchanged. Dry-run cannot establish dynamic readiness. YAML has no secret, command, socket, fingerprint or active-lease fields.

| Shortcut | Outbound / inbound / relay | Result |
| --- | --- | --- |
| `stopped` | 000 | Plugin exited, existing daemon bridge rejects. |
| `outbound-only` | 100 | Authorized peers only. |
| `inbound-only` | 010 | Gate capability without automatic opens. |
| `relay-only` | 001 | Dedicated Relay only. |
| `bidirectional` | 110 | Peer TCP and Gates. |
| No shortcut | 101, 011, 111 | Explicit booleans. Return `mode: null` and all three bits. |

### 1.2 Peer and exposure policy

| Field | Type and default | Validation and meaning |
| --- | --- | --- |
| `outbound.allowed_peers` | optional ID list or null | Preserve presence through parsing. See wire mapping below. Only currently visible, valid, non-self peers on the bound Tailnet qualify. |
| `outbound.aliases` | map of exact DNS name to StableID, empty | Up to 256. Lowercase ASCII labels, strip one trailing dot, allow unique short names. Reject normalized duplicates and cross-peer ambiguity. Aliases never widen authorization. |
| `inbound.default_ttl` | duration, 2h | 1m through `max_ttl`. Materialize at open. |
| `inbound.max_ttl` | duration, 12h | 1m–12h total from first open. Lowering immediately shortens or closes affected leases. |
| `inbound.warn_before` | duration, 15m | Zero disables, otherwise below max. For shorter leases report remaining time at open. |
| `inbound.allow_peers`, `inbound.allow_tags` | optional ID and tag lists | Global source layer. Preserve presence of either key, including explicitly empty lists. |
| `inbound.presets` | map of name to preset, empty | At most 64 unique templates. Application or startup never opens a preset. |
| `inbound.presets.<name>.target`, `inbound.presets.<name>.port` | required AddrPort string and uint16 | Literal `127.0.0.1:port` or `[::1]:port` local destination and Tailnet TCP listen port. Both 1–65535. Apply [target exclusions](#41-source-and-target-validation). |
| `inbound.presets.<name>.ttl` | duration, global default | 1m through `max_ttl`. |
| `inbound.presets.<name>.allow_peers`, `inbound.presets.<name>.allow_tags` | optional ID and tag lists | Independent preset layer when either appears. Omission leaves higher restrictions intact. |
| `relay.port` | optional uint16 | Required for every configured or requested Relay activation, including windows. 1024–65535. Reject zero, reserved or occupied ports and node transport conflicts. |
| `relay.static_endpoints` | AddrPort strings, empty | Up to 16 exact IPs with ports 1–65535, bracket IPv6. Reject DNS, unspecified, multicast, loopback, zones and mapped addresses. NAT external ports may differ. Empty advertises no explicit static endpoints. |

| YAML `allowed_peers` | Required IPC `policy_mode` | Required IPC `allowed_peers` | Result |
| --- | --- | --- | --- |
| Omitted or null | `all_visible` | `[]` | All otherwise eligible peers. |
| `[]` | `allowlist` | `[]` | Deny every peer. |
| Non-empty list | `allowlist` | Sorted IDs | Intersect listed IDs with eligible peers. |

Reject missing wire fields, null arrays and non-empty `all_visible`. Never infer mode from array length or substitute a same-name peer.

### 1.3 Schedule and diagnostics

| Field | Type and default | Validation and meaning |
| --- | --- | --- |
| `schedule.timezone` | string, UTC | Loadable IANA name or UTC. Reject Local and floating abbreviations. Include timezone rule version in schedule digest. |
| `schedule.max_session` | duration, 12h | 1m–12h. Bounds manual overrides independently of Gate limits. |
| `schedule.idle_timeout` | duration, 0 | Zero disables, otherwise 1m–24h. Applies only to an active level-5 scheduled window. |
| `schedule.windows` | window list, empty | Up to 64 unique IDs. Without windows use continuous root vector. Otherwise root is a template and outside-window baseline is 000. |
| `schedule.windows[].id`, `schedule.windows[].days` | required name and weekday list | Non-empty distinct `mon` through `sun` on the start day. |
| `schedule.windows[].start`, `schedule.windows[].end` | required double-quoted `HH:MM` | 00:00–23:59, half-open. Earlier end crosses midnight. Reject equal boundaries. |
| `schedule.windows[].mode`, `schedule.windows[].outbound`, `schedule.windows[].inbound`, `schedule.windows[].relay` | shortcut or bools, absent inherits root | Exclusive alternatives. If any bit appears, absent bits are false. Reject resolved 000. |
| `diagnostics.passive` | bool, true | Optional passive sampling/history. Required health, authorization, revocation, idle proof and audit continue. |
| `diagnostics.active_probes` | bool, false | Permits additional budgeted background probes only under [diagnostic permissions](#64-diagnostic-permissions). |
| `diagnostics.alerts` | bool, false | Enables redacted asynchronous notifications without changing probe rights. |

Split weekly local-minute intervals across the week boundary. Allow adjacency and reject overlap. Skip and audit missing DST boundaries. At a repeated boundary use the later UTC start and earlier UTC end, skipping nonpositive intervals. Reject ambiguous overlapping expanded occurrences. Derive each window instance ID from the home scope, configured ID, local start date and both UTC millisecond boundaries. Merge existing suppression conservatively across overlapping edits or timezone changes through the protected interval. The next ordinary occurrence has a new ID.

---

## 2. RouteConfiguration and RuntimeSnapshot

### 2.1 Route declarations

`config/routes.yaml` and `config/routing.yaml` retain v1. Reserve `ring` and `hoopa-ring-default` against name collisions and upstream injection. External routes accept none of the new fields.

| Field or relation | Type and default | Validation and effect |
| --- | --- | --- |
| `ring` | enum `auto` or `off`, default `off` | Rule-routed only. Auto installs a protected prefix and, where eligible, a manual candidate. Off omits both. Explicit local Ring rules still participate in normal order. |
| `ring_domains` | list, empty | Rule-routed auto only, at most 256. Normalize like aliases. Allow exact names or one leading `*.` for a suffix including its apex. Reject bare `*`, `*.ts.net`, public top-level or overbroad suffixes, IPs, empty labels, whitespace, commas, ports, paths and other glob forms. |
| `rules[].target`, `default_target` | logical `ring` | Resolve before pools. Label explicit rules `ring-rule`. Keep first-match order, including earlier rules on off routes. |
| `selector_member` | optional final manual member `ring` | Auto with usable ordinary candidates only. Exclude pure dispatchers, off, pinned, breaker and empty groups. Never use in automatic tiers, fallback, balancing, tests or public health checks. |
| `pinned_target` | exclusive `target: ring` | Dedicated mixed TCP listener, `udp: false`, `proxy: hoopa-ring-default`. Exclude subscriptions, tiers, filter, strategy/options, rule mode/source, default target, ring fields and legacy Tailscale lists. No selector, pool, subrules or MATCH DIRECT. Reject unauthorized destinations including loopback. |

Generate `ring-auto` before whitelist, user DIRECT, subscription rules or MATCH in every mode. Emit `100.64.0.0/10` and `fd7a:115c:a1e0::/48` with `no-resolve`, `DOMAIN-SUFFIX,ts.net` (per FR-007 so no alternate Tailnet suffix ever escapes to ordinary rules), then separately sorted exact domains and suffixes. Deduplicate generated matches retaining first provenance. Retain the frozen specific MagicDNS suffix in snapshot metadata and `POST /v1/up` (`expected_magic_dns_suffix`) so plugin outbound admission strictly enforces the enrolled Tailnet; missing enrolled/frozen suffix yields `ring_suffix_required` before enabling outbound admission. Reject provable conflicts with explicit REJECT and disclose prefix precedence for opaque rules. A breaker substitutes REJECT. Remove generated host coexistence from split and ordered paths. Preserve normal unmatched behavior.

| Rule mode | First-match order after the protected prefix |
| --- | --- |
| `custom` or default | Whitelist → reject → blacklist → GFWList direct → GFWList proxy → MATCH DIRECT. |
| `hybrid` | Whitelist → reject → blacklist → nonterminal subscription rules → first subscription MATCH or DIRECT. |
| `subscription` | Nonterminal subscription rules → first subscription MATCH or DIRECT. |
| `rules` | Ordered local rules and rule sets → MATCH default target. Pure dispatchers without subscriptions cannot use PROXY. |

Use the same compiler and simulator ordering. Require original names via HTTP CONNECT or SOCKS5h. Reject effective `NO_PROXY` and `no_proxy` bypasses of protected domains, addresses and ranges, retaining only existing exact loopback exceptions for dedicated pinned clients. Do not perform preliminary host DNS. Require equivalent protection or ingress rejection for mapped addresses, case and trailing dots. Applications bypassing the listener or resolving names themselves are outside the guarantee.

Selector PUT followed by GET records the verified choice and affects future group PROXY requests only. Auto guards remain fixed. Preserve unavailable Ring selections, restore and verify on restart or seal the group. Selection never starts Ring, edits YAML or fills an empty ordinary group. Normal pinned empty-group block/reject behavior stays intact.

### 2.2 Snapshot and activation

| Record | Fields | Invariant |
| --- | --- | --- |
| `persisted_snapshot` | Existing compiler/schema versions, snapshot ID, static config and input digests, route/listener declarations, Ring intent digest, frozen suffix and target references | Deterministic bytes. Where referenced, exactly one `hoopa-ring-default` with `type: reject` in the compiled config. No working bridge address, private pin material, selected plugin instance or business grants. |
| `bridge_binding` | Numeric loopback AddrPort, certificate fingerprint, ephemeral client credentials, managed core identity and epoch | Daemon reserves before activation. Replace only the expected reject entry in runtime bytes with TLS SOCKS5. Reuse only with verified ownership, address, credentials and certificate. |
| `active_publication` | Verified runtime digest, controller and expected listener ownership, selection records, last-known-good (LKG) reference | Validate actual bound config with `mihomo -t` and semantic checks. Publish LKG only after controller response and every listener verified. |

Precheck failure leaves the active core unchanged. Activation failure restores and verifies compatible LKG, closing unverified listeners if recovery fails. Apply unchanged healthy inputs without reload. Changes to authorization alone use §3 and preserve Mihomo PID, config bytes and epoch. Static route edits or loss of bridge identity require verified core publication. Recovery always applies the [legacy guard](#71-cleanup-and-conversion) and current security state. Offline `env` and `run` resolve verified active or declared external routes.

---

## 3. RingAuthorizationState

### 3.1 Ownership and canonical policy

| Field | Type and lifetime | Invariant |
| --- | --- | --- |
| `instance_id`, `request_id` | Random 128-bit identifiers, per launch and operation | Bind each mutation to both, its generation, policy hash and applicable lease. A restart invalidates every session key and old ACK. |
| `auth_generation` | Durable uint64 high-water mark | Allocate and sync a higher value before each effective policy change. Never reuse failure values. Loss or overflow locks authorization. Reads, probes and heartbeats do not advance it. |
| `desired`, `effective`, `phase`, `mode` | Target and confirmed vectors, lifecycle state, nullable shortcut | Display starting, revoking or blocked separately. Each capability retains its last changed `policy_gen`. |
| `policy_hash` | Digest of normalized prepared policy | Identical at Revoke, Prepare and Commit. Bind exact prepared policy inputs (`policy_mode`, `allowed_peers`, `aliases`, `global_source_filter`, `denied_targets`, `active_leases[]`, `outbound.deadline`, `inbound.deadline`, `relay.deadline`, Relay port/endpoints and outer deadline) separately from the static Mihomo digest. |
| `commit_permit` | Single-use authorization, bounded deadline | Bound to instance, generation, hash and deadline. Issue only after every required READY and durable commit intent. |
| `lockdown`, `manual_stop`, `per_capability_stops` | Durable negative records | Keep active flag, reason, applicable window or next start and recording time separately from core snapshots for global stop and each independent capability bit (`outbound`, `inbound`, `relay`). Only explicit unlock clears lockdown. |
| `suppressed_window_id`, `suppression_end` | Durable occurrence ID and UTC deadline | Persist before idle exit. Same occurrence remains suppressed through restart, wake, apply or stale renewals. |
| `outbound.deadline`, `inbound.deadline`, `relay.deadline`, `issued_at_unix_ms`, `ttl_ms`, `not_after_unix_ms`, `heartbeat_seq` | Independent business and liveness deadline fields | Each capability carries its own optional bounded deadline in addition to outer session/window bounds (continuous root authorization uses rolling 12h slices rotated 15m prior to expiry via a fresh generation while rebinding equivalent live streams). Manual session, probes, active Gate and stream handles are volatile. History can mark interruption but cannot recreate access. |
| `policy_mode`, `allowed_peers`, `aliases`, `global_source_filter`, `denied_targets`, `active_leases[]` | Normalized prepared policy fields | Canonicalized at Prepare, preserving explicit emptiness, sorted sets, exact alias map, forbidden port union and per-lease source filters. |
| `identity_and_directory` | Confirmed Tailnet StableID, verified MagicDNS suffix, directory version and last successful check | Pass `udp_port` and `expected_magic_dns_suffix` in `POST /v1/up`; validate `Server.Tailnet` against `CurrentTailnet.StableID` and observed `CurrentTailnet.MagicDNSSuffix` against `expected_magic_dns_suffix` before permitting outbound admission. Isolate mismatches. Refresh current control evidence at least every 15 s, stale after 30 s. Gaps or invalid snapshots deny immediately until resync. |

Write the initialized marker, locks, stops, suppression, migration state and high-water mark independently under `state/ring/` with atomic replacement and directory sync. Distinguish new homes from missing or corrupt initialized state. Treat uncertainty as locked. Neither dependency upgrades nor rollback can erase these records.

Canonicalize the full policy at Prepare, preserving explicit emptiness, sorted sets and stable field order. Include outer business deadline, all three capability bits with their independent optional deadlines (`outbound.deadline`, `inbound.deadline`, `relay.deadline`), outbound `policy_mode`, sorted `allowed_peers` and exact sorted `aliases` used for custom `ring_domains`, inbound `global_source_filter`, `denied_targets`, `active_leases[]` sorted by ID with revision, name, port, target, ordered layer states and expiry, and Relay UDP port and static endpoints. Every Gate mutation (`open`, `extend`, `close`) advances `auth_generation` and participates in the four-phase transaction (`Revoke → Prepare → Commit → Publish`) so `active_leases[]`, revisions and deadlines stay strictly bound to `policy_hash` (while preserving immediate autonomous expiry/revocation). The route's suffix patterns belong to static dispatch. They cannot generate aliases or grants. Commit references this digest without rewriting prepared mappings.

For every outbound request require Running, live identity and key, fresh directory, valid grant and numeric port. Normalize mapped IPv6 with Unmap. Resolve exact IP, unique short name, MagicDNS FQDN or exact alias **only** in that directory. Pin one authorized StableID and exact current `TailscaleIPs` address. Reject ambiguous or missing peers, zones, localhost, self, LAN, public, subnet, Exit Node and other-network destinations. Never widen via `AllowedIPs`. Revalidate any address change and use only the [netstack adapter](research.md#r3-netstack-only-peer-dialing).

### 3.2 Authorization transaction

Serialize changes in the daemon with preemptive local denial. Validate under the config lock, freeze consistent inputs and reserve ports. Validation is a side-effect-free precondition for grants and never delays revocation. Plugin progression within a generation is **REVOKED → READY → COMMITTED**.

| Phase | State transition | Completion evidence |
| --- | --- | --- |
| Revoke | Prior generation → higher `REVOKED` via `/v1/policy/revoke` | First reduce bridge admission to the old/new intersection, invalidate old renewals, cancel affected work and seal plugin admission. ACK includes survivors, counts, listeners and digest. Establish a fence even for an empty difference. A terminal revoke cannot prepare. |
| Prepare | `REVOKED → READY` via `/v1/policy/prepare` | Check identity, policy, leases, deadlines, resources and bridge/core binding. Return matching instance, generation, digest, vector and deadlines. No new exposure. |
| Commit | `READY → COMMITTED` via `/v1/policy/commit` | Persist intent, check for newer revocation, then issue and consume one permit under lock. Gate acceptance stays guarded. Enable Relay last. Recheck after blocking calls. ACK actual bindings, vector and deadlines. |
| Publish | `COMMITTED` → daemon-confirmed active | Verify every ACK against real state, then publish active policy, bridge admission and audit. No fourth IPC endpoint. Only now report success. |

A higher revoke invalidates pending READY, permits and late results. Reject wrong instance, stale generation, mismatched digest or out-of-order operations. Public mutations use `request_id`. Require `expected_auth_generation` for expansion, mode changes, extensions and unlock. Stale clients may still request down, lockdown or close of the original lease. Private retries within 60 s retain first issue time, ID, method, path, generation, digest and body, with a fresh attempt nonce and sequence. Return the original receipt without repeating effects. Changed contents yield `request_id_conflict`.

Partial failure cancels all newly requested grants together via higher revoke. Never restore broader rights. Missing revoke or activation ACK seals the bridge, invalidates permits, closes the parent pipe and requires child reaping and socket checks. Report `revocation_unconfirmed` until proven. Unpublished intent is cleanup evidence only. Cross-process UDP activation has no instantaneous atomicity guarantee.

### 3.3 Revocation and deadlines

Each grant carries `issued_at_unix_ms`, positive `ttl_ms`, `not_after_unix_ms`, instance, generation, increasing sequence and applicable lease ID. Continuous persistent root authorization (no configured schedule windows, no `--for` override, non-zero root vector) issues rolling bounded **12 h** grant slices (`ttl_ms <= 43200000`) and automatically rotates via a fresh four-phase generation **15 min** before slice expiry while rebinding equivalent live streams without interrupting traffic. The receiver establishes its own monotonic deadline from the smaller of remaining TTL (accounting for provable transit delay) and absolute UTC time remaining. Reject inconsistent, overflowing, future beyond tolerance, expired or stale frames. Never transmit local monotonic stamps across processes. The earliest applicable limit wins.

Renew a separate health lease every 5 s with a fresh challenge, increasing `heartbeat_seq` and an absolute liveness cutoff of **13 s** from issuance, leaving **2 s** for the hard-exit watchdog so total end-to-end teardown, UDP release and exit complete strictly within **<= 15 s** (matching FR-003). Duplicates, delayed replies and heartbeats never revive an expired generation or extend a business deadline. FD 4 EOF, unexpected data or read error causes immediate denial and exit within 2 s. The daemon owns one Wait per direct child and verifies exit before replacement.

Compare UTC and monotonic progress to Linux `CLOCK_BOOTTIME` or Darwin `mach_continuous_time` at heartbeats, timer events, admission, dial completion and every bounded write after reading. Backward wall movement or divergence over 2 s gives `clock_untrusted` and full revocation. Small clock adjustments cannot extend access. On resume deny first, invalidate old responses, recheck locks, migration, suppression, windows, time, binary, identity and policy, then issue a higher generation. Expired sessions and Gates stay closed. Relay requires [pre-sleep proof](#5-ringrelaystatus). At the revocation linearization point (fence entry before ACK), zero new dials, accepts or application frame writes are admitted, and all cancelled pending dials and affected established streams MUST close both ends within **<= 2 s** (or escalate to forced child exit and `revocation_unconfirmed`).

| Scope | Trigger | Mandatory cleanup |
| --- | --- | --- |
| Instance | Lockdown, stop, last bit off, expiry of session or liveness, EOF, invalid identity/time, lost ability to prove local revocation | Deny all, cancel work and probes, close all streams/listeners, revoke Relay, close node and exit. |
| Capability or affected subset | Disable one bit, tighten allowlist, lose a peer, tag, ACL or valid directory | Outbound closes affected tunnels/dials/probes, inbound closes affected Gates or sources, Relay clears service and UDP. Explicitly rebind only demonstrably equivalent live survivors. |
| Lease | Close, expiry or forbidden reassignment | Seal that ID, close listener, in-flight checks/dials and both stream ends. Preserve unrelated Gates, outbound and Relay. |

The active connection registry indexes `(capability, policy_gen or lease_id)` and stores stream ID, connection token, peer StableID, directory version, cancel handle, both connections, listener or socket owner and deadline. Register pending work before dialing. Under the same lock recheck after WhoIs or dial and before first forwarding. Close late successes. Cancel both bridge and UDS tasks, actively close blocked endpoints and bound joins. No new application writes or accepts after revocation. Bytes already accepted by the kernel cannot be recalled. Limit the data plane to 256 streams, 16 concurrent dials and a default 5 s dial timeout per instance.

### 3.4 Lifecycle precedence

Choose the first applicable row then intersect with all safety prerequisites. Temporary operations never edit YAML.

| Rank | Condition and result | Release rule |
| --- | --- | --- |
| 1 | Persistent `lockdown` forces 000, cancels queued starts, sessions, Gates and probes, terminates plugin | Only explicit `unlock`. Persist manual stop first so unlocking cannot auto-start. |
| 2 | Global manual down, stopped mode or outer session expiry forces 000. Independent disable or per-capability deadline expiry records a durable per-capability stop mask for ONLY that bit (`outbound`, `inbound`, or `relay`), leaving remaining active bits intact (all-three-off exits plugin). | Fresh explicit authorized start/enable for the masked bit(s) or next eligible persistent window start. Without windows wait for explicit start/enable. Expiry wins a tie at window start and blocks that occurrence for the affected bit(s) or full vector. |
| 3 | Matching `suppressed_window_id` forces 000 | Successful explicit start after rank 1 checks or next distinct occurrence. Stale requests never clear suppression. |
| 4 | Bounded `--for` override: full-vector override (`up`/`mode --for`) replaces all bits, while single-bit enable (`outbound\|inbound\|relay enable --for`, `relay on --for`) sets that bit with an independent per-capability deadline (`outbound.deadline`, `inbound.deadline`, `relay.deadline`) while preserving currently active other bits and their existing deadlines. Can span or occur outside windows. | Full-vector expiry moves all bits to rank 2 (`000`); single-bit expiry moves ONLY that bit into a rank 2 durable per-capability stop mask while remaining bits continue. A window change cannot extend any bounded deadline. Outside-window diagnostics remain passive. |
| 5 | Current schedule vector, 000 outside configured windows, continuous root when no windows | Recompute on boundaries, apply, restart and trusted clock recovery. Even adjacent identical windows cannot inherit old Gates without a covering override. |

- Manual start uses a shortcut or all three explicit booleans. Bare up selects the current template, then root, then outbound-only if still zero. Nonzero duration defaults to min(2h, max_session), valid from 1m through max_session. Reject duration with 000. Single-bit enable (`outbound`, `inbound`, or `relay`) preserves currently effective other bits and binds an independent per-capability deadline bounded by `max_session` and outer authorization limits without extending surviving bits. Failed activation leaves stop protections in place. Tightening applied policy cancels conflicting overrides and pending grants.
- At rank 5, count continuous idle only with no outbound dials or connections, unexpired Gate or pending open, active Relay sessions or forwarding. Require full Relay samples from enablement even with optional passive observation off. Missing or stale baselines, partial coverage and gaps reset elapsed idle. Heartbeats, automated probes and readers add no business activity. Sync suppression before shutdown. Storage failure still denies. Proxy traffic, selection, monitoring and alerts never start a stopped node.
- Lockdown begins local denial and durable write immediately. Success requires durability, confirmed revocation including Relay proof and completed Wait. On write failure stop renewals, stay closed and report `lockdown_not_durable`. An absent daemon returns exit 4. Rollback never clears negative state.
- Unexpected exit marks Gates interrupted. Retry only re-evaluated persistent grants after 1, 2 and 4 s at most. Stop retries on lock, stop, window end, failed verification or migration blocker. No automatic revival of temporary grants.

### 3.5 Identity transitions

| Transition | Authorization and exit |
| --- | --- |
| Explicit managed initialization → `needs_login` | Desired vector nonzero, effective 000. Wait at most min(5m, remaining request). A read never calls a start-capable LocalClient constructor. |
| `needs_login` → `auth_login` | Explicit authenticated login only, retaining original deadline. Use one-time private prompt or bounded stdin key. Confirm first Tailnet StableID. Success still requires a new policy transaction. Cancellation, timeout or preemption exits. |
| Active → confirmed full business revoke → `auth_logout` | Only operation liveness under an absolute deadline. Invoke official Logout, clear binding only on verified success. Timeout is unknown. Always exit and reap. Stopped logout cannot wake the node. |
| Ordinary stop → `stopped` | Preserve binding, release instance and identity lock, zero plugin listeners and sessions. No authentication state allows Gates, Relay, outbound or active diagnostics. |

---

## 4. RingInboundLease

| Field | Type | Invariant |
| --- | --- | --- |
| `lease_id`, `lease_revision` | Random unique ID, monotonically increasing revision | Fresh ID for each open including reused port or name. Extend requires `expected_lease_revision` compare-and-set (`lease_revision_mismatch` on mismatch); close accepts optional `expected_lease_revision` (omitting permits stale/emergency revocation of the targeted `lease_id`). |
| `gate_name`, `preset_ref` | Name, optional preset reference | Each live name and listen port unique. Preset target/port immutable. Ad hoc opens require both. |
| `listen_port`, `target` | uint16, literal AddrPort | Tailnet TCP listener and verified local TCP service. Store applicable publication identity. |
| `source_filters[]` | Three ordered layers | Global → preset → CLI. Each preserves omission, explicit denial or populated lists. Public summaries call the CLI layer `invocation` and expose counts only. |
| `denied_targets` | Current policy port set | Re-evaluate against every affected lease and candidate publication. Unavailable or stale sets deny. |
| `opened_at`, `requested_expires_at`, `expires_at`, `shortened_by` | UTC instants and reason | Effective end is earliest of requested end, `opened_at + max_ttl`, independent `inbound.deadline`, outer session/window authorization and identity expiry (`shortened_by` records `"max_ttl"`, `"inbound_deadline"`, `"session_deadline"`, `"window_end"`, `"identity_expiry"`, or `null`). Both processes enforce dual deadlines. |
| `ttl_ms`, `not_after_unix_ms`, `lease_generation` | Private deadline and registration keys | Old timers must check current `lease_id` and `lease_revision`. A policy change cannot revive an expired lease. |
| `listener_registry` | Live handles, active count | Track each accepted source, authorization result, pending local dial and both stream ends under §3.3. |
| `statistics` | Counts and durations by lease and event sequence | Accepted, allowed, rejected by reason, target failures, lifetime and directional application bytes. Preserve only redacted historical evidence. |

### 4.1 Source and target validation

| Layer state | Derivation | Admission |
| --- | --- | --- |
| `omitted` | Neither peer nor tag field present | Skip the layer. Reject if all three omitted. |
| `empty_deny_all` | Either field present, combined lists empty | Deny the open and every access. |
| Populated `peers` and `tags` | At least one member across the two arrays, absent counterpart empty | Match StableID **or** any verified tag within the layer. Require every present layer to match. |

Only `H.Listen("tcp", ":<port>")` on the node accepts Gate traffic. After Tailnet ACL/Grants, call `LocalClient.WhoIs` on the actual remote AddrPort. Require the bound Tailnet and valid device. Headers, usernames and source strings cannot authorize. Reject unverified identity, errors or timeouts. Recheck existing sources on identity, tag, ACL, directory or policy change. Close the affected Gate if the revoked subset cannot be isolated.

Both sides validate the fixed destination and owner before and after local dial. Only the Gate adapter may dial loopback. Reject hostnames including localhost, URLs, paths, zones, mapped addresses, wildcards, other local IPs, route targets and Gate chaining. Union current, candidate, active snapshot, reserved and observed ports across both IP families. Exclude Control API, bridge, management and diagnostic ports, all Mihomo controller, proxy, DNS and other listeners, known external local proxies, plugin transport and Relay ports and other managed services. Reserve new ports before binding. Revoke conflicting leases and confirm closure first. Aborted publication cannot reopen them.

### 4.2 Lease transitions

| Operation | Preconditions and outcome |
| --- | --- |
| Open → active | Require committed inbound, valid sources and target. Choose request TTL, then preset, then global default. Validate bounds, materialize deadlines (`min(requested_end, opened_at + max_ttl, inbound.deadline, outer session/window, identity_expiry)`), advance `auth_generation` via the four-phase transaction (`Revoke → Prepare → Commit → Publish`) with the updated `active_leases[]` bound into `policy_hash`, and bind and register the listener under the newly committed generation. If `inbound.warn_before > 0`, emit one redacted `ring_gate_expiring` (`ring` scope, watch `gate_expiring`) immediately when effective duration `<= warn_before`, else arm a single timer bound to `(lease_id, lease_revision)` at `expires_at - warn_before`. Return ID, revision, requested/effective end and any shortening reason. |
| Extend → active | Resolve name to current `lease_id`, compare required `expected_lease_revision` (`lease_revision_mismatch` on mismatch), require still-live lease. TTL is remaining time from now and must extend within original total (`opened_at + max_ttl`), independent `inbound.deadline`, outer session/window limits and identity expiry (recording `shortened_by` if capped). Advance `lease_revision` and `auth_generation` via the four-phase transaction (`Revoke → Prepare → Commit → Publish`) so updated lease deadlines stay bound to `policy_hash`, rebinding same-lease and surviving streams without interruption. Cancel the prior revision's `warn_before` timer and reschedule once for the new `(lease_id, lease_revision)` at `expires_at - warn_before` (or emit immediately if already within the lead window; shortening on policy/apply tighten applies the same cancel-and-reschedule rule). Explicit target or source replacement requires close and new open. |
| Close or expire → terminal | Seal admission before closing listener, pending work and registered flows, and cancel any pending `warn_before` timer immediately so closed, expired or replaced leases never emit a late warning. Explicit close accepts optional `expected_lease_revision` (omission permits stale/emergency revocation of the targeted `lease_id`; presence enforces CAS) and advances `auth_generation` via the four-phase transaction; autonomous local expiry or parent loss revokes immediately within 2 s without waiting for daemon round-trip, then daemon reconciles `active_leases[]` in the next generation. Repeat close for the original ID is harmless. A delayed close or extension cannot affect a replacement. |
| Crash or restart → interrupted | Preserve audit only. Reopening requires a fresh explicit request, verification and ID. |

---

## 5. RingRelayStatus

| Field | Type | Meaning and validation |
| --- | --- | --- |
| `configured`, `authorized`, `effective`, `bound`, `active` | Separate observations, unknown where unproven | Distinguish requested capability, Tailnet authorization, confirmed grant, actual UDP listener and observed relaying. |
| `udp_port`, `static_endpoints`, `reported_udp_port` | Validated port and candidates, nullable debug port | Compare requested settings with masked preference readback, same-instance debug evidence and OS ownership. Static candidates do not establish reachability. |
| `local_capability`, `grant_evidence`, `external_udp_evidence` | Timestamped evidence | Verify Relay/RelayTarget Grants independently of Gate and outbound policy. Separate explicit `NodeAttrDisableRelayServer`, absent listener and unknown observations. |
| `instance_id`, `service_generation`, `sample_at`, `observed_at` | Session baseline keys and UTC times | Reset on restart, rebinding or generation change. Internal short-lived session correlation may use VNI and both endpoints. Public views use opaque aliases only. |
| `allocated_count`, `bound_count`, `active_count` | Counts, unknown activity without baseline | Both valid endpoints mean bound. Positive `PacketsTx` or `BytesTx` delta on either side across comparable samples means active. Newly allocated sessions have unknown rate. |
| `packet_and_byte_deltas` | Nonnegative directional packet and overlay byte deltas | Never derive deltas across resets, missing reports or counter rollback. Track at most 256 session details and distinguish total population from tracked activity. |
| `baseline_present`, `freshness`, `coverage`, `gap` | Completeness evidence | When idle accounting applies, sample continuously every 5 s from activation. Stale after 15 s. Truncation means `coverage=partial`. Any gap, partial sample, missing baseline or staleness restarts idle proof from a fresh complete baseline. |
| `revocation.sessions_zero`, `revocation.prefs_cleared`, `revocation.udp_released` | Three independently timed revocation checks bound to instance, `service_generation` and original port/socket owner | Expose as nullable booleans inside `RingRelayStatus.revocation`. All three must be true to confirm disable. |

| Transition | Required effects |
| --- | --- |
| Cold start → eligible | Under exclusive identity lock inspect every profile **before** tsnet Start. Block non-empty Relay port or endpoints and unrecognized encoding pending explicit cleanup. Persist only Relay-cleared preference copies. |
| Eligible → enabled | Verify pre-sleep protection, port availability and fresh Grants. After commit approval set both `RelayServerPortSet` and `RelayServerStaticEndpointsSet` via masked EditPrefs, with nonzero port pointer and validated endpoints. Verify readback, official debug port and OS binding. |
| Disable, lost authorization, lockdown or pre-sleep → revoking | Clear both fields with both masks. Require (1) `debug-peer-relay-sessions` zero sessions and no listener, (2) independent `RelayServerPort == nil` readback, (3) OS proof that the original owned UDP socket disappeared and the port was released. |
| Revoking → disabled or unconfirmed | On any missing proof, timeout or continued traffic force plugin exit, remain closed and require old socket disappearance before any new grant. Do not report completed shutdown or automatically restore Gates. |

An acknowledged pre-sleep hook must finish all three checks before suspension. If this ordering or first-packet protection cannot be proved for the platform, reject activation with `relay_suspend_guard_unavailable`. Wake requires a new generation. Ordinary node UDP, coordination and DERP are separate from the dedicated Relay listener.

---

## 6. Diagnostic evidence

### 6.1 RingPathObservation

| Field | Type | Meaning |
| --- | --- | --- |
| `peer_stable_id`, `instance_id`, `observation_generation`, `directory_version` | Internal correlation keys | Change `observation_generation` on network change, restart, directory resync or probe-induced path change. Keep old evidence historical. |
| `source`, `observed_at_unix_ms`, `age_ms`, `freshness`, `confidence`, `coverage` | Evidence metadata | Freshness is fresh/stale/unknown, confidence high/medium/low/unknown and coverage complete/partial/unknown. Passive path evidence defaults to 15 s freshness, node netcheck to 5 min, Relay to §5. Expose timestamped cache and explicit unknowns. |
| `path`, `previous_path`, `region` | Six-state enum and optional DERP region | Derive using the ordered rules below. A probe describes its own window and cannot overwrite newer business evidence. |
| `home_derp_and_activity` | Independent optional observations (local/peer Home DERP, peer activity, handshake, online, last seen) | Distinguish Home DERP change, current transport, directory removal and control-plane offline. Keep local Relay sessions separate. |
| `rtt_metrics` | Optional milliseconds by path and network generation (samples, baseline, p50, jitter, delta) | Use successful samples only. Jitter is max minus min. Preserve sample counts and distinguish warm-up from stable results. |
| `probe_induced_change` | Boolean or unknown | Temporal association with relay-to-direct transition or new endpoint during probing. Unknown without a baseline. |

Use fresh, compatible evidence from the current generation. Conflicting observations, transitions and gaps without a consistent view yield unknown. Apply these classifications to the remaining evidence in order.

| Path | Required observation |
| --- | --- |
| `direct` | Successful Disco with explicit direct Endpoint, or fresh active Status CurAddr of verified address family without conflicting Peer Relay evidence. |
| `peer_relay` | Successful Disco PeerRelay or fresh active Status PeerRelay. Independent of the local server's session count. |
| `derp` | Successful current Disco with nonzero DERPRegionID and no conflicting explicit path. |
| `derp_likely` | Fresh active peer without direct or Peer Relay evidence, with Home DERP **and** corroborating local relay evidence overlapping business traffic. Low confidence, insufficient for confirmed degradation. |
| `idle` | Fresh view, peer present and no current business, handshake or activity evidence. |
| `unknown` | Missing, stale, contradictory or gapped evidence, network transition or only `PeerStatus.Relay` as evidence of routing. That field identifies peer Home DERP. |

### 6.2 RingTimelineEntry

| Field | Shape and bound |
| --- | --- |
| `instance_id`, `auth_generation`, `seq`, `observed_at_unix_ms`, `type`, `data` | Private events start at sequence 1 per instance. Carry peer alias, observation generation, old/new path, region, latency and applicable evidence metadata. |
| `peer_eviction_watermark` | In memory, up to 128 entries per stable peer, 128 peers by activity/LRU, at most 24h. Retain stable transitions, Home DERP and network changes, flapping, recovery and gaps. |
| `watermark_seq`, `head_seq`, `missing_from`, `missing_to`, `reason`, `previous_instance_id` | Multi-frame snapshot (`snapshot_begin` with bounded status `<= 64 KiB` → zero or more `snapshot_peers` chunks `<= 64 KiB`, with zero chunks when `peer_total == 0` → `snapshot_end`) fixes `watermark_seq` under subscription lock. Event frames alone increment `seq` (`seq > watermark_seq`); all non-event frames (`snapshot_begin`, `snapshot_peers`, `snapshot_end`, `heartbeat`, `gap`) omit/null `seq` and validate `watermark_seq`, while `snapshot_peers.data` alone carries monotonic `chunk_index` `0..chunk_count-1`. Only `snapshot_end` and `event` frames issue resumable cursors (`snapshot_begin`/`snapshot_peers` carry `cursor: null`, so mid-snapshot disconnects restart cleanly). Overflow or instance change emits `gap` then a fresh multi-frame snapshot sequence. Never compare sequence numbers across instances. |
| `cursor`, `observed_at`, `frame_type`, `source`, `source.kind`, `history_kind` | Daemon-issued opaque cursor and redacted NDJSON (`<= 64 KiB`/line). Outer public watch frame uses `type` (`frame_type`: `snapshot_begin`/`snapshot_peers`/`snapshot_end`/`event`/`gap`/`heartbeat`), `source` carries `source.kind`, and `HistoryItem` records inside `event.data` or history responses carry `kind` (`history_kind`, including incremental `relay_update` carrying typed `relay_snapshot` and `gate_update` carrying typed `gate_snapshot` so connected watchers observe changing Relay session/delta counts and Gate statistics without reconnecting). History defaults to 100 records, allowed 1–1000 with UTC since filter. |

Seed from [R9's IPN mask](research.md#r9-diagnostics-and-metering). Apply State, Health, InitialStatus, SelfChange, PeersChanged, PeersRemoved, PeerChangedPatch, PeerState and optional Engine updates in order. On discontinuity revoke unsupported access, mark a gap and resubscribe with jittered 250 ms–10 s backoff. Resume authorization only after rebuilding the trusted view. Never turn missing observations into zero traffic or mass offline events.

Coalesce active business, Gate, Relay or watch updates over 2 s. Idle views update on change, with a 30 s local fallback for watchers. Required Relay idle sampling stays independent. Private watch buffers 4,096 events, 128 queued per reader, at most 16 readers, 64 KiB per line and 2 s write timeout. Close slow readers without blocking authorization. Heartbeats consume no event sequence.

### 6.3 RingDiagnosticReport

| Field | Contents |
| --- | --- |
| `observation_context` | Instance, generation, sampling watermark and time window, evidence source, age, confidence, coverage, freshness and gaps. Show cached time even while stopped. |
| `layers[]` | Each layer has executed, skipped or denied status, reason, typed `ObservedFacts` and references. Preserve unobservable data as unknown. |
| `samples[]` | Baseline, stable path, change flag, success, timeout, path, region, RTT and warm-up designation for each authorized attempt. |
| `findings[]` (`findings[].code`, `findings[].confidence`, `findings[].scope_kind`, `findings[].observed_at`, `findings[].evidence_refs`, `findings[].recommended_action`) | Separate typed observed evidence (`ObservedFacts`) and `possible_causes[]` with confidence ratings. Return only validated, redacted command suggestions. |
| `gate_and_relay_projections` | Per-lease statistics and independent service, session and external-reachability evidence. No autonomous opening or test exposure. |

| Layer | Evidence and limit |
| --- | --- |
| L0 plugin | Version, checksum, process identity, IPC, generation, heartbeat and schedule. Distinguish missing, stopped and stale. |
| L1 control and identity | Backend, independent `control_connected` (derived from `Self.Online` + control Health with timestamped `control_observation`, never from `Running` alone), and actual KeyExpiry. Distinguish no expiry. |
| L2 DERP | Home changes, regional recent minima, map metadata, coverage and actual Disco observations separately. Preserve unknown region IDs. |
| L3 underlay | Cached node report dated by Report.Now. Standalone uses trusted DERP map, 8 s default, 10 s maximum. Distinguish UDP/IPv4/IPv6 send and round-trip, MappingVariesByDestIP and available port mapping observations. No fabricated hairpin field. |
| L4 peer | Capture passive baseline, then 5 PingDisco samples by default (CLI count 1–10), each ≤2 s, 250 ms apart. Separate samples 1–2. Require at least two matching paths among 3–5 for a stable verdict. Retain incomplete counts without asserting stability. Record optional explicit TSMP separately. |
| L5 target TCP | Exact authorized peer and port via the same netstack path. TCP success proves acceptance only. Separate refusal, no route, timeout and local policy denial. No default application request. |
| L6 full route | Require proven published Ring match and remaining diagnostic window `>= dial_timeout_ms + 1 s` before execution. Separately report ingress probe verdict, client-path attribution verdict (explicitly reporting `client_path_unknown` whenever telemetry cannot prove the path), and invalid-port anti-leak self-check verdict per Constitution Principle IV. The daemon registers `pendingL6(host, port, diagnostic_run_id, local_client_addr, drain_bound_ms)` in the bridge before opening a single TCP connection through the published winning proxy listener (HTTP CONNECT or SOCKS5h with original peer host and `port`), transmitting **zero application payload** by default (safe on arbitrary ports such as SSH `:22`). Because unmodified official Mihomo v1.19.36 sends `HTTP 200` **before** calling `HandleTCPConn` (`listener/http/proxy.go:62-70`), calls outbound `proxy.DialContext` (`tunnel.go:548`) **before** registering `NewTCPTracker` in `GET /connections` (`tunnel.go:584`), and may retry failed outbound dials (`tunnel.go:684-720`), L6 enforces two strict invariants: (1) **Fail-closed authorization across all concurrent/retried arrivals**: while `pendingL6` is active, **every** matching bridge arrival to `(host, port)` receives trusted `diagnostic_run_id` on `POST /v1/tunnel` (never single-use-consumed by an ordinary-first connection) and increments `bridge_arrivals`, so the plugin enforces BOTH outbound policy AND active `diagnostics.explicit` / `diagnostics.deadline` / schedule-window grant on every arrival (cancelling/rejecting whenever diagnostics expire even while a manual business override keeps outbound active). If L6 is cancelled, revoked, or times out before completion, `pendingL6` marks `diagnostic_run_id` revoked, transitions to `cancelled_draining`, closes the daemon's L6 client socket (plus Mihomo `DELETE /connections/<id>` if already visible), and remains armed for the **entire** bounded Mihomo dial+retry interval (`drain_bound_ms = dial_timeout_ms + 1 s`, default `6 s`; NEVER released early after rejecting only one arrival), immediately rejecting **every** matching bridge arrival without calling `POST /v1/tunnel` — guaranteeing zero untagged diagnostic dials across ordinary-first arrivals and repeated core retries, and recording `client_path: {status: "unknown", state: "client_path_unknown", code: "l6_cancelled_timeout"}` on drain timeout (or `window_closed` on schedule closure). (2) **Two-milestone tracker synchronization & bypass detection**: keeping the zero-payload L6 client socket open after `HTTP 200`, the daemon waits for **Milestone 1** (daemon bridge signals `POST /v1/tunnel` `101` `Ring-Server-MAC`/`Ring-Target-Addr` + SOCKS5 `0x00` reply sent to Mihomo, bounded by `dial_timeout_ms`) while concurrently watching Mihomo `GET /connections` for a mismatch-only bypass (and if Milestone 1 never fires before `dial_timeout_ms`, performs a final bounded `<= 500 ms` `GET /connections` check while STILL holding the zero-payload L6 socket open so a genuine `DIRECT`/alternate-proxy bypass is caught immediately as `client_path: {status: "mismatch", state: "bypass"}`). Once Milestone 1 fires, the daemon completes **Milestone 2** (bounded poll of Mihomo `GET /connections`, `<= 500 ms` at `10 ms` intervals, while still holding the zero-payload L6 socket open until `NewTCPTracker` registers `local_client_addr`). Correlating listener, core identity/epoch, `local_client_addr`, `bridge_arrivals == 1`, tunnel `101` `Ring-Server-MAC`/`Ring-Target-Addr`, and netstack TCP handshake completion: unique confirmation of BOTH Milestone 1 (`bridge_arrivals == 1`) AND Milestone 2 (`local_client_addr` on `hoopa-ring`) proves `client_path: {status: "attributed", state: "ring"}`; `local_client_addr` on `DIRECT`/alternate proxy proves `client_path: {status: "mismatch", state: "bypass"}`; and concurrent arrivals (`bridge_arrivals > 1`), multiple active connections to `(host, port)`, or missing `local_client_addr` fail closed to `client_path: {status: "unknown", state: "client_path_unknown", code: "l6_attribution_ambiguous"}`. `CONNECT 200` alone is insufficient. Distinguish transport-level verification (`l6_transport_verified`, reporting `application_verified: false` / `inconclusive_no_app_probe` when no safe application protocol probe applies) from optional lab/responder application-level receiver confirmation. Check direct, alternate proxy and DNS canaries in refusal tests. |
| Local Relay | Compare preference, debug, OS binding and authorization. Establish external UDP reachability only with correlated authorized traffic and both peers plus server. A single failed negotiation remains unknown. |

### 6.4 Diagnostic permissions

| Effective condition, evaluated top down | Passive access | Active diagnostics |
| --- | --- | --- |
| Stopped, lockdown, outside configured windows **including manual overrides**, unready, expired or authentication transition | L0 local facts, existing passive observations and timestamped cache | None. No startup, login, Gate creation or Relay change. |
| `inbound-only` | Node cache, existing Gate and source statistics | None. Business WhoIs and validated loopback forwarding only. |
| `relay-only` | Node cache, service, binding, Grants and session evidence | None. Official Relay/control traffic remains separate. |
| Inbound + Relay without outbound | Gate and Relay passive views | None. |
| Valid outbound within schedule, with or without either other bit | Cached layers, related peer evidence and authorized Gate/Relay statistics | Explicit ping, doctor with peer, active netcheck. Background probes additionally require `diagnostics.active_probes: true` and independent budget. |

GET, offline and default doctor are passive. A port needs a peer and a route needs both. The daemon propagates `diagnostics.passive` into `Policy.diagnostics.passive` (toggling optional passive sampling/history in the plugin while keeping required health, authorization, revocation, Relay idle proof, and audit active) and owns background probe scheduling (only when `diagnostics.active_probes: true` and `DiagnosticGrant.background: true`). Every active diagnostic IPC call (`POST /v1/ping`, standalone `POST /v1/netcheck`, `POST /v1/probe/tcp`) carries `trigger: "explicit" | "background"` so the plugin enforces `DiagnosticGrant.explicit` vs `DiagnosticGrant.background` and separate explicit vs background budgets independently. Validate at daemon and before each plugin send, including allowlist, generation, target, deadlines and budget. Cancel on downgrade. Shared instance safety ceiling: at most **2** concurrent active diagnostics per instance and **1** concurrent per peer. **Explicit budget (`trigger: "explicit"`)**: reserves 1 dedicated concurrency slot (background probes can never starve explicit user probes), at most **1** explicit run per peer per **30 s** (shared across one daemon-issued `diagnostic_run_id`, 32 lowercase hex, bounded to `<= 30 s`, covering paired L4 `POST /v1/ping`, L5 `POST /v1/probe/tcp`, and L6 bridge-correlated `POST /v1/tunnel` without double-charging), and at most **1** explicit standalone netcheck per instance per **60 s**; L6 also consumes core probe budget. **Background budget (`trigger: "background"`)**: uses independent replenishment counters capped at **1** concurrent background probe per instance (never consuming the reserved explicit slot and yielding on explicit demand), at most **1** background probe per peer per **120 s**, at most **6** background probes per instance per **60 s**, and at most **1** background standalone netcheck per instance per **300 s**. Extra probes, mismatched peers, closed diagnostic windows, or expired/cancelled runs return `budget_exhausted` (with retry time) or `window_closed`. Internal node coordination is independent of Hoopa probe permissions.

### 6.5 Root cause rules

Evaluate one evidence window, generation and watermark at a time. For the same failure prefer identity → Hoopa policy → explicit ACL rejection → target or Relay → control or peer → path or NAT. Keep key warnings independent. Missing evidence yields unknown. The actions below are suggestions, never automatic probes.

| # | Stable code | Required evidence | Conclusion and next action |
| --- | --- | --- | --- |
| 1 | `direct_to_derp` | Stable direct baseline followed by repeated confirmed DERP during activity | Report region, duration and delta. Check both ends with `hoopa ring netcheck`. |
| 2 | `udp_restricted` | Two fresh same-network reports fail UDP round-trip while DERP succeeds | Possible UDP restriction. Inspect access network and firewall. |
| 3 | `destination_dependent_nat` | Two fresh reports with MappingVariesByDestIP true | Observed destination-dependent IPv4 mapping. Verify NAT behavior before attributing failed traversal. |
| 4 | `peer_control_offline` | Explicit peer Online=false, LastSeen and failed authorized probe | Check remote node control connectivity. A timeout alone is insufficient. |
| 5 | `handshake_stale` | Visible peer, no business and handshake older than observation window | Informational idle evidence. Suggest authorized peer ping. |
| 6 | `derp_regions_slow` | At least three DERP regions with `>= 5`-sample recent-minimum baselines in the same network generation each rise by `>= 2x` baseline AND `>= +50 ms` within the same 5 min observation window | Show coverage and compare regional history. |
| 7 | `peer_rtt_high` | Sustained same-path RTT elevation for one peer with sufficient unaffected peer controls | Inspect the specific link. Without controls report only increased RTT. |
| 8 | `node_key_expiring` | Self.KeyExpiry crosses 7d, 3d or 1d | Schedule reauthentication. Separate expired severity. |
| 9 | `control_disconnected` | Running, Self.Online=false and concurrent control Health evidence | Inspect control connectivity via `hoopa ring doctor`. Evaluate existing data paths separately. |
| 10 | `peer_service_refused` | Reachable peer and explicit authorized TCP refusal | Check service listener. Timeouts remain separate. |
| 11 | `tailnet_acl_reject` | DebugRejects or TSMP explicitly rejects the same flow, direction and interval by policy | Review matching Grants/ACL. Unobservable reject data or timeout cannot diagnose this. |
| 12 | `hoopa_policy_denied` | Current-generation local policy records a pre-dial denial | Explain capability, schedule or list decision via `hoopa ring status`. |
| 13 | `gate_target_unreachable` | Valid lease and authorized source correlated with local destination failure | Check local service, owner and `hoopa ring audit`. |
| 14 | `plugin_identity_mismatch` | Proven checksum, IPC version, instance, generation or Tailnet mismatch | Stay closed and verify installation via `hoopa deps check hoopa-ring --strict`. |
| 15 | `relay_unavailable` | Requested Relay plus proven absent binding, Tailnet disable attribute, explicit Grant denial or controlled remote proof of unreachable UDP | Report `bind_failed`, `disabled_by_tailnet`, `grant_denied` or `udp_unreachable` respectively. Inspect `hoopa ring relay status`. Zero sessions alone yields unknown. |

Record the first degradation in history. Alert only after 30 s stable degradation and at least two valid samples. More than three stable switches in 5 min marks flapping. Build per-path, same-network RTT baseline from the latest 20 successes, minimum five. Require three consecutive sampling medians over at least three recent samples each at least twice baseline and 50 ms higher (and apply the same `>= 2x` baseline and `>= +50 ms` elevation threshold across at least three baseline-backed regions within a single 5 min window for `derp_regions_slow`). Peer unreachable requires three valid failures after excluding local control/network faults. Allow a 30 s observation period following network changes. Suppress warm-up and gap-based outages. Keep existing route/subscription outage checks independent.

Audit policy and identity denials immediately. Open one incident per `(scope_kind, scope_name, code)`, coalesce repeats for 15 min and escalate key warnings only at threshold crossings. Require two consistent fresh recovery samples and emit one recovery. Deduplicate `source_key` by observation source, instance, sequence and reason.

---

## 7. LegacyMigrationReceipt and telemetry

### 7.1 Cleanup and conversion

| Record | Fields and trust conditions |
| --- | --- |
| `dry_run_report` | `legacy_present`, `scopes[]`, `verified_at`, `blockers[]`, `manual_actions[]`, `preview[]` and `ready`. No launches, mutation, receipts or secret output. |
| `scope_record` | Home, host/userspace, verified socket, identity and process references, ownership/config digests, leases, pending cleanup and raw Serve comparison result. Enumerate old YAML, Gate state, options, snapshots, identity directories, processes, sockets and deferred scopes across modes. |
| `cleanup_receipt` | Private home, identity and live transition-daemon process digests, sealed-maintenance marker, post-cleanup ownership and Serve configuration digests, and verification time (`verified_at_unix_ms`). Trusted transition daemon records atomically under lock after sealing new opens, closing owned mappings, and rechecking Serve; v2 migration inspection independently pairs this receipt with live verification that the recorded legacy daemon and core processes have exited and their sockets are absent/unowned (plus fresh live host Serve verification) before conversion. |
| `migration_transaction` | Backup reference, write-ahead progress, per-file replacements and completion marker. Keep negative state outside core history. |
| `ring_state`, `legacy_exposure` | Separate Ring status from legacy exposure status. Proven unrelated host mappings are `externally_managed` and survive down or lockdown. |

| State or blocker | Rule and transition |
| --- | --- |
| Clean workspace | Proven absence of legacy Hoopa traces permits normal activation. An unrelated system service does not imply Hoopa ownership. |
| `legacy_serve_present` | Owned or conflicting mappings remain. In the old release list, audit, close each owned lease, reap, audit again and inspect exact Serve status including TCP, Web, paths, Funnel and foreground/background rules. Never reset shared host Serve or stop system tailscaled. |
| `legacy_cleanup_pending` | Active or expired uncleared leases, pending open/close, mapping/reset flags, deferred cleanup or failed process teardown. Finish and recheck every scope. |
| `legacy_serve_unverified` | Missing evidence, damaged state, unavailable old socket, insufficient permission, drift or ambiguous ownership. Re-establish trusted evidence in isolated maintenance or verify administrative retirement. An empty lease list or missing PID is insufficient. |
| Verified → offline conversion | Under workspace and configuration locks verify receipt origin, owner, permissions, no later old writes, no identity reuse and old process exit. Recheck host Serve live. Stop the legacy daemon and managed core, isolate autostart and revalidate before writing. |
| Interrupted → recover or committed | Back up private config/state, journal, sync and atomically replace each file, then sync completion marker. Recover from the same backup on interruption. Block until committed. Leave Ring stopped and require fresh enrollment. |

`hoopa ring migrate --dry-run` reports blockers with exit 3. Offline `hoopa ring migrate --apply` writes only desired configuration and migration evidence. Recheck on daemon startup, first live apply and every all-off → enabled transition. No force, YAML deletion, mode change or rollback bypass. Preserve reads, revocation and unrelated ordinary route operations while blocked.

Copy only valid hostname, transport port and stricter TTL parameters for a single node. Require explicit per-route `--coexistence-route <route>=auto|off` choice for host coexistence; whenever any route converts to `auto`, require `--magic-dns-suffix <tailnet>.ts.net` (persisted into `node.magic_dns_suffix` so subsequent `hoopa apply` succeeds before fresh enrollment) or block with `ring_suffix_required`. Preview a sole default pinned target as `target: ring`. Convert fixed TCP loopback presets only after source and port validation. Reject mixed pools, name conflicts, extra native identities, Exit Nodes, subnet routes, HTTP/HTTPS/path Serve, route Gates, public SOCKS and routed control proxies until explicitly resolved. Never copy legacy node state or active leases.

LKG, undo, adoption and cold recovery reject old coexistence DIRECT, legacy identity and native proxy snapshots. For downgrade first lock down, verify plugin exit and UDP release, stop the new core and isolate new configuration. Restore only audited disabled backups. Re-audit on subsequent upgrade. Transition commands return `migration_required` and authenticated retired APIs return HTTP 410. Keep historical data readable after orchestration removal.

### 7.2 TelemetrySchemaMigration (SQLite scope migration)

`TelemetrySchemaMigration` governs upgrading `state/telemetry.db` (pure-Go SQLite) by bumping `schema_version` (`TelemetrySchemaVersion`) from `1` to **`2`** in `snapshot_meta` upon widening `scope_kind`. Because the existing v0.x writer ([internal/meter/db.go](../../internal/meter/db.go)) rejects any live database whose `snapshot_meta.schema_version != TelemetrySchemaVersion`, this provides an enforceable compatibility barrier preventing older v0.x binaries from opening or corrupting an upgraded v2 database. The [existing schema](../../internal/meter/schema.go) records v0.3 Tailscale Gate history as `gate`. Historical `gate` rows are strictly **read-only**; current workspace, node, Gate, Relay, and gap events/incidents MUST write `ring` scope, current per-peer path and reachability events/incidents MUST write `ring_peer` scope, and ZERO new rows may ever write legacy `gate` scope. There is no existing literal `tailscale` scope to rename. Use the following lossless widening.

| Field / table | Accepted scope and migration |
| --- | --- |
| `incidents`, `events` | Retain `route`, `subscription`, `pool`, `core`, and read-only historical `gate`. Add `ring` for workspace, instance, node, current Gate activity, Relay and gaps, and `ring_peer` for per-peer path and reachability. Current Ring and Gate operations NEVER write legacy `gate` scope. |
| `outage_state` | Unchanged `route`, `subscription`, `pool`. Ring health incidents never alter subscription outage state. |
| `schema_version` ([Writer migration](../../internal/meter/db.go)) | Bump `TelemetrySchemaVersion` to `2` in `internal/meter/schema.go`. Update `initLiveDB` (`internal/meter/db.go`) to accept `version == 2` normally, explicitly allow `version == 1` ONLY to enter the guarded v1-to-v2 upgrade path before steady-state checks, and strictly reject any other version (`version < 1 \|\| version > 2`, e.g., `0` or future `3+`) with `unsupported telemetry schema_version <v> (want 2)`. On `version == 1`, create a verified pre-upgrade backup under exclusive writer lock, run extended `ensureExtendedScopeKinds` / `rebuildTelemetryTable` for both CHECK constraints, and atomically `UPDATE snapshot_meta SET schema_version = 2, commit_seq = commit_seq + 1` inside the single upgrade transaction. Keep current row IDs, foreign keys, triggers, indexes, replay links and `sqlite_sequence` high-water marks. |
| [Event query](../../internal/notify/query.go) | Widen `validateEventListOptions` and public event mappings together with notify rule matching, daemon writes, replay, CLI/API filters and backup/restore validation. |

Use a verified backup, exclusive writer lock, dedicated connection and one transactional rebuild that atomically updates `snapshot_meta.schema_version = 2` and advances `commit_seq` once on migration. Check foreign keys, restore connection PRAGMAs and republish the read-only mirror. Interrupted upgrades must retry safely without duplicate events. Downgrade requires verified database isolation and restoration of the audited pre-upgrade v1 backup; an older v0.x writer MUST fail fast on a v2 database.

Persist coalesced observations, incident, event and delivery atomically. Register `ring_control_disconnected`, `ring_peer_unreachable`, `ring_path_degraded`, `ring_path_flapping`, `ring_latency_high`, `ring_key_expiring`, `ring_observation_gap`, `ring_plugin_failed`, `ring_relay_unavailable`, and `ring_gate_expiring`. Validate frozen retry and replay payloads against the same allowlist. Use opaque workspace aliases, timestamps, transition, severity, code, region, path, RTT/delta, duration, coverage and safe action templates. Strip raw endpoints, private names, tags, IDs, secrets, paths and upstream text.

Mihomo cumulative counters remain the only proxy billing source. Isolate peer interface counters, outbound and Gate application bytes and Relay overlay packets/bytes by instance, direction and lease/session. Never add these observations to `usage_hourly`, `usage_daily`, quota or pool usage. Counter rollback, restart or missing samples produce a gap and new baseline, never an inferred increment.

---

## 8. ProcessIdentity and platform handles

Extend [process identity](../../internal/platform/proc_linux.go) and [runtime state](../../internal/store/runtime_state.go) with a platform discriminator and start-time encoding. Keep legacy Linux decoding for missing platform fields. Never infer a Darwin identity from legacy Linux data.

| Logical field | Linux | Darwin |
| --- | --- | --- |
| `platform`, `boot_id`, `boot_session` | `platform="linux"` and Linux `boot_id` | `platform="darwin"` and verified `kern.boottime` / `boot_session` marker plus launch ID |
| `pid`, `uid`, `starttime`, `start_time` | `pid`, effective `uid`, procfs `starttime` ticks | `pid`, effective `uid`, `start_time` from `proc_pidinfo(PROC_PIDTBSDINFO)` or SysctlKinfoProc with explicit encoding |
| `exe_dev`, `exe_ino`, `executable_and_publication` | `exe_dev`, `exe_ino`, verified image FD, run/snapshot/epoch binding | Protected path and file identity, verified build digest and pre/post-exec image evidence, run/snapshot/epoch binding |
| `live_handle` | Verified pidfd, direct child and wait ownership | Direct child held unreaped and `kqueue(EVFILT_PROC, NOTE_EXIT)` registration, identity compared before/after registration |
| `socket_ownership` | Target netns procfs TCP/UDP v4/v6 socket inode matched to process FD | `proc_pidinfo(PROC_PIDLISTFDS)` then `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` for exact socket records |
| `uds_peer` | `SO_PEERCRED` | `LOCAL_PEERCRED` with credential version check and `LOCAL_PEERPID` |

The handle exposes identity snapshot, exit observation, controlled direct-child termination, Wait and close. Acquire → verify → observe → finish group and socket checks → reap once → close. Handles never persist. Reject changed boot, launch, UID, PID/start tuple, executable or snapshot identity. kqueue only observes exit. A PID or path lookup alone cannot authorize signals or adoption. If ownership is unclear, block replacement and report the conflict.

For TCP listeners prove protocol, address family, precise loopback address, port, state and unique owner. For connections verify both ends of the four-tuple, process and socket before HTTP/WS credentials, bridge acceptance or Gate payload. Check IPv4, IPv6 and wildcard collisions. For UDP prove plugin identity, FD, family, address and port before and after observation, then disappearance and release at revocation. FD/PID reuse, short libproc results, insufficient permission or ambiguous ownership fail closed. Display-only attribution may say unknown. Verify the zero-CGO libproc ABI separately on both Darwin architectures. [R10](research.md#r10-native-platform-boundaries) defines execution, configuration FD and restart gates.
