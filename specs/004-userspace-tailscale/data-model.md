# Data Model: Unified Userspace & Host Tailscale (v0.3)

**Feature**: [spec.md](spec.md) · **Research**: [research.md](research.md)

This document is the canonical source of truth for all Tailscale configuration, runtime state, snapshot metadata, diagnostic projection, and event entities and their field constraints.

---

## 1. Declarative Configuration (`config/tailscale.yaml`, mode `0600`)

### 1.1 `TailscaleConfig`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `TailscaleConfig.schema_version` | `string` | Required | MUST equal `"v1"`. |
| `TailscaleConfig.mode` | `string` | Optional; default `"disabled"` | Enum: `"disabled"`, `"host"`, `"userspace"`. |
| `TailscaleConfig.coexistence` | `CoexistenceConfig` | Optional | Defaults: both flags `true` when `mode == "host"`, `false` when `mode == "disabled"` or `mode == "userspace"` unless explicitly set. |
| `TailscaleConfig.userspace` | `UserspaceNodeConfig` | Optional | Validated when present or when `mode == "userspace"`. |
| `TailscaleConfig.gate` | `GatePolicyConfig` | Optional | Validated whenever present; defaults apply for omitted fields. |
| `TailscaleConfig.extra_mihomo_outbounds` | `[]ExtraMihomoOutbound` | Optional; max 16 entries | Unique `name` across entries; `name` MUST NOT equal `"default"` (reserved for `userspace.outbound`). |

### 1.2 `CoexistenceConfig`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `CoexistenceConfig.direct_tailnet_cidrs` | `*bool` | Optional | When effective `true`, compiler emits `IP-CIDR,100.64.0.0/10,DIRECT,no-resolve` and `IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve` into `rule-routed` sub-rules: prepended ahead of all other rules in `custom`/`hybrid`/`subscription` modes, and placed after user-authored `routing.yaml` `rules:` and immediately before terminal `MATCH` in `rule_mode: rules` (never injected into `pinned` routes). |
| `CoexistenceConfig.direct_ts_net_suffix` | `*bool` | Optional | When effective `true`, compiler emits `DOMAIN-SUFFIX,ts.net,DIRECT` into `rule-routed` sub-rules with the same ordering: prepended in `custom`/`hybrid`/`subscription` modes, and placed after user-authored `routing.yaml` `rules:` and immediately before terminal `MATCH` in `rule_mode: rules` (never injected into `pinned` routes). |

### 1.3 `UserspaceNodeConfig`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `UserspaceNodeConfig.tailscaled_binary` | `string` | Optional; default `"tailscaled"` | Non-empty executable name or clean absolute path; no NUL or control characters. |
| `UserspaceNodeConfig.tailscale_binary` | `string` | Optional; default `"tailscale"` | Non-empty executable name or clean absolute path; no NUL or control characters. |
| `UserspaceNodeConfig.hostname` | `string` | Optional; default `"hoopa-ts"` | Valid lowercase DNS label (1–63 chars of `a-z`, `0-9`, `-`, starting and ending with alphanumeric). |
| `UserspaceNodeConfig.control_url` | `string` | Optional; default `""` | Empty (official Tailscale control plane) or clean `https://` URL without userinfo, query, or fragment. |
| `UserspaceNodeConfig.auth_key_file` | `string` | Optional; default `""` | Empty or clean absolute path (no NUL). At load/start time, MUST open as an owner-only regular file (`mode & 0077 == 0`, not symlink, size `1..16384` bytes, trimmed non-empty single-line secret). |
| `UserspaceNodeConfig.identity_mode` | `string` | Optional; default `"persistent"` | Enum: `"persistent"`, `"ephemeral"`. |
| `UserspaceNodeConfig.outbound` | `UserspaceOutboundConfig` | Optional | Governs loopback proxy egress on the single userspace node. |
| `UserspaceNodeConfig.network` | `UserspaceNetworkConfig` | Optional | NAT/DERP stabilization and proxy isolation settings. |

### 1.4 `UserspaceOutboundConfig`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `UserspaceOutboundConfig.enabled` | `bool` | Optional; default `false` | Only active when `TailscaleConfig.mode == "userspace"`. When `true`, exposes outbound alias `"default"` (`hoopa-ts-default`). |
| `UserspaceOutboundConfig.listen` | `string` | Optional; default `"127.0.0.1:10855"` | Literal loopback `AddrPort` (`127.0.0.1:<1..65535>` or `[::1]:<1..65535>`). Participates in global port collision validation against `daemon.listen`, `core.controller_listen`, and all managed route ports. Forbidden as a Gate target. |
| `UserspaceOutboundConfig.exit_node` | `string` | Optional; default `""` | Empty or valid Tailnet IP (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`), MagicDNS hostname, or `"auto:any"`; no whitespace or control chars. Controls public-internet outage probe eligibility. |
| `UserspaceOutboundConfig.exit_node_allow_lan_access` | `bool` | Optional; default `false` | Only valid when `exit_node != ""`; otherwise rejected. |
| `UserspaceOutboundConfig.accept_routes` | `bool` | Optional; default `true` | Passed as `--accept-routes=true|false` to `tailscale up`. |

### 1.5 `UserspaceNetworkConfig` & `ControlProxyConfig`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `UserspaceNetworkConfig.udp_port` | `uint16` | Optional; default `0` | `0` (OS-assigned) or `1..65535`; passed as `--port=<N>` to `tailscaled`. |
| `UserspaceNetworkConfig.no_logs_no_support` | `*bool` | Optional; default `true` | When `true`, passes `--no-logs-no-support` to `tailscaled`. |
| `UserspaceNetworkConfig.control_proxy` | `ControlProxyConfig` | Optional | Defaults to `{ mode: "direct", route: "" }`. |
| `ControlProxyConfig.mode` | `string` | Optional; default `"direct"` | Enum: `"direct"`, `"route"`. |
| `ControlProxyConfig.route` | `string` | Required iff `mode == "route"` | Empty when `mode == "direct"`; valid declared non-Tailscale-only route name when `mode == "route"`. Anti-loop: MUST NOT be exposed by the same Gate. |

### 1.6 `GatePolicyConfig` & `GatePreset`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `GatePolicyConfig.default_ttl` | `string` (duration) | Optional; default `"2h"` | Go duration string in `[1m, max_ttl]`. |
| `GatePolicyConfig.max_ttl` | `string` (duration) | Optional; default `"12h"` | Go duration string in `[5m, 168h]` (7 days max). `default_ttl <= max_ttl`. |
| `GatePolicyConfig.expiring_warn_before` | `string` (duration) | Optional; default `"15m"` | Go duration string in `[0s, default_ttl]`; `0s` disables pre-expiry warning. |
| `GatePolicyConfig.host_socket` | `string` | Optional; default `"/var/run/tailscale/tailscaled.sock"` | Clean absolute path used only when `mode == "host"` (supports isolated Tier 2 testing with a fake host socket). |
| `GatePolicyConfig.presets` | `map[string]GatePreset` | Optional; max 64 entries | Keys MUST match `^[a-z0-9][a-z0-9._-]{0,62}$`. |
| `GatePreset.target` | `string` | Mutually exclusive with `route` | Validated loopback target (`127.0.0.1:<p>`, `[::1]:<p>`, `http://127.0.0.1:<p>[/...]`, `https+insecure://127.0.0.1:<p>[/...]`, and IPv6 loopback equivalents). Rejects files, dirs, `unix:`, non-loopback hosts, and reserved Hoopa ports. |
| `GatePreset.route` | `string` | Mutually exclusive with `target` | Valid declared Hoopa route name (`store.ValidateRouteName`). |
| `GatePreset.proto` | `string` | Optional | Enum: `""`, `"https"`, `"http"`, `"tcp"`. Default `"https"` for `target` and `"tcp"` for `route`. |
| `GatePreset.port` | `uint16` | Optional (`0` or `1..65535`) | Configurable exposed Tailnet serve port (`1..65535`). When `0` on `route` presets, defaults at open time to the route's published `listen_port`; when `0` on `https` target presets, defaults to `443`. |
| `GatePreset.path` | `string` | Optional; default `""` | Only valid for `proto` in `{"https", "http"}`; empty or clean absolute path starting with `/` (no `..`, query, fragment, whitespace, or control chars). |
| `GatePreset.ttl` | `string` (duration) | Optional | If non-empty, valid Go duration in `[1m, max_ttl]`. |

### 1.7 `ExtraMihomoOutbound`

| Field (`Entity.field`) | Type | Required / Default | Constraints & Validation Rules |
| --- | --- | --- | --- |
| `ExtraMihomoOutbound.name` | `string` | Required | Valid lowercase DNS label (1–63 chars of `a-z`, `0-9`, `-`, starting and ending with alphanumeric), not starting with `hoopa-`, not reserved (`default`, `all`, `none`, `direct`, `reject`). Compiled proxy name: `hoopa-ts-<name>` (URL-host-safe for `ts://`). |
| `ExtraMihomoOutbound.hostname` | `string` | Optional; default `"hoopa-egress-<name>"` | Valid lowercase DNS label (1–63 chars of `a-z`, `0-9`, `-`, starting and ending with alphanumeric). |
| `ExtraMihomoOutbound.control_url` | `string` | Optional; default `""` | Empty or clean `https://` URL without userinfo, query, or fragment. |
| `ExtraMihomoOutbound.auth_key_file` | `string` | Optional; default `""` | Empty or clean absolute path; validated as owner-only `0600` regular file (no symlink, `1..16384` bytes). |
| `ExtraMihomoOutbound.ephemeral` | `bool` | Optional; default `false` | Passed to Mihomo `type: tailscale` `ephemeral`. |
| `ExtraMihomoOutbound.accept_routes` | `bool` | Optional; default `true` | Passed to Mihomo `type: tailscale` `accept-routes`. |
| `ExtraMihomoOutbound.exit_node` | `string` | Optional; default `""` | Empty or valid Tailnet IP/hostname; governs public-internet outage probe eligibility. |
| `ExtraMihomoOutbound.exit_node_allow_lan_access` | `bool` | Optional; default `false` | Only valid when `exit_node != ""`. |
| `ExtraMihomoOutbound.magic_dns` | `bool` | Optional; default `false` | When `true`, compiler emits portless internal `dns:` block with `ts://hoopa-ts-<name>`. |
| `ExtraMihomoOutbound.dns_domains` | `[]string` | Optional | Normalized lowercase domain suffixes (no leading dot). Defaults to `["ts.net"]` when `magic_dns == true` and omitted. Effective domain sets across all `magic_dns == true` outbounds MUST be pairwise disjoint (including suffix containment). |

---

## 2. Additive Extensions to Existing Config & Snapshot Models

### 2.1 `PoolDeclaration` (`config/pools.yaml`) & `RouteDeclaration` (`config/routes.yaml`)

| Field (`Entity.field`) | Type | Constraints & Validation Rules |
| --- | --- | --- |
| `PoolDeclaration.tailscale` | `[]string` (`yaml:"tailscale,omitempty"`) | Leaf pools MAY declare `subscriptions`, `tailscale`, or both (still mutually exclusive with composite `pools`). Every item MUST reference a declared active Tailscale outbound (`"default"` when `mode == "userspace"` and `outbound.enabled == true`, or a declared `ExtraMihomoOutbound.name`). |
| `RouteDeclaration.tailscale` | `[]string` (`yaml:"tailscale,omitempty"`) | Allowed ONLY on `type: pinned` routes (mutually exclusive with `tiers`; `pinned` route MAY declare `subscriptions`, `tailscale`, or both). Every item MUST reference a declared active Tailscale outbound. |

### 2.2 `RuntimeSnapshot` (`state/snapshots/<id>/manifest.json`) & `SnapshotTailscaleOutbound`

| Field (`Entity.field`) | Type | Constraints & Validation Rules |
| --- | --- | --- |
| `RuntimeSnapshot.tailscale_outbounds` | `[]SnapshotTailscaleOutbound` (`json:"tailscale_outbounds,omitempty"`) | Omitted when empty (preserving v1/v2/v3 byte-identical manifests). Sorted by `name`. |
| `SnapshotTailscaleOutbound.name` | `string` | Logical outbound name (`"default"` or `ExtraMihomoOutbound.name`). |
| `SnapshotTailscaleOutbound.kind` | `string` | Enum: `"userspace-socks5"`, `"mihomo-native"`. |
| `SnapshotTailscaleOutbound.proxy_name` | `string` | Always `"hoopa-ts-" + name`. |
| `SnapshotTailscaleOutbound.state_dir` | `string` (`omitempty`) | Non-empty clean absolute path `<StateDir>/tailscale/egress/<name>` for `"mihomo-native"`; empty for `"userspace-socks5"`. |
| `SnapshotTailscaleOutbound.public_probe_eligible` | `bool` | `true` iff `exit_node != ""`. |
| `SnapshotTailscaleOutbound.config_sha256` | `string` | Lowercase 64-hex SHA256 of canonical non-secret outbound definition (used by `hotCompatible` to force restart on `mihomo-native` changes). |

### 2.3 `NotifyRuleConfig` (`config/notify.yaml`)

| Field (`Entity.field`) | Type | Constraints & Validation Rules |
| --- | --- | --- |
| `RuleConfig.gates` | `[]string` (`yaml:"gates,omitempty"`) | Optional list of Gate mapping names (or empty to match all Gate events when `routes` and `subscriptions` are empty). |

---

## 3. Gate Runtime State (`state/gate-state.json`, mode `0600`)

### 3.1 `GateRuntimeState`

| Field (`Entity.field`) | Type | Constraints & Validation Rules |
| --- | --- | --- |
| `GateRuntimeState.schema_version` | `string` | MUST equal `"v1"`. |
| `GateRuntimeState.mode` | `string` | Enum: `"host"`, `"userspace"`. |
| `GateRuntimeState.socket_path` | `string` | Clean absolute Unix socket path used by active runtime (`<RuntimeDir>/tailscale-gate.sock` or configured `host_socket`). |
| `GateRuntimeState.tailscale_binary`, `tailscaled_binary` | `string` (`omitempty`) | Resolved executable paths for the CLI and, in userspace mode, the managed daemon. Cleanup uses the recorded CLI and verifies socket or process ownership when desired config is unavailable. |
| `GateRuntimeState.launch_signature`, `preference_signature` | `string` (`omitempty`) | Digests of installed launch flags and verified preferences. The preference digest is recorded after `tailscale up` succeeds and status reports `Running`. |
| `GateRuntimeState.internal_socks_listen` | `string` (`omitempty`) | Private IPv4 loopback port of managed `tailscaled`. |
| `GateRuntimeState.mappings_pending` | `bool` (`omitempty`) | Active mappings await restoration after process replacement or while the node is unauthenticated. Status polls and the scheduler retry restoration once the node reaches `Running`. |
| `GateRuntimeState.pending_serve_reset` | `bool` (`omitempty`) | Serve cleanup still belongs to the recorded userspace identity. For persistent identities the intent survives process exit and provider changes. Recovery confirms the reset before restoring or adding mappings. Explicit logout can settle an ephemeral reset once the memory-backed owner is verified stopped. |
| `GateRuntimeState.deferred_serve_resets`, `deferred_process_cleanup` | Maps keyed by userspace identity (`omitempty`) | Outstanding Serve resets, process cleanup, and explicit logout or saved-identity removal for an offline identity. Live leases are tracked in `leases` and may be restored after an identity change. |
| `GateRuntimeState.pending_events` | Array (`omitempty`) | Redacted lifecycle transitions and internal warning rearms with deterministic source keys. The same atomic write commits the associated lease change, then the daemon hands off these records to its durable event journal in order. |
| `GateRuntimeState.process` | `*platform.ProcessIdentity` | Present ONLY in `mode == "userspace"` when daemon launched `tailscaled` (`boot_id`, `pid > 0`, `starttime > 0`, `uid == euid`, `exe_dev`, `exe_ino`). MUST be nil in `mode == "host"`. |
| `GateRuntimeState.identity_mode` | `string` | `"persistent"` or `"ephemeral"` when `mode == "userspace"`; empty in `mode == "host"`. |
| `GateRuntimeState.outbound_active` | `bool` | `true` when the managed userspace process was launched with `--socks5-server` for `userspace.outbound.enabled`. Diagnostic readiness requires live guard ownership and an authorized forwarding policy. |
| `GateRuntimeState.outbound_listen` | `string` | Configured loopback address of the Hoopa SOCKS5 guard when `outbound_active == true`. |
| `GateRuntimeState.control_proxy_route` | `string` | Non-empty route name when launched with `control_proxy.mode == "route"`. |
| `GateRuntimeState.leases` | `map[string]GateLease` | Map keyed by `GateLease.name`. Sorted canonically on serialization. |

The manager publishes the mode of active Gate leases through an atomic snapshot for apply planning and staging. Gate mutations and Serve reconciliation use `gateMu` outside the daemon's `runtimeMu` and config flock. The current userspace `login_attempt_id` lives in memory under `gateMu` and changes with each login attempt.

If an accepted record becomes unreadable or disappears unexpectedly, diagnostics report `gate_state_unavailable` and an unknown lease count. Verified cleanup can continue with the last accepted ownership in memory, and leaves the rejected record available for repair.

### 3.2 `GateLease`

| Field (`Entity.field`) | Type | Constraints & Validation Rules |
| --- | --- | --- |
| `GateLease.name` | `string` | Matches `^[a-z0-9][a-z0-9._-]{0,62}$`, unique in `GateRuntimeState.leases`. |
| `GateLease.target_kind` | `string` | Enum: `"loopback"`, `"route"`. |
| `GateLease.target` | `string` | Validated canonical loopback endpoint (`http://127.0.0.1:3000`, `https+insecure://[::1]:8443`, or `127.0.0.1:5432` for TCP). |
| `GateLease.route_name` | `string` | Non-empty iff `target_kind == "route"`. |
| `GateLease.proto` | `string` | Enum: `"https"`, `"http"`, `"tcp"`. |
| `GateLease.port` | `uint16` | `1..65535`. Protocol consistency: no two active leases may mix `tcp` and `http`/`https` on the same `port`, nor mix `http` and `https` on the same `port`, nor duplicate `(port, path)`. |
| `GateLease.path` | `string` | Empty for `tcp`; clean `/...` prefix (default `"/"`) for `http`/`https`. |
| `GateLease.opened_at` | `time.Time` | UTC RFC3339 timestamp. |
| `GateLease.expires_at` | `time.Time` | UTC RFC3339 timestamp strictly after `opened_at` and `<= now + max_ttl` at creation and upon `extend`. |
| `GateLease.warned_expiring` | `bool` | Idempotency flag ensuring `gate_expiring` fires at most once per expiry deadline (reset on `extend`). |
| `GateLease.pending_open` | `bool` (`omitempty`) | Written before adding the Serve mapping and cleared on commit. Startup revokes interrupted opens with reason `interrupted_open`. |

---

## 4. State Transitions

### 4.1 `GateLease` Lifecycle

```text
[Absent]
   │ gate open (validated, non-conflicting)
   ▼
[Pending open] ──(serve mapping added and lease committed)──▶ [Active]
   │
   └──(startup recovery)──▶ remove serve mapping ──▶ emit gate_closed(reason=interrupted_open) ──▶ [Absent]

[Active] ──(gate extend, expires_at <= now + max_ttl)──▶ [Active (warned_expiring=false)]
   │
   ├──(now >= expires_at - warn_before, !warned_expiring)──▶ emit gate_expiring [Active (warned_expiring=true)]
   │
   ├──(gate close)──▶ remove serve mapping ──▶ emit gate_closed ──▶ [Absent]
   │
   ├──(exposed route removed / unpublished / port changed / circuit breaker tripped / control proxy conflict)──▶ remove serve mapping ──▶ emit gate_closed(reason=route_unavailable|route_port_changed|circuit_breaker|control_proxy_loop) ──▶ [Absent]
   │
   ├──(now >= expires_at)──▶ remove serve mapping ──▶ emit gate_expired ──▶ [Absent]
   │
   ├──(daemon stop / SIGTERM)──▶ remove serve mapping ──▶ emit gate_closed(reason=daemon_stop) ──▶ [Absent]
   │
   └──(teardown error)──▶ emit gate_cleanup_failed ──▶ retain record with cleanup_failed marker until retried/resolved
```

### 4.2 Managed `userspace` Process Lifecycle

| State | Gate-Only (`outbound.enabled: false`) | Shared (`outbound.enabled: true`) |
| --- | --- | --- |
| Daemon startup (no active leases) | Stopped (lazy start on `gate open`/`login`) | Running with a private `--socks5-server` and the loopback guard, with zero `serve` rules |
| First `gate open` | Start `tailscaled` → bring a stopped persistent identity back up → verify auth → apply `serve` | Verify running & auth → apply `serve` |
| Last `gate close` / TTL expiry | `serve reset` → `down` (persistent) or `logout` (ephemeral) → `StopVerified(pidfd)` → remove socket | `serve reset` (zero inbound exposure) → keep `tailscaled` running for outbound |
| `hoopa apply` (config update) | Reject switching `mode` away from a provider with active Gate leases (`gate_conflict`); when `mode` stays `userspace` and launch flags / `control_proxy` env change while running, restart `tailscaled` and reapply active Gate mappings | Reject switching `mode` away from a provider with active Gate leases (`gate_conflict`); start `tailscaled` if stopped, or restart and reapply active Gate mappings when launch flags / `control_proxy` env / `outbound.listen` change |
| `hoopa daemon stop` / `SIGTERM` | Reset Serve if leases exist → close the guard if enabled → `down`/`logout` → `StopVerified(pidfd)` → remove socket | Reset Serve if leases exist → close the guard if enabled → `down`/`logout` → `StopVerified(pidfd)` → remove socket (all Hoopa-managed userspace `tailscaled` processes stop when Hoopa stops; only system `mode: host` persists) |
| Crash recovery (startup with `gate-state.json`) | Verify `pidfd` and expire overdue leases before reading main config; if 0 remain → stop; else reconcile `serve` and resume the timer | Verify `pidfd` and expire overdue leases before reading main config; reconcile remaining `serve` and restore the guard when outbound is enabled |

The SOCKS5 guard keeps an in-memory policy with backend state, the active exit node's stable ID, online state, IPs and known names, and the Tailnet addresses and accepted subnet prefixes used for Tailnet-only access. It checks configured exit identity before admitting a new connection. The refresh interval is 2 seconds and the maximum policy lifetime is 4 seconds. New CONNECT requests share a bounded 1.5-second status refresh when the policy needs updating. Apply and logout invalidate the cache, and failed refreshes deny new requests.

---

## 5. Diagnostic & Event Models

### 5.1 `TailscaleDiagnosticReport` (Transient, `omitempty` on `doctor.Report` and returned by `GET /v1/gate/status`)

- `mode` is `"disabled"`, `"host"`, `"userspace"`, or `"unknown"`. Persisted ownership identifies the effective provider when desired config is unreadable or a provider change was rejected. `"unknown"` means there is neither readable desired config nor a verified persisted provider record.
- `provider_state` is `"stopped"`, `"needs_login"`, `"starting"`, `"running"`, `"unavailable"`, `"operator_required"`, or `"unknown"`. A running state requires a live backend response or, in the status summary, a recent confirmation for the same process or socket. Offline reports use `"unknown"` when local evidence cannot establish the backend state. A host socket, process identity, or stale outbound flag alone cannot establish authentication or forwarding.
- `auth_url` is an optional string available in `gate status` during `needs_login`. The `gate login` response also supplies the current interactive URL. Doctor omits this field and reports `userspace_not_authenticated` for a live unauthenticated userspace node.
- `node` contains `hostname`, `dns_name`, `tailscale_ips[]`, `identity_mode`, `outbound_listen`, and the boolean `outbound_active`. An offline report may retain a configured or recorded listen address. `outbound_active` is true only with live confirmation of forwarding.
- `leases` is an array of tracked Gate leases. The fields `remaining_sec`, `url`, and `route_status` describe remaining TTL, endpoint, and route publication (`"available"`, `"unavailable"`, or `"unpublished"` when known). The optional boolean `cleanup_failed` is true if the last teardown failed and the persisted ownership record may still require cleanup.
- `active_gate_leases` is an integer count of unexpired leases excluding pending opens and failed cleanups. `earliest_gate_expiry` is the earliest of those lease deadlines in RFC 3339 format and is omitted when there are no active leases. Offline counts and deadlines describe recorded ownership.
- `cleanup_failed_gate_leases` is an integer count of tracked leases marked `cleanup_failed`, omitted at zero. The `gate_cleanup_failed` advisory can appear with no count when other cleanup, such as a Serve reset, process stop, or logout, is pending.
- `connectivity` contains `preferred_derp`, `preferred_derp_name`, `derp_latencies_ms`, `udp`, `ipv4`, `ipv6`, `symmetric_nat`, `captive_portal`, `netcheck_error`, and `active_peers[]`. Unmeasured boolean fields are omitted. `netcheck_error` is present when the probe fails. Peers include `host_name`, `dns_name`, `mode` (`"direct"`, `"peer-relay"`, `"derp"`, `"idle"`, or `"unknown"`), and optional `cur_addr`, `peer_relay`, `relay`, and `latency_ms`.
- `connectivity.active_peers[].tailscale_ips` is an array of strings (`[]string`) containing the peer’s Tailnet IPv4 and IPv6 addresses. It is omitted when empty.
- `coexistence` contains the booleans `host_socket_present`, `direct_tailnet_cidrs`, and `direct_ts_net_suffix`.
- `control_proxy` contains `mode` (`"direct"` or `"route"`), optional `route`, and optional `route_status` (`"direct"`, `"available"`, `"degraded"`, or offline `"unknown"`). A route is degraded if unavailable, breaker-tripped, or unable to resolve to a valid loopback HTTP proxy.
- `extra_outbounds` contains `name`, `state_dir_ready`, `auth_key_configured`, `exit_node_configured`, `magic_dns`, `dns_domains`, and `public_probe_eligible` for each declared native outbound. `auth_key_configured` is a boolean indicating a nonempty `auth_key_file` declaration. It exposes no credential and does not attest to file permissions or enrollment.
- `advisories` is an array of the codes below.

| Advisory | Meaning |
| --- | --- |
| `ambient_proxy_hijack_risk` | The invoking CLI shell sets a proxy without excluding Tailnet CGNAT addresses and `*.ts.net` names. |
| `host_coexistence_disabled` | A host socket is present and both direct coexistence rules are off outside host mode, or at least one rule is off in host mode. |
| `host_operator_required` | A live host status command reported insufficient operator permission. |
| `host_tailscaled_socket_missing` | Hoopa is using the host provider and the host socket is unavailable. |
| `symmetric_nat_derp_likely` | Live netcheck observed address mapping that varies by destination. |
| `control_proxy_degraded` | The configured control-proxy route is degraded. |
| `userspace_outbound_stopped` | The configured userspace outbound lacks confirmed forwarding. |
| `extra_outbound_state_uninitialized` | A native outbound has neither enrolled state nor a configured auth-key file. |
| `userspace_not_authenticated` | Live Doctor diagnostics found an unauthenticated userspace node. |
| `tailscale_auth_key_missing` | Doctor could not find a configured auth-key file. |
| `tailscale_auth_key_insecure` | Doctor could not securely read or validate a configured auth-key file. |
| `tailscale_config_unavailable` | Hoopa could not read or validate the desired configuration for the report. |
| `gate_state_unavailable` | An offline report could not read or validate the persisted Gate state. |
| `gate_cleanup_failed` | Gate cleanup failed or remains pending. A mapping may still be exposed. |
| `daemon_unavailable` | The CLI fell back to local Tailscale diagnostics after live evidence was unavailable. |

Doctor adds an optional top-level `tailscale_check` alongside `tailscale` when a Tailscale diagnostic report is present. The check object has string `status` (`pass`, `warn`, or `fail`), string `reason`, and nullable string `hint`. It contributes to Doctor’s overall result. Pending Gate cleanup yields `status: "fail"` and `reason: "gate_cleanup_failed"`. The CLI reports that same kind of cleanup check as `gate_cleanup` in `gate list` and as `tailscale.gate_cleanup` in `status`, omitting the field when there is no cleanup warning.

An HTTPS certificate error is an actionable `gate open` error with an HTTP or Tailnet Admin Console hint.

### 5.2 SQLite Event Schema Extension (`internal/meter/schema.go`)

- `incidents.scope_kind`: `CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core', 'gate'))`
- `events.scope_kind`: `CHECK (scope_kind IN ('route', 'subscription', 'pool', 'core', 'gate'))`
- Allowed Gate `event_type` values in `notify`:
  - `gate_opened` (`severity: info`, `transition: completed`)
  - `gate_expiring` (`severity: warning`, `transition: opened`)
  - `gate_closed` (`severity: info`, `transition: completed`, and resolves any open `gate_expiring` incident for that lease)
  - `gate_expired` (`severity: info`, `transition: completed`, and resolves any open `gate_expiring` incident for that lease)
  - `gate_cleanup_failed` (`severity: critical`, `transition: opened`, resolved when subsequent cleanup succeeds)
