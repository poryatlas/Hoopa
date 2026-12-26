# Contract: Control API Extensions (v0.3 Tailscale)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md)

All new endpoints mount on the existing loopback-only, bearer-token-authenticated `/v1/` mux in `internal/daemon/server.go`, use the standard `v1` JSON response envelope (`{ schema_version, ok, data?, error? }`), reject non-loopback binds and missing/invalid bearer tokens, and serialize Gate mutations under `gateMu` strictly outside `runtimeMu`, `.config.lock`, and `probeBudgetMu`.

## 1. New Authenticated Endpoints

| Method & Path | Lock / Admission | Purpose |
| --- | --- | --- |
| `GET /v1/gate/status` | `admitV2` + read/probe | Return current provider mode, node identity, active leases (with `remaining_sec`), outbound status, coexistence/proxy advisories, and optional live `netcheck` when `?netcheck=true` |
| `POST /v1/gate/open` | `admitV2` + `gateMu` | Validate target/route/TTL/anti-loop/conflict checks, lazily start userspace `tailscaled` if needed, register lease, apply `tailscale serve`, emit `gate_opened` |
| `POST /v1/gate/extend` | `admitV2` + `gateMu` | Extend one lease (`name`) or all leases (`all: true`) by `ttl` within `now + max_ttl`, reset `warned_expiring`, persist `gate-state.json` |
| `POST /v1/gate/close` | `admitV2` + `gateMu` | Close one lease (`name`) or all leases (`all: true`), remove serve mapping(s), reset/stop Gate-only userspace daemon when empty, emit `gate_closed` |
| `POST /v1/gate/login` | `admitV2` + `gateMu` | Start managed userspace `tailscaled` (if stopped), run `tailscale up` (using `--auth-key=file:` or returning `auth_url` for interactive browser login), optionally wait until `Running` within request deadline |
| `POST /v1/gate/logout` | `admitV2` + `gateMu` | In `mode: userspace` only: revoke all active leases (`serve reset`), run `tailscale logout`, stop `tailscaled`, and clear userspace state. Rejected (`validation_failed`) in `mode: host` |
| `GET /v1/gate/logs` | `admitV2` | Return last `lines` (default `100`, max `1000`) redacted lines from `<StateDir>/logs/tailscale-gate.log` |

## 2. Request & Response Payloads

### `POST /v1/gate/open`
Request body (strict JSON object, unknown fields rejected):
```json
{
  "name": "dev-web",
  "preset": "",
  "target": "http://127.0.0.1:3000",
  "route": "",
  "proto": "https",
  "port": 8443,
  "path": "/",
  "ttl": "2h"
}
```
Response `data`:
```json
{
  "mode": "userspace",
  "provider_state": "running",
  "auth_url": null,
  "lease": {
    "name": "dev-web",
    "target_kind": "loopback",
    "target": "http://127.0.0.1:3000",
    "proto": "https",
    "port": 8443,
    "path": "/",
    "url": "https://hoopa-dev.example.ts.net:8443/",
    "opened_at": "2026-12-26T02:00:00Z",
    "expires_at": "2026-12-26T04:00:00Z",
    "remaining_sec": 7200
  }
}
```
If authentication is required in `mode: userspace` and no `auth_key_file` is configured, returns HTTP `409` with error code `tailscale_auth_required`, registers no active lease, and cleanly stops any newly launched unauthenticated Gate-only `tailscaled` process so no orphan remains (`details: { "auth_url": "<live-url-or-null>", "hint": "Run hoopa gate login to authenticate this node" }`; `auth_url` is populated only when a shared `outbound.enabled: true` `tailscaled` stays running in `NeedsLogin` state, and omitted/null when Gate-only stopped its unauthenticated daemon so no stale URL is printed).

### `POST /v1/gate/extend`
Request body: `{ "name": "dev-web", "all": false, "ttl": "2h" }` (exactly one of `name` or `all: true` required).
Response `data`: `{ "leases": [ ... ] }`.

### `POST /v1/gate/close`
Request body: `{ "name": "dev-web", "all": false }` (exactly one of `name` or `all: true` required).
Response `data`: `{ "closed": ["dev-web"], "remaining_leases": 0, "daemon_stopped": true }`.

### `GET /v1/gate/status`
Query params: `netcheck=true|false` (default `false`), `timeout_ms=<500..60000>` (optional).
Response `data` follows the [Tailscale diagnostic model](../data-model.md#51-tailscalediagnosticreport-transient-omitempty-on-doctorreport-and-returned-by-get-v1gatestatus). The diagnostic enum values and advisory codes are defined there. The service reports actual provider mode, backend state, outbound status, and tracked leases, even when an edit leaves desired config unreadable or a change of provider was rejected. The optional boolean `leases[].cleanup_failed` marks retryable teardown failures. The boolean `extra_outbounds[].auth_key_configured` indicates an auth-key file declaration.

`connectivity.active_peers[].tailscale_ips` is a string array of peer Tailnet addresses, omitted when empty. `cleanup_failed_gate_leases` is an integer count of tracked leases with failed cleanup, omitted at zero. The `advisories` string array includes `gate_cleanup_failed` when Gate cleanup failed or remains pending, including cleanup outside the lease records.

The API omits invoking-shell ambient proxy advice. Clients compute that advice locally without transmitting proxy variables. Status and netcheck share the request timeout.

### `POST /v1/gate/login`
Request body: `{ "wait": true, "timeout_sec": 60 }` (auth key is NEVER passed in JSON body; only read from configured `0600` `auth_key_file`).
An explicit `timeout_sec` must be between 5 and 300. Response `data` includes `provider` (`"host"` or `"userspace"`), `provider_state`, `auth_url`, `tailscale_ips`, optional `dns_name`, and an optional opaque `login_attempt_id` for a pending userspace login. With `wait: false`, poll `GET /v1/gate/status` only if the provider is `userspace`, state is `needs_login`, and a login attempt ID is present. Host status returns immediately. A missing host socket returns `tailscale_operator_required` with operator and userspace guidance.

To abandon a login, send `{"cancel": true, "login_attempt_id": "<id from login>"}`. The daemon stops the process only for the current attempt while the node remains unauthenticated, has no active leases, and has shared outbound disabled. Missing and stale IDs are successful no-ops. A timeout or disconnect on a `wait: true` request uses the same attempt-specific cleanup.

When the node reaches `Running`, status polls or the background scheduler restore pending Serve mappings for active userspace leases. Recovery also runs when the authentication request has already returned.

### `POST /v1/apply` dry run

With request body `{"dry_run":true}`, the response includes `planned_exec_mode: "restart"` when native Tailscale outbound definitions differ from the last verified active snapshot. This covers additions, removals, and definition changes, including auth-key rotation. The field is omitted when this specific restart condition does not apply.

## 3. Additive Changes to Existing Endpoints

- `GET /v1/status`:
  - With an absent or zero-effect Tailscale config and no recorded provider, the response omits Tailscale fields.
  - When configured or retaining recorded provider ownership, adds an optional `"tailscale"` summary object: `{ "mode": "...", "provider_state": "...", "outbound_active": false, "active_gate_leases": 0, "earliest_gate_expiry": null }`.
  - The summary optionally includes `cleanup_failed_gate_leases` and `advisories` with the same types and cleanup meanings as Gate status. The CLI adds the structured `gate_cleanup` and `tailscale_check` checks to its own output as described in the [CLI contract](cli-and-exit-codes-v4.md).
- `POST /v1/apply`:
  - Rejects switching `tailscale.yaml` `mode` away from a provider that currently has active Gate leases (`409 gate_conflict`, instructing the caller to run `hoopa gate close --all` first).
  - Reconciles the managed `mode: userspace` `tailscaled` process to match `tailscale.yaml` (starting it when `outbound.enabled: true`; restarting it when launch flags, `outbound.listen`, or `control_proxy` env change while `mode` remains `userspace`, and reapplying active Gate mappings cleanly). Preference-only changes run `tailscale up` on the current process. If Tailscale reconciliation fails after core publication, the successful apply response includes `gate_reconcile_error`. Core publication is independent of Tailscale login.
  - Revokes active Gate `--route` leases whose published routes were removed, became unavailable, or changed ports. The daemon uses the committed route map and persisted Serve ownership before it reloads desired config. Successful revocation emits `gate_closed` with reason `route_unavailable` or `route_port_changed`. A Fail-Closed circuit breaker also revokes affected leases with reason `circuit_breaker`.
- `POST /v1/daemon/stop`:
  - Before closing the HTTP listener and exiting, the daemon attempts Fail-Closed Tailscale shutdown. Cleanup failure returns HTTP 500 with `gate_cleanup_failed`.
    - In `mode: host`: removes only Hoopa-owned Gate serve mappings (`serve ... off`) and never touches the system-level `tailscaled`.
    - In `mode: userspace`: clears Serve when leases are present, closes the SOCKS5 guard, and stops Hoopa's managed userspace `tailscaled` process (`down`/`logout` + `StopVerified(pidfd)` + remove private socket) for both Gate-only and shared-outbound modes so no Hoopa-managed userspace `tailscaled` lingers after Hoopa stops.
- `GET /v1/events`:
  - Accepts `scope_kind=gate` in query filters in addition to `route`, `subscription`, `pool`, `core`.

## 4. Error Codes & Status Mapping

New typed error codes added to `store.ControlErrorStatus`:

| Code | HTTP Status | CLI Exit Code | Meaning |
| --- | --- | --- | --- |
| `tailscale_disabled` | `409 Conflict` | `3` | Gate or userspace operation requested while `tailscale.yaml` `mode: disabled` |
| `tailscale_binary_missing` | `422 Unprocessable Entity` | `3` | Configured `tailscaled` or `tailscale` binary not found or not executable |
| `tailscale_operator_required` | `403 Forbidden` | `5` | `mode: host` lacks `--operator=$USER` permission on host socket |
| `tailscale_userspace_permission_denied` | `403 Forbidden` | `5` | `mode: userspace` encountered local permission errors on its private state directory, Unix socket, or Tailscale binaries |
| `tailscale_auth_required` | `409 Conflict` | `6` | Node requires interactive login (`details.auth_url` provided) |
| `gate_not_found` | `404 Not Found` | `3` | Named Gate lease does not exist |
| `gate_conflict` | `409 Conflict` | `6` | Requested lease name, `(port, path)`, or host non-Hoopa serve rule collides |
| `gate_target_forbidden` | `422 Unprocessable Entity` | `3` | Target violates red lines (Funnel, non-loopback, file/dir/unix, control port, anti-loop) |
| `gate_cleanup_failed` | `500 Internal Server Error` | `1` | Gate teardown, managed process cleanup, or persisted cleanup reconciliation could not complete |

## 5. Concurrency, Budgets & Cancellation

- Gate config reads take a short shared config lock and release it before acquiring `gateMu`. Apply validates the mode before taking `runtimeMu` and checks the atomic active Gate mode during planning and transaction staging. Staging reserves the intended mode so an open using an earlier config view detects a concurrent mode change. After releasing `runtimeMu`, apply reconciles Gate with a 15-second context independent of the HTTP client's cancellation and tied to daemon shutdown.
- Request-scoped `tailscale` commands have bounded child contexts (15s by default and 10s for `netcheck`). A waiting login is capped at 300s. Boot expiry cleanup reads persisted ownership before main config validation.
- The userspace SOCKS5 guard authorizes new CONNECT requests against a `Running` node. With an exit node configured, it requires an online active exit matching the exact configured IP or the case-insensitive host or DNS name. Without an exit node, it pins known names to Tailnet addresses and permits known Tailnet IPs and accepted non-default subnet prefixes. The guard refreshes every 2 seconds, expires policy after 4 seconds, and shares a synchronous refresh of up to 1.5 seconds for new requests when the policy needs a refresh. Refresh failures and unverified policy return SOCKS5 reply `0x02`. Apply and logout invalidate cached policy. These checks govern new connections.
- Mihomo verifies the certificate of a private Hoopa SOCKS5 bridge before submitting requests. When Hoopa cannot bind the configured guard listener or loses it, the bridge rejects CONNECT requests and the outbound reports inactive. Unrelated routes can continue serving traffic while Gate reconciliation retries the bind.
- Response payload caps: `status --json` / `netcheck --format=json` / `serve status --json` reads are bounded to 4 MiB per invocation.
- Log sink for managed `tailscaled` caps file size with rotation (same bounded sink pattern as `internal/core/log_sink.go`) and redacts all secrets before disk write.
