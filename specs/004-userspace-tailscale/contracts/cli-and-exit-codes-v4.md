# Contract: CLI Grammar, Output & Exit Codes (v0.3 Tailscale)

**Feature**: [spec.md](../spec.md) · **Control API**: [control-api-v4.md](control-api-v4.md)

All commands support global `--home <dir>` and `--json` flags, preserve existing exit codes (`0` OK, `1` runtime/finding, `2` usage, `3` validation/not-found, `4` daemon offline/stopping, `5` auth/permission, `6` route/gate conflict or unavailable, `130` interrupted), and never print plaintext credentials.

## 1. `hoopa gate` (High-Frequency Ingress Management — Requires Daemon for Mutations)

```text
hoopa gate open <name> (--target <addr> | --route <route> | --preset <preset>)
               [--proto https|http|tcp] [--port <1..65535>] [--path </prefix>] [--ttl <dur>]
hoopa gate list [--offline]
hoopa gate status [--netcheck | --offline] [--timeout <1s..60s>]
hoopa gate extend (<name> | --all) --ttl <dur>
hoopa gate close (<name> | --all)
hoopa gate login [--no-wait] [--timeout <5s..300s>]
hoopa gate logout
hoopa gate logs [--lines <1..1000>]
```

### Behavioral Rules
- `gate open`:
  - Requires exactly one of `--target`, `--route`, or `--preset`. Invalid combinations exit `2` before contacting the daemon.
  - Rejects `--funnel` or any unknown flag (exit `2` usage / `3` validation).
  - `--target` accepts `127.0.0.1:<p>`, `[::1]:<p>`, `http://127.0.0.1:<p>[/...]`, `http://[::1]:<p>[/...]`, `https+insecure://127.0.0.1:<p>[/...]`, `https+insecure://[::1]:<p>[/...]`. Defaults `--proto` to `https` unless `--proto` is specified.
  - `--route <name>` defaults `--proto` to `tcp` (explicit `--proto https|http` is rejected for `--route` because Mihomo `mixed` listeners carry CONNECT/SOCKS5). The exposed Tailnet TCP port is configurable via `--port <1..65535>` (or `gate.presets.<id>.port`) and defaults to the route's published `listen_port` when omitted.
  - `--port` for `--target` is configurable (`1..65535`), supplied via `--port` or `--preset`, or defaults to `443` for a single `--proto https` mapping.
  - `--ttl` defaults to `gate.default_ttl` (or preset `ttl`) and MUST NOT exceed `gate.max_ttl`.
  - If `mode: userspace` needs interactive login (`NeedsLogin`, no `auth_key_file`), fails fast with exit code `6` (`tailscale_auth_required`), registers no lease, stops any newly launched unauthenticated Gate-only `tailscaled` process so no orphan remains, and directs the user to run `hoopa gate login` (only displaying a live `auth_url` when a shared `outbound.enabled: true` daemon stays running).
  - If Tailscale reports HTTPS Certificates are disabled on the tailnet, returns an actionable hint recommending `--proto http` or enabling HTTPS Certificates in Tailnet Admin Console.
- `gate list [--offline]`:
  - Online, queries `GET /v1/gate/status` and prints tracked leases (`NAME  PROTO  PORT  PATH  TARGET  EXPIRES  REMAINING  URL  CLEANUP`).
  - `--offline`: reads persisted `state/gate-state.json` directly without RPC or network I/O.
  - With pending cleanup, the JSON payload includes `gate_cleanup`, a check object with string `status` set to `fail`, string `reason` set to `gate_cleanup_failed`, and a string `hint` explaining how to retry or inspect cleanup. The field is omitted otherwise. The integer `cleanup_failed_gate_leases` counts tracked leases with failed cleanup and is omitted at zero.
- `gate status [--netcheck | --offline]`:
  - Displays provider mode (`host` | `userspace` | `disabled`), node identity (`DNSName`, `TailscaleIPs`, `BackendState`), outbound status (`active`/`inactive`, listen addr), active leases, peer path summary (`direct` vs `DERP(<region>)`), optional `netcheck` metrics (`UDP`, `IPv4`, `IPv6`, symmetric NAT, preferred DERP & latencies in ms), and proxy/coexistence conflict advisories.
  - `--offline` cannot be combined with `--netcheck` (exit `2` usage). A stopped daemon also falls back to local diagnostics for status without netcheck. Local evidence can show the actual recorded provider and active lease deadlines. A socket, PID, or old outbound flag alone leaves backend state unconfirmed.
  - Status and netcheck share the overall `--timeout`. Gate and Doctor use the [same diagnostic states and advisories](../data-model.md#51-tailscalediagnosticreport-transient-omitempty-on-doctorreport-and-returned-by-get-v1gatestatus). Both evaluate the invoking shell's proxy settings locally. An all-host `NO_PROXY=*` or exclusions covering both `100.64.0.0/10` and `*.ts.net` suppress the ambient advisory. Domain exclusions may use `ts.net`, `.ts.net`, or `*.ts.net`.
  - JSON includes `connectivity.active_peers[].tailscale_ips` as a string array of peer Tailnet addresses when available. Pending cleanup appears as `gate_cleanup_failed` in the string array `advisories`, even if the integer `cleanup_failed_gate_leases` is omitted because no tracked lease has a failed cleanup.
- `gate extend` / `gate close`:
  - Exactly one of `<name>` or `--all` is required.
- `gate login` / `gate logout`:
  - `login` exclusively owns interactive userspace authentication: starts `tailscaled` if stopped, prints the structured `AuthURL` immediately when `NeedsLogin`, waits for completion up to `--timeout` unless `--no-wait` is set, and cleanly stops an unauthenticated Gate-only `tailscaled` on timeout or `SIGINT`/`SIGTERM` cancellation. In `mode: host`, reports host login state immediately without polling or running `tailscale up`. A missing host socket gives operator and userspace guidance (exit `5`, `tailscale_operator_required`).
  - `logout` is allowed ONLY in `mode: userspace` (explicitly rejected with exit `3` in `mode: host` to prevent severing host SSH).

## 2. `hoopa tailscale` (Declarative Configuration — Safe Offline under Config Lock)

```text
hoopa tailscale show
hoopa tailscale mode set <disabled|host|userspace>
hoopa tailscale coexistence set [--direct-cidrs true|false] [--direct-ts-net true|false]
hoopa tailscale userspace set [--hostname <label>] [--control-url <https-url>]
                              [--auth-key-file <abs-path> | --clear-auth-key-file]
                              [--identity persistent|ephemeral]
                              [--outbound true|false] [--outbound-listen <loopback:port>]
                              [--exit-node <ip-or-host> | --clear-exit-node]
                              [--exit-node-allow-lan true|false] [--accept-routes true|false]
                              [--udp-port <0..65535>]
                              [--control-proxy-direct | --control-proxy-route <route>]
                              [--no-logs-no-support true|false]
                              [--tailscaled-binary <name-or-abs-path>]
                              [--tailscale-binary <name-or-abs-path>]
hoopa tailscale outbound add <name> [flags]
hoopa tailscale outbound update <name> [flags]
hoopa tailscale outbound remove <name>
hoopa tailscale outbound list
hoopa tailscale outbound show <name>
```

- `outbound add|update` flags (for `extra_mihomo_outbounds`):
  `--hostname`, `--control-url`, `--auth-key-file` / `--clear-auth-key-file`, `--ephemeral true|false`, `--accept-routes true|false`, `--exit-node` / `--clear-exit-node`, `--exit-node-allow-lan true|false`, `--magic-dns true|false`, `--dns-domain <suffix>` (repeatable) / `--clear-dns-domains`.
- `outbound remove <name>` (and disabling `userspace.outbound`) refuses removal while referenced by any pool in `pools.yaml` or pinned route in `routes.yaml` (matching `pool remove` referential integrity).
- `--tailscaled-binary` and `--tailscale-binary` set the corresponding `userspace` binary fields. Each accepts a binary name on `PATH` or a clean absolute path to the official executable.
- `tailscale show` reports auth-key file status as `not_configured`, `configured_ok`, or `invalid_or_unreadable` for userspace and each declared native outbound.

## 3. Extensions to Existing Commands

- **`hoopa pool add|update`**:
  - Adds repeatable `--tailscale <name>` (and `--clear-tailscale` on `update`) alongside `--sub` for leaf pools (mutually exclusive with composite `--pool`).
- **`hoopa route add|update`**:
  - Adds repeatable `--tailscale <name>` (and `--clear-tailscale` on `update`) for `type: pinned` routes (mutually exclusive with `--tier`).
- **`hoopa apply`**:
  - `--dry-run` reports `planned_exec_mode: "restart"` in JSON and a restart notice in human output when native Tailscale outbound definitions change. JSON omits the field when that restart condition does not apply.
  - Rejects switching `tailscale.yaml` `mode` away from a provider with active Gate leases (exit `6` `gate_conflict`, prompting `hoopa gate close --all`).
  - Reconciles managed `userspace` `tailscaled` (starting when `outbound.enabled: true`, restarting on launch-flag/`control_proxy` changes and reapplying active Gate mappings) without blocking unrelated routes when Tailscale is unauthenticated.
  - Automatically revokes active Gate `--route` leases whose exposed route was removed, unpublished, or changed listen port (`gate_closed` with `route_unavailable` / `route_port_changed`).
- **`hoopa doctor`**:
  - Adds optional `--tailscale` flag (`hoopa doctor [--tailscale] [--offline] [--timeout ...]`).
  - Bare `hoopa doctor` (without `--tailscale`) remains 100% byte/schema-compatible whenever `tailscale.yaml` is absent or `mode: disabled` with zero coexistence rules, zero `extra_mihomo_outbounds`, and no recorded provider, emitting zero `tailscale` JSON keys regardless of whether `/var/run/tailscale/tailscaled.sock` exists on the host. When configured/active OR when `--tailscale` is explicitly passed, includes the `tailscale` diagnostic section (checking host socket coexistence, ambient proxy conflicts, and uninitialized `extra_mihomo_outbounds` `state-dir`s).
  - When `--offline` is set, skips `netcheck` and live RPCs while still checking local config, coexistence rules, `auth_key_file` permissions, uninitialized `extra_mihomo_outbounds` `state-dir`s, and ambient `HTTP_PROXY`/`NO_PROXY` conflict warnings.
  - JSON includes `tailscale_check` when `tailscale` is present. The check has string `status` (`pass`, `warn`, or `fail`), string `reason`, and nullable string `hint`. Pending cleanup makes the check fail with reason `gate_cleanup_failed` and contributes a Doctor finding (exit `1`).
- **`hoopa status` and `hoopa daemon status`**:
  - With pending cleanup, JSON includes `tailscale.gate_cleanup` with the same check shape as `gate list`. This also applies to `hoopa status --offline`. The optional integer `tailscale.cleanup_failed_gate_leases` counts tracked leases with failed cleanup and is omitted at zero. These commands can report pending cleanup in a successful response.
- **`hoopa events list`**:
  - `--scope-kind` accepts `gate` in addition to `route|subscription|pool|core`.
- **`hoopa policy test <host-or-ip> [--route <name>]`**:
  - Reports `source: "tailscale-coexistence"` with `target: "DIRECT"` when matched by coexistence rules, and reports named Tailscale pools transparently in `rule_mode: rules`.
- **`hoopa daemon stop [--with-core]`**:
  - Tears down all active Gate serve mappings (Fail-Closed) AND stops any Hoopa-managed `mode: userspace` `tailscaled` process before the daemon exits; in `mode: host`, removes only Hoopa-owned serve mappings without touching the system-level `tailscaled`. An unsuccessful teardown returns exit `1` with `gate_cleanup_failed`, including for `gate logout`.
