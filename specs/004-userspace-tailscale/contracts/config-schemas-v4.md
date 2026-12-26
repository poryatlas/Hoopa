# Contract: Configuration, Storage & Redaction (v0.3 Tailscale)

**Feature**: [spec.md](../spec.md) · **Data Model**: [data-model.md](../data-model.md)

## 1. Backward Compatibility Guarantee

- When `config/tailscale.yaml` does not exist (or has `mode: disabled`, both `coexistence` flags `false`, and empty `extra_mihomo_outbounds`):
  - `compiler.Compile` produces byte-identical Mihomo YAML, `RuntimeSnapshot`, `PublicationProvenance`, and `DesiredInputsSHA256` to `v0.2.2` (`hoopa-compiler/v1`).
  - With no recorded Gate provider, `GET /v1/status` and `hoopa doctor --json` omit new Tailscale/Gate keys (`omitempty`), keeping all existing `v1`, `v2`, and `v3` contract regression fixtures green without modification.
- `config/tailscale.yaml` participates in `desiredInputsDigest` when it changes effective Tailscale settings, so changes to coexistence, active userspace configuration, or `extra_mihomo_outbounds` trigger deterministic `apply` updates.

## 2. File & Directory Layout (Honors `--home` > `HOOPA_HOME` > XDG)

| Role Path | Mode | Owner | Purpose |
| --- | --- | --- | --- |
| `<ConfigDir>/tailscale.yaml` | `0600` | Config lock | Declarative Tailscale topology, coexistence, userspace, Gate policy/presets, and optional `extra_mihomo_outbounds` |
| `<StateDir>/gate-state.json` | `0600` | Daemon (`gateMu`) | Persisted Gate provider mode, verified `tailscaled` `ProcessIdentity`, outbound status, and active TTL leases |
| `<StateDir>/tailscale/gate/` | `0700` | Daemon (`gateMu`) | Isolated `tailscaled --statedir` (`tailscaled.state`, TLS cert cache) for `mode: userspace` |
| `<StateDir>/tailscale/egress/<name>/` | `0700` | Core / Mihomo | Isolated writable `state-dir` per `extra_mihomo_outbounds` entry (strictly outside read-only `0500` `mihomo-home`) |
| `<StateDir>/logs/tailscale-gate.log` | `0600` | Daemon (`gateMu`) | Redacted bounded log sink for managed userspace `tailscaled` stderr/stdout |
| `<RuntimeDir>/tailscale-gate.sock` | `0700` dir | Daemon (`gateMu`) | Private Unix socket for managed userspace `tailscaled` (never touches `/var/run/tailscale`) |
| `<TmpDir>/.validate-<rand>/ts-egress-<name>/` | `0700` | Validator | Ephemeral scratch `state-dir` substituted during `mihomo -t` dry-run/pre-apply validation |

## 3. Canonical `config/tailscale.yaml` Schema (`schema_version: v1`)

```yaml
schema_version: v1
mode: userspace                 # disabled | host | userspace

coexistence:
  direct_tailnet_cidrs: false   # default true in mode: host, false otherwise
  direct_ts_net_suffix: false   # default true in mode: host, false otherwise

userspace:
  tailscaled_binary: tailscaled
  tailscale_binary: tailscale
  hostname: hoopa-dev
  control_url: ""               # optional https:// Headscale URL
  auth_key_file: ""             # optional clean absolute 0600 file path
  identity_mode: persistent     # persistent | ephemeral
  outbound:
    enabled: true
    listen: 127.0.0.1:10855
    exit_node: ""
    exit_node_allow_lan_access: false
    accept_routes: true
  network:
    udp_port: 0
    no_logs_no_support: true
    control_proxy:
      mode: direct              # direct | route
      route: ""

gate:
  default_ttl: 2h
  max_ttl: 12h
  expiring_warn_before: 15m
  host_socket: /var/run/tailscale/tailscaled.sock
  presets:
    dev-web:
      target: http://127.0.0.1:3000
      proto: https
      port: 8443
      path: /
      ttl: 2h

extra_mihomo_outbounds: []
```

## 4. Additive Extensions to `pools.yaml`, `routes.yaml`, and `notify.yaml`

- `config/pools.yaml`: Leaf pool MAY specify `tailscale: [default]` or `tailscale: [home-exit]` (optionally combined with `subscriptions`). Composite pools (`pools: [...]`) continue to forbid direct leaf sources.
- `config/routes.yaml`: `type: pinned` route MAY specify `tailscale: [default]` or `tailscale: [home-exit]` (mutually exclusive with `tiers`, optionally combined with `subscriptions`). `type: rule-routed` consumes Tailscale outbounds through named pools in `rule_mode: rules` or host coexistence rules.
- `config/notify.yaml`:
  - `rules[].events` accepts `gate_opened`, `gate_expiring`, `gate_closed`, `gate_expired`, `gate_cleanup_failed` (in addition to existing v0.2/v0.2.2 events and `recovery`).
  - `rules[].gates` (optional `[]string`) filters `scope_kind == "gate"` events by lease name (omitted/empty matches all Gate events when `routes` and `subscriptions` are empty).

## 5. Security, Subscription Isolation & Redaction Contracts

1. **Untrusted Subscription Boundary**: `internal/sub/parse.go` MUST reject `type: tailscale` and any `state-dir`, `-path`, or `-file` keys in remote or imported subscription payloads.
2. **Secret File Verification**: Every `auth_key_file` is verified via `store.OpenAbsoluteFileVerifiedReadOnly` (clean absolute path, regular file, owner == euid, `mode & 0077 == 0`, no symlink, `1..16384` bytes). Unknown fields in `tailscale.yaml` (including any inline `auth_key` / `auth-key`) MUST fail strict YAML decoding.
3. **Global Redaction**: `store.Redact` and `core.logSensitiveValues` MUST redact:
   - Structured keys matching `auth[-_]key` (in addition to existing `credentialKeys`);
   - Token patterns matching `tskey-(?:auth|client|api)-[A-Za-z0-9-]+`;
   - Exact secret bytes loaded from any `auth_key_file` (passed as explicit sensitive strings to log sinks and error redactors).
4. **Compiler Topology Security**:
   - `hoopa-ts-*` proxies may be emitted ONLY from `config/tailscale.yaml`.
   - When `extra_mihomo_outbounds` are present, `BuildMihomoChildEnv` and `RunLaunchHelper` pass an explicit `SAFE_PATHS` scoped strictly to `<StateDir>/tailscale/egress` (or `<TmpDir-stage>/ts-egress` during `ValidateConfigFD`), NEVER inheriting ambient `SAFE_PATHS` and keeping `mihomo-home` strictly `0500` read-only.
   - Compiler-emitted `dns:` (only when an `extra_mihomo_outbounds` entry sets `magic_dns: true`) MUST NOT set `listen`, MUST NOT use `fake-ip`, MUST use `nameserver: [system]`, and MUST restrict `nameserver-policy` strictly to validated `ts://hoopa-ts-<name>` targets.
   - `override.yaml` continues to forbid `dns` and `proxies`.
