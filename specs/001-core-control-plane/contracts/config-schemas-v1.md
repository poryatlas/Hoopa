# Contract: Configuration & Snapshot Schemas (v1)

**Feature**: `001-core-control-plane` | **Contract Version**: `v1` | **Stability**: Regression-tested against `testdata/fixtures/v1/`

All YAML configuration files MUST be parsed with strict structural checks (`go.yaml.in/yaml/v3` AST validation):
- Reject multi-document YAML streams (`---` separating multiple documents).
- Reject duplicate mapping keys at any nesting level.
- Reject YAML merge keys (`<<`).
- Reject unknown fields in Hoopa-owned schemas (`KnownFields(true)`).
- Enforce `0600` file permissions on creation/save and never echo URL userinfo, query tokens, or secrets in validation errors, logs, or API responses.

---

## 1. `config/config.yaml`

### Missing-File vs. Invalid-File Semantics
- **File does not exist (`ENOENT`)**: Hoopa loads built-in `v1` defaults in memory (shown below) without error. The first desired-state mutating command (`route add`, `route default set`, `sub add`, `policy ...`, or `daemon run`) atomically materializes a complete, valid `v1` `config/config.yaml` (`0600`) under `.config.lock` if absent.
- **File exists but is empty (`0` bytes), `{}` (missing required fields), or structurally invalid**: MUST fail immediately with exit `3` (`validation_failed`).

```yaml
schema_version: v1
default_route: ""                # optional; used ONLY when `hoopa env on` omits <route>
daemon:
  listen: 127.0.0.1:17890        # REQUIRED; strict 127.0.0.1 or ::1, port 1..65535
core:
  binary: mihomo                 # binary name (via PATH) or path to official Mihomo
  controller_listen: 127.0.0.1:19090  # REQUIRED; strict 127.0.0.1 or ::1, port 1..65535
  listener_bind: 127.0.0.1       # default listener IP for managed routes (127.0.0.1 or ::1)
  log_level: warning             # silent | error | warning | info | debug
  geodata_dir: ""                # optional read-only fallback lookup path checked after <cache>/geodata
  geodata_sources:
    geoip_url: ""                # optional explicit URL for `hoopa core geodata download`
    geosite_url: ""              # optional explicit URL for `hoopa core geodata download`
    fetch:
      mode: direct               # direct (default) | route
      route: ""                  # required iff mode == "route"
env:
  default_no_proxy:
    - localhost
    - 127.0.0.1
    - "::1"
probe:
  url: http://www.gstatic.com/generate_204  # http(s):// only; embedded userinfo rejected (exit 3); query/fragment redacted in display/API
  timeout_ms: 5000               # 500..30000
  concurrency: 8                 # 1..32 (daemon global cross-daemon upstream cap: 64, request admission cap: 16)
```

### Validation Rules
- `daemon.listen` and `core.controller_listen` MUST parse as `netip.AddrPort` where `Addr()` is strictly `127.0.0.1` or `::1` AND `Port()` is `1..65535` (rejects port `0`, `0.0.0.0`, `::`, `127.0.0.2`, LAN IPs, and hostnames).
- `core.listener_bind` MUST parse strictly as `127.0.0.1` or `::1` in `v0.1`.
- Effective daemon listen port (including any `--listen` CLI override on `daemon run`), `core.controller_listen` port, and all managed route ports MUST have globally unique port numbers (across IPv4 and IPv6).
- Changing `core.controller_listen` while the managed core is running fails hot `apply` with exit `3` (requires `hoopa core restart`, which validates the new address against daemon and active-snapshot ports, derives a new immutable snapshot from the verified active/LKG snapshot replacing ONLY `external-controller` — never silently publishing unapplied route/policy edits — runs `mihomo -t`, stops old core confirming old controller release, starts new core via FD-pinned `_core-launch`, and rolls back to restarting LKG on the old address if verification fails).
- `core.geodata_dir` is a read-only fallback lookup directory checked AFTER `<cache>/geodata`; managed `hoopa core geodata download` writes strictly to `<cache>/geodata` and rejects any out-of-root download target with exit `3`.
- If `core.geodata_sources.fetch.mode == "route"`, `fetch.route` MUST be non-empty.
- `probe.url` MUST be valid `http(s)://` with **no embedded userinfo** (exit `3` if userinfo present); query values and fragments are redacted via `internal/store/redact.go` before echoing `url` in API responses, `--json` output, errors, or logs.

---

## 2. `config/routes.yaml`

```yaml
schema_version: v1
routes:
  - name: domestic
    type: external
    description: Local domestic proxy
    proxy_url: http://127.0.0.1:10802
    no_proxy:
      - .internal.example

  - name: overseas
    type: rule-routed
    description: Daily split-tunnel exit
    listen_host: 127.0.0.1       # optional; defaults to config.core.listener_bind
    listen_port: 10808
    subscriptions:
      - sub-primary
    filter:
      include:
        - ".*"
      exclude:
        - "(?i)expired|traffic"
    empty_policy: block          # block (default) | reject

  - name: overseas-us
    type: pinned
    description: Strict US-pinned exit for AI agents
    listen_host: "::1"           # IPv6 loopback encodes proxy_url as http://[::1]:10809
    listen_port: 10809
    subscriptions:
      - sub-primary
      - sub-backup
    filter:
      nodes:
        - sub-primary::US-01
        - sub-backup::US-02
      include:
        - "^sub-(primary|backup)::US-"
      exclude:
        - "(?i)slow"
    empty_policy: block          # block (default) | reject
```

### Validation Rules & Deterministic Candidate Filtering
- `name`: required, matches `^[a-z0-9][a-z0-9._-]{0,62}$`, globally unique across all three route types AND checked against active + in-flight `apply-tx.candidate_route_names` (FR-002), and not in reserved set `{all, none, default, direct, reject}`.
- `type == "external"`:
  - `proxy_url` required; strictly `scheme://host:port` where scheme is in `{http, https, socks5, socks5h}`, explicit host (IPv6 bracketed via `net.JoinHostPort`), and valid port (`1..65535`).
  - `proxy_url` containing embedded userinfo (`user@` or `user:pass@`), non-empty path (other than empty), query string (`?...`), or fragment (`#...`) MUST be rejected with exit `3` without echoing sensitive values.
  - Managed-only fields (`listen_host`, `listen_port`, `subscriptions`, `filter`, `empty_policy`) MUST be omitted/empty.
- `type in {"rule-routed", "pinned"}`:
  - `proxy_url` MUST be empty.
  - `listen_host` (when provided) MUST parse strictly as `127.0.0.1` or `::1` in `v0.1`.
  - `listen_port` required (`1..65535`); port numbers MUST be globally unique across all managed routes, effective daemon listen port, and `core.controller_listen` (even across IPv4/IPv6). Direct single-step port handoff from one active logical route to a different logical route is rejected during `apply` pre-check (exit `3`).
  - `subscriptions` required (`len >= 1`), and every referenced subscription MUST exist in `config/subscriptions/`.
  - **`filter.nodes` declaration vs. compile semantics**:
    - *Declaration time (`route add`/`update`)*: every entry MUST match `<sub-name>::<raw-name>` AND `<sub-name>` MUST belong to `Route.subscriptions` (exit `3` if namespace is outside `Route.subscriptions`).
    - *Compile time (`apply`/`dry-run`)*: (1) if `filter.nodes` is non-empty, keep currently cached valid nodes matching `filter.nodes` in `filter.nodes` order (a node that disappeared from the cache is absent; if zero remain, `empty_policy` governs `block` vs `reject`), otherwise seed in `Route.subscriptions` declared order preserving each subscription's original node order; (2) apply `filter.include` RE2 regexes against the **namespaced node ID** (`<sub-name>::<raw-name>`) keeping any match; (3) apply `filter.exclude` RE2 regexes against the **namespaced node ID** dropping any match; (4) deduplicate preserving first occurrence.
    - Example: with `subscriptions: [sub-primary, sub-backup]`, `filter.nodes: [sub-backup::US-02, sub-primary::US-01]`, `filter.include: ["US-"]`, `filter.exclude: ["02$"]`, the deterministic output is `[sub-primary::US-01]`.
  - `empty_policy` defaults to `"block"`; only `"block"` or `"reject"` allowed.

---

## 3. `config/subscriptions/<sub-name>.yaml` (`SubscriptionSource`)

```yaml
schema_version: v1
name: sub-primary
source_type: url_file            # file | url_file
source_path: /abs/path/to/sub-primary.url   # absolute path resolved at `sub add` (0600 file)
fetch:
  mode: direct                   # direct (default) | route
  route: ""                      # required iff mode == "route"
```

### Outbound-Type Sanitization, Key Canonicalization, Protocol-Aware Self-Contained Parameters & Namespace Isolation Rules
- `name` MUST match `^[a-z0-9][a-z0-9._-]{0,62}$` and **MUST NOT start with `hoopa-`** (preventing any collision between `<sub-name>::<raw-name>` and Hoopa-generated Mihomo names `hoopa-route::*`, `hoopa-subrule::*`, `hoopa-in::*`).
- `source_path` is resolved to an absolute path via `filepath.Abs` at `sub add` registration time so later `sub update` calls remain independent of working directory.
- When parsing a raw subscription YAML (`proxies: [...]`):
  - **ASCII-only proxy structure-key guard + recursive canonicalization (`_` → `-` + lowercase) & normalized duplicate rejection (matching Mihomo v1.19.9 `ParseProxy` `DefaultKeyReplacer` + `common/structure/structure.go` `EqualFold`)**: BEFORE canonicalization, verify every structure mapping key inside each proxy outbound entry consists strictly of printable ASCII bytes (`0x20..0x7E`) — immediately rejecting any non-ASCII structure key (such as U+017F `ſkip-cert-verify`, where Go's `strings.EqualFold("ſ", "s")` is `true` while `strings.ToLower("ſ")` remains `"ſ"`, as well as other non-ASCII keys like U+212A `private-Key` → exit `3`), while preserving node `name` values, string field values, and leaf HTTP header maps under `headers` / `request-header` / `response-header` (rejecting case-insensitive duplicate header keys). Then recursively normalize all proxy structure mapping keys via `strings.ReplaceAll(strings.ToLower(key), "_", "-")` BEFORE any security validation or rewriting, and **immediately reject ANY normalized duplicate key collision** within the same map (e.g., `dialer-proxy` + `dialer_proxy`, `Dialer_Proxy` + `dialer-proxy`, `skip-cert-verify` + `skip_cert_verify`, `private-key` + `private_key`, or `private-key-path` + `Private_Key_Path` → exit `3`), emitting the canonical lowercase hyphenated keys in compiled `mihomo.yaml`.
  - **Allowed remote proxy outbound types (strict allowlist, matched case-insensitively on input and normalized to lowercase in compiled Mihomo output for Mihomo v1.19.9)**: `http`, `socks5`, `ss`, `ssr`, `vmess`, `vless`, `trojan`, `snell`, `tuic`, `hysteria`, `hysteria2`, `wireguard`, `ssh`, `anytls`, `mieru`.
  - **Forbidden outbound types (ALWAYS rejected)**: `direct`, `reject`, `reject-drop`, `pass`, `compatible`, `dns`, or any unknown/non-proxy outbound type — guaranteeing no arbitrarily named node can silently forward pinned traffic `DIRECT`.
  - **Protocol-aware self-contained outbound parameter rule evaluated on canonical lowercase hyphenated keys (ALWAYS rejected with exit `3`)**:
    - For `type == "ssh"`: reject `private-key` unless its value is an inline PEM block (`-----BEGIN ...-----`).
    - For `type == "wireguard"`: **ACCEPT** valid inline Base64 `private-key` (and `pre-shared-key`) per Mihomo v1.19.9 WireGuard syntax.
    - Across ALL allowed remote-proxy types: reject external filesystem-path fields (`private-key-path`, `ca`, `certificate`, `client-cert`, `client-key`, `tls-cert`, `ech-opts.config-path`, or any `*-path` file parameter) so compiled `RuntimeSnapshot` bundles stay 100% self-contained across `<tmp>` pre-check, live `-d`, and LKG rollback, and subscription inputs can never read arbitrary local host files.
  - Reject reserved pseudo-proxy names (`DIRECT`, `REJECT`, `PASS`, `COMPATIBLE`, case-insensitive) and intra-subscription duplicate node names.
  - Namespace every accepted node deterministically as `<sub-name>::<raw-name>`.
  - **Post-filter `dialer-proxy` chain closure**: during compilation, after route filtering, any candidate specifying canonical lowercase `dialer-proxy` MUST reference another eligible compiled remote-proxy node in the same subscription (rewritten to its namespaced ID) with zero cycles and zero chain to a `direct` or excluded node; invalid/broken `dialer-proxy` chains are rejected pre-activation (exit `3`).
  - If a subscription yields `0` valid remote-proxy nodes, the refresh/import fails: any previously valid payload `<sub-name>.<last_valid_sha256>.raw.yaml` and `<sub-name>.meta.json` (`SubscriptionCacheMeta`) remain preserved with `last_status: "refresh_failed"` alongside `last_valid_at` (FR-006). When `has_valid_cache == false`, `last_valid_at` and `last_valid_sha256` are `null`/omitted.

---

## 4. `config/routing.yaml` (`RoutingPolicy`)

```yaml
schema_version: v1
whitelist:
  - type: ip_cidr                # domain | domain_suffix | domain_keyword | ip_cidr | ip_cidr6 | geoip | geosite
    value: 127.0.0.1/32
  - type: ip_cidr
    value: 10.0.0.0/8
blacklist:
  - type: domain_suffix
    value: blocked.example
  - type: domain
    value: api.example.org
gfwlist:
  enabled: false
  source_url: ""                 # used only on explicit `hoopa policy gfwlist update`
  source_file: ""                # optional offline local domain file
  fetch:
    mode: direct                 # direct (default) | route
    route: ""
```

### Rule Compilation Precedence, GeoData Triggering & Positive-Only GFWList Input Grammar (`v0.1`)
- Supported `whitelist[].type` / `blacklist[].type` mappings:
  - `domain` → `DOMAIN,<value>,<target>`
  - `domain_suffix` → `DOMAIN-SUFFIX,<value>,<target>`
  - `domain_keyword` → `DOMAIN-KEYWORD,<value>,<target>`
  - `ip_cidr` → `IP-CIDR,<value>,<target>,no-resolve`
  - `ip_cidr6` → `IP-CIDR6,<value>,<target>,no-resolve`
  - `geoip` → `GEOIP,<CODE>,<target>,no-resolve` (uppercase ISO/Mihomo country code; requires validated `geoip.metadb`)
  - `geosite` → `GEOSITE,<category>,<target>` (lowercase category token; requires validated `geosite.dat` containing `"cn"` and `<category>`)
- **GFWList `v0.1` positive-domain-list input grammar (`policy gfwlist update`)**:
  - `v0.1` GFWList support compiles a **positive `DOMAIN-SUFFIX` proxy list only**.
  - Accepts UTF-8 plain text OR standard base64-encoded AutoProxy text (auto-decoded when decoded content begins with `[AutoProxy`).
  - Skipped lines (counted and reported in `gfwlist update` summary; do NOT emit `DIRECT` allow-rules): blank lines, comments (`#...`, `!...`), header `[AutoProxy ...]`, exception rules (`@@...` — users needing guaranteed direct override of a subdomain under a proxied parent domain add an explicit `hoopa policy whitelist add` rule, which always takes precedence over GFWList!), regex rules (`/regex/`), and unsupported wildcard-only/invalid/IP lines.
  - Accepted positive domain forms: plain domain (`example.org`), leading-dot domain (`.example.org`), AutoProxy domain anchor (`||example.org` or `||example.org/path` → `example.org`), and URL prefix (`|http://host/...` or `|https://host/...` → `host`). All accepted hosts are lowercased, stripped of leading/trailing dots, validated as syntactically valid DNS labels, deduplicated, and sorted lexicographically into `domains.<sha256>.txt` (`\n` terminated).
  - If parsing yields `0` valid domains, `gfwlist update` fails cleanly and preserves the previous valid cache!
- When `gfwlist.enabled == true`, compilation requires a valid, non-empty content-addressed `<cache>/gfwlist/domains.<sha256>.txt` referenced by `<cache>/gfwlist/meta.json`; missing, corrupted, or empty GFWList cache fails pre-activation with exit `3` (`0` starts, `0` reloads, state untouched).
- Compiled `sub-rules` for each `rule-routed` route emit rules in strict order:
  1. `whitelist` entries → `DIRECT`.
  2. `blacklist` entries → `hoopa-route::<route>` (or `REJECT` when route group is empty under `empty_policy: reject`).
  3. If `gfwlist.enabled == true`: sorted, deduplicated cached GFWList `DOMAIN-SUFFIX` entries → `hoopa-route::<route>` (or `REJECT` when empty under `empty_policy: reject`).
  4. Final catch-all: `MATCH,DIRECT`.
- User-supplied entry ordering within `whitelist` and `blacklist` is preserved; duplicate identical entries are deduplicated deterministically preserving first occurrence.

---

## 5. `config/override.yaml` (Strict Narrowed `v0.1` Allowlist)

Optional user-authored Mihomo runtime tuning file. Merged into Layer 4 **strictly by field-path and type allowlist**.

### Allowed Top-Level Fields & Types (`v0.1`)

| Field Path | Allowed Type / Values |
| --- | --- |
| `log-level` | enum: `silent`, `error`, `warning`, `info`, `debug` — **overrides `config.yaml` `core.log_level` and emits `log-level` exactly once** in canonical Layer 4 position. |
| `ipv6` | bool |
| `unified-delay` | bool |
| `tcp-concurrent` | bool |
| `keep-alive-interval` | int (`1..3600`) |
| `find-process-mode` | enum: `always`, `strict`, `off` |
| `geodata-loader` | enum: `standard`, `memconservative` |
| `global-client-fingerprint` | string (non-empty) |

### Explicitly Forbidden Fields (Always Exit `3`)
Any occurrence of the following keys (or any unknown key outside the allowlist above) MUST fail compilation pre-check with exit `3` (`0` starts, `0` reloads) naming the offending key path:
- Controller & credentials: `external-controller`, `external-controller-tls`, `external-controller-unix`, `external-controller-pipe`, `external-ui`, `external-ui-url`, `secret`, `authentication`
- Mode & state: `mode`, `profile` (including `profile.store-selected`, `profile.store-fake-ip`)
- Global inbound, TUN & DNS: `port`, `socks-port`, `redir-port`, `tproxy-port`, `mixed-port`, `allow-lan`, `bind-address`, `tun`, `dns` (all DNS keys deferred past `v0.1` to avoid hidden UDP listeners, `dns.respect-rules` incompatibilities, and implicit GeoSite/GeoIP downloads)
- Implicit GeoData toggles: `geodata-mode`, `geo-auto-update`, `geo-update-interval`, `geox-url`
- Hoopa-managed topology: `listeners`, `proxies`, `proxy-groups`, `proxy-providers`, `rule-providers`, `rules`, `sub-rules`

---

## 6. Compiled Mihomo YAML & Snapshot Manifest (`state/snapshots/<snapshot-id>/`)

### Compiled Mihomo Output Structure (`mihomo.yaml`)
- Top-level key emission order is fixed by `hoopa-compiler/v1`:
  `mixed-port`, `allow-lan`, `mode`, `log-level` (emitted once after merging `core.log_level` + optional `override.log-level`), `external-controller`, `secret`, `profile`, remaining allowlisted override fields (sorted lexicographically by key), `proxies` (sorted by subscription name, then deterministic node order, with canonical lowercase keys and lowercase normalized `type`), `proxy-groups` (sorted by route name; **omitting `hoopa-route::<route>` whenever `empty_rejected == true`** because Mihomo v1.19.9 rejects empty `select` groups, while `manifest.json` retains `group_name`, `empty_rejected: true`, and `candidates: []` so Control API synthesizes the empty group view), `sub-rules` (sorted by route name), `listeners` (sorted by route name, each setting `type: mixed` and `udp: false`, binding `pinned` `empty_rejected` routes directly to `proxy: REJECT`), `rules: ["MATCH,DIRECT"]` (1-element YAML string sequence).
- **Mandatory semantic listener-target verification (pre-activation, before `mihomo -t`)**: Because Mihomo v1.19.9 `mihomo -t` silently accepts a listener whose `rule:` references a missing `sub-rules` key (falling back to global `MATCH,DIRECT`), Hoopa's semantic pre-validator MUST parse the compiled topology and assert for EVERY managed listener: (a) `rule-routed` listener's `rule` (`hoopa-subrule::<r>`) exists in `sub-rules`, has non-empty rules ending with `MATCH,DIRECT`, and every proxy-targeted rule resolves strictly to existing `proxy-groups["hoopa-route::<r>"]` (when `!empty_rejected`) or explicit `REJECT` (when `empty_rejected`); (b) `pinned` listener's `proxy` resolves strictly to existing `proxy-groups["hoopa-route::<r>"]` (when `!empty_rejected`) or explicit `REJECT` (when `empty_rejected`). Any dangling `sub-rule` or selector reference fails pre-activation with exit `3` (`0` starts, `0` reloads).
- Zero timestamps, zero temporary paths, and zero runtime selection mutations are embedded in `mihomo.yaml`.
- Before invoking `mihomo -t`, Hoopa scans compiled `rules` and `sub-rules` for `GEOIP` (`geoip.metadb`) and `GEOSITE` (`geosite.dat`) dependencies (looking up `<cache>/geodata` first then optional read-only `core.geodata_dir`), runs pure-Go offline format/category validation (MMDB header/tree + GeoSite protobuf `"cn"` sentinel & referenced categories), copies validated bytes (`0400`) into a `0500` read-only `<tmp>` validation `-d` dir, binds validation to the exact consuming executable FD (`binFD` opened read-only via standard `unix.Open(..., O_RDONLY|O_CLOEXEC)` + `fstat(binFD)` ONCE and retained through live `_core-launch` on new-PID start/restart; or the running PID's verified `/proc/<pid>/exe` FD on same-PID hot reload when `Config.core.binary` was upgraded on disk, escalating to controlled restart onto the validated `binFD` if unreadable), opens BOTH `valDirFD` (`O_RDONLY|O_DIRECTORY`) and an ephemeral validation-only `-f` copy `valCfgFD` (`O_RDONLY`, never persisted in `<snapshot-id>/mihomo.yaml`, appending the exact 4-key `geox-url` mapping:
  `geox-url: {geoip: "http://127.0.0.1:0/disabled", mmdb: "http://127.0.0.1:0/disabled", geosite: "http://127.0.0.1:0/disabled", asn: "http://127.0.0.1:0/disabled"}`) via root-confined `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`, invokes `hoopa _core-launch --validate` with unified child FD layout `ExtraFiles = [3=valDirFD, 4=valCfgFD, 5=binFD]` (calling `runtime.LockOSThread()` FIRST and remaining locked to that OS thread through `SYS_EXECVEAT`/exit before setting `unix.Umask(0077)`, `unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`, dropping/forbidding `CAP_DAC_OVERRIDE` via `unix.Capget`/`Capset` [`Pid: 0`] and verifying `PR_GET_NO_NEW_PRIVS == 1` & `CAP_DAC_OVERRIDE == 0` [failing closed exit `3` if still effective/permitted!] so `0500` `-d` is kernel-enforced read-only on the exact exec thread even under UID `0` or file capabilities, setting `FD_CLOEXEC` on FD `5` at helper entry, keeping `FD_CLOEXEC == 0` ONLY on FDs `0/1/2` [stdio] and `3/4` [`valDirFD`/`valCfgFD`], calling `SYS_EXECVEAT(5, ["mihomo", "-t", "-d", "/proc/self/fd/3", "-f", "/proc/self/fd/4"], BuildMihomoChildEnv("/proc/self/fd/3"))` keeping ONLY `PATH`, `TZ`, `LANG`/`LC_ALL`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, and `HOME=/proc/self/fd/3` while stripping ALL `CLASH_*`, `MIHOMO_*`, `SAFE_PATHS`, and ambient proxy env vars, and reporting any `SYS_EXECVEAT`/capability failure in `--validate` mode via `stderr` [FD `2`] and a non-zero exit code), and asserts exit `0`, zero `"remove and download"` output, and unchanged staged SHA-256 bytes (`0` starts, `0` reloads, `0` network access).
  - **Dry-run (`apply --dry-run` / `POST /v1/apply {"dry_run":true}`)**: executes strictly inside `<tmp>` (`0` bytes written under `state/`). When `state/core.secret` does not yet exist (cold home), dry-run uses fixed deterministic constant `"hoopa-dryrun-ephemeral-secret"` (`"ephemeral_secret": true` in response) so repeated cold dry-runs stay 100% byte-identical; the first live `apply` generates a real persistent random `core.secret` and computes its own live `snapshot_id`.
  - **Live `apply`**: pins exact validated GeoData bytes into `<state>/geodata-blobs/<sha256>` (`0600`) recorded in `geodata_digests` so LKG rollback survives `<cache>` deletion. Comparing candidate `geodata_digests` against the running PID's `CoreRuntimeState.loaded_geodata_digests`: **`noop`, `metadata_only`, AND YAML-only hot reload ALL require `CoreRuntimeState.loaded_geodata_digests` to be known (present) AND equal to `candidate.geodata_digests`**; any difference or absent/unknown value (even on an already-`healthy` core with identical `snapshot_id`!) triggers a controlled core restart (`starts: 1, reloads: 0`) pinning verified GeoData and recording known `loaded_geodata_digests` in `core.json` (avoiding Mihomo v1.19.9 stale GeoSite matcher caches).

### Canonical Digest Serialization & Verifiable Test Vector (`manifest.json` — `RuntimeSnapshot`)

Digest inputs are strictly separated by representation:
- `mihomo_config_sha256 = sha256(compiled_mihomo_yaml_bytes)` — SHA-256 of the **raw compiled `mihomo.yaml` UTF-8 bytes** (NOT JSON).
- Canonical JSON serialization (`canonicalJSON`, used for `runtime_input_sha256` and `snapshot_id` ONLY) uses compact UTF-8 JSON (`encoding/json` with `SetEscapeHTML(false)`, **no trailing newline**, Go struct fields emitted in fixed declaration order shown below, maps sorted by UTF-8 key order, empty slices as `[]`, empty maps as `{}`, and `omitempty` on `routes[].subrule_name`):
  - `runtime_input_sha256 = sha256("hoopa-runtime-input/v1\n" + mihomo_config_sha256 + "\n" + canonicalJSON(geodata_digests))` (64 lowercase hex chars).
  - `snapshot_id = sha256(canonicalJSON(manifest_without_snapshot_id))[:16]` (16 lowercase hex chars, struct field order: `schema_version`, `compiler_version`, `mihomo_config_sha256`, `runtime_input_sha256`, `controller_listen`, `subscription_digests`, `geodata_digests`, `routes`).

Exact recomputable canonical-JSON test vector (taking fixed synthetic raw-YAML digest input `mihomo_config_sha256 = "2917f7a6db181ec39b344aac232963f7bb443d37e78a7b08f7b7c43e43a42e52"` and `geodata_digests = {}` → `runtime_input_sha256 = "0209fb4d341730cd8e98c4c1eb87000474209fa403cee871623516a6cd4a9d96"` → `snapshot_id = "baf4e553bf6a0031"`; deterministic raw-YAML byte reproducibility of `mihomo_config_sha256` is verified independently on compiled fixture YAML in `T019`):

```json
{
  "schema_version": "v1",
  "compiler_version": "hoopa-compiler/v1",
  "snapshot_id": "baf4e553bf6a0031",
  "mihomo_config_sha256": "2917f7a6db181ec39b344aac232963f7bb443d37e78a7b08f7b7c43e43a42e52",
  "runtime_input_sha256": "0209fb4d341730cd8e98c4c1eb87000474209fa403cee871623516a6cd4a9d96",
  "controller_listen": "127.0.0.1:19090",
  "subscription_digests": {
    "sub-primary": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
  },
  "geodata_digests": {},
  "routes": [
    {
      "name": "overseas",
      "type": "rule-routed",
      "listen_host": "127.0.0.1",
      "listen_port": 10808,
      "proxy_url": "http://127.0.0.1:10808",
      "no_proxy": ["localhost", "127.0.0.1", "::1"],
      "group_name": "hoopa-route::overseas",
      "listener_name": "hoopa-in::overseas",
      "subrule_name": "hoopa-subrule::overseas",
      "empty_policy": "block",
      "empty_rejected": false,
      "candidates": [
        "sub-primary::HK-01",
        "sub-primary::JP-01"
      ]
    },
    {
      "name": "overseas-us",
      "type": "pinned",
      "listen_host": "::1",
      "listen_port": 10809,
      "proxy_url": "http://[::1]:10809",
      "no_proxy": ["localhost", "127.0.0.1", "::1"],
      "group_name": "hoopa-route::overseas-us",
      "listener_name": "hoopa-in::overseas-us",
      "empty_policy": "block",
      "empty_rejected": false,
      "candidates": [
        "sub-primary::US-01"
      ]
    }
  ]
}
```
