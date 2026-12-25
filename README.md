<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Hoopa Logo">
</p>

<h1 align="center">Hoopa</h1>

<p align="center">
  <strong>An open-source, SSH-native, multi-route proxy control plane for developers.</strong>
</p>

<p align="center">
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="docs/PRD.md">Product Requirements (PRD)</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="LICENSE">MIT License</a>
</p>

---

> **Project status** — This branch includes the Linux `v0.2.2` multi-target routing, named outbound pools, controlled rule-sets, and bidirectional traffic guardrail enhancements on top of `v0.2.1`, plus unreleased `v0.3` extensible launch profiles and layered `doctor` diagnostics. A single Go binary provides the standalone CLI, user daemon, and authenticated loopback Control API. In addition to managing routes and pools, you can track usage, estimate subscription quotas, check health, diagnose routing layers, and receive alerts.

## Why Hoopa?

Desktop GUI proxy clients such as Clash Verge Rev excel at single-user desktop workflows, while ad-hoc single-port CLI scripts break down once you run multiple terminals, containers, background tasks, or concurrent coding workflows on a headless Linux SSH workstation.

Hoopa bridges that gap by combining:

- **Official unmodified data planes** — no custom core forks or binary lock-in; orchestrates official Mihomo (upgraded independently), existing external proxies, and (planned) non-root userspace `tailscaled`.
- **First-class logical routes** — unify existing external proxies (e.g., a local or corporate HTTP proxy) and multiple Mihomo subscriptions/listeners under one route table so concurrent sessions can use different exits without interfering with one another.
- **Fail-Closed safety** — layered config compilation with pre-apply validation and runtime rollback; pinned routes fail explicitly instead of silently falling back to `DIRECT` or another region.
- **Terminal-first & tool-agnostic ergonomics** — instant per-terminal session proxy toggling (`on` / `switch` / `off` with exact state restoration), copy-ready snippets for shells, Node, Docker, dotenv/IDEs, and reusable `exec` wrappers, plus user-configurable `env.profiles` with zero vendor lock-in.

## Build and test on Linux

Install Go 1.24 or later. Managed routes use the official unmodified Mihomo binary.
External routes and Tier 1 tests can run without Mihomo.

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

The CLI reports `0.2.2`. The configuration schema, compiler, and Control API remain at `v1`.

The [v0.1 quickstart](specs/001-core-control-plane/quickstart.md) covers core setup and testing. The [v0.2 quickstart](specs/002-metering-health-alerts/quickstart.md) covers metering and alerts. Use the [v0.3 M1 validation guide](specs/003-nvim-agents-diagnostics/quickstart.md) for diagnostics test commands and evidence checks.

Tier 1 requires `/bin/bash` and `/bin/zsh` for native shell tests. It also tests `fish` and PowerShell (`pwsh`) when available on `PATH`. The race detector needs CGO and a C compiler. The evidence checker uses Python 3.

| Tier | Verification scope |
| --- | --- |
| **1 — Offline unit and contract tests** | Requires no Mihomo binary. Validate the Go test results with `scripts/check-test-evidence.py --mode tier1`. |
| **2 — Local integration tests** | Uses an isolated setup with official, unmodified `/bin/mihomo` (`v1.19.9+`) and local fixtures. Validate the combined Tier 1 and Tier 2 results with `scripts/check-test-evidence.py --mode full`. |
| **3 — Live external verification** | Opt-in manual verification outside offline CI using real clients, external services, real subscription URLs, or live DingTalk or Feishu webhooks. This repository currently has no automated Go test target wired to `HOOPA_LIVE_TESTS=1`. [`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) explicitly reports Tier 3 as unexecuted. |

## Route and session management

Put `hoopa` on your PATH. For an existing HTTP proxy on port 28080, configure an external route and use it from Bash.

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa env resolve domestic --json
hoopa env show domestic --target node
eval "$(hoopa env init bash)"
hoopa-env on domestic
hoopa-env status
hoopa-env off
hoopa run domestic -- /bin/true
```

Use `hoopa-env switch <route>` to switch an active shell after registering another route.

In PowerShell, reload the shell integration after upgrading. Use `hoopa -- run` in scripts that pass options such as `-v` to a child. The first `--` ends PowerShell parameter binding. If PowerShell captures a child option with the older `hoopa run domestic '--' …` syntax, the wrapper rejects the command to avoid dropping the option.

```powershell
Invoke-Expression ((hoopa env init pwsh) -join [Environment]::NewLine)
hoopa -- run domestic -- /bin/true
```

Register a local subscription with `hoopa sub add primary --file ./primary.yaml`,
or use `--url-file` with a private `0600` file containing the URL. Built-in Mihomo
non-remote pseudo-nodes (`direct`, `reject`, `reject-drop`, `pass`, `compatible`)
are safely skipped during import (while unknown proxy types remain rejected), and
supported inline `rules:` entries are sanitized for optional route-level reuse.
`hoopa sub update --all` refreshes the cache without reloading Mihomo. Remote
refreshes connect directly by default and accept `--route <name>` to use a specific
proxy route. Manage persistent local rules separately with commands such as
`hoopa policy whitelist add ...`, `hoopa policy reject add --type domain_suffix telemetry.example`,
and `hoopa policy blacklist add --type domain_suffix example.org`, update GFWList with
`hoopa policy gfwlist update [--file | --url | --url-file]` (including conservative
domain-level `@@` direct exceptions), and optionally configure scheduled GFWList
refreshes with `hoopa policy gfwlist refresh`. For third-party open-source rule-sets,
use `hoopa policy ruleset <add|update|remove|list|show|refresh>`: Hoopa fetches text/YAML
(`domain`/`ipcidr`/`classical`) rule-sets via an explicit `--direct` or `--route <name>`
policy, sanitizes and caches them by SHA256, and inlines them into `sub-rules` for
zero-drop hot reload; `.mrs` binary rule-sets are validated and pinned locally under the
read-only `mihomo-home/rulesets/` directory via local `type: file` `rule-providers`
(Hoopa never passes uncontrolled remote HTTP `rule-providers` to Mihomo). Test any
host or IP offline against the compiled rule stack with
`hoopa policy test <host-or-ip> [--route <name>] [--json]`.

Define portless named outbound pools in `config/pools.yaml` with
`hoopa pool <add|update|remove|list|show>` — either leaf pools (`--sub` + filters +
`--strategy select|url-test|fallback`) or bounded acyclic composite pools (`--pool`, up
to 3 levels, e.g., cross-subscription `fallback` across `url-test` pools or a top-level
`select` across regional pools). Pool names share a collision-free namespace with routes.
For a managed route, use `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US`
(or repeatable `--tier` flags on `pinned` routes for isolated cross-subscription failover
tiers without sharing selectors with pools). Managed routes support optional failover strategies
via `--strategy select|url-test|fallback` (with `--strategy-url`, `--strategy-interval`,
`--strategy-tolerance`, `--strategy-timeout`, and `--strategy-lazy`), and `rule-routed`
routes support `--rule-mode custom|hybrid|subscription|rules` (with `--rule-source <sub-name>`
or `--default-target <DIRECT|REJECT|PROXY|pool>`). In `rule_mode: rules`, global ordered
rules managed via `hoopa policy rule <add|remove|list|move>` can dispatch traffic from a
single port to `DIRECT`, `REJECT`, `PROXY`, or named pools (and omit route `subscriptions`
for pure dispatchers), while strictly forbidding rules from targeting isolated `pinned`
routes. Run `hoopa apply --dry-run` to preview changes. Start `hoopa daemon run` (or render
a `systemd --user` unit with `hoopa service render systemd`), then run `hoopa apply` to
publish. Use `hoopa daemon status`, `hoopa status`, or `hoopa status --offline` to inspect
state and `hoopa rollback` to restore the last known good snapshot. `hoopa daemon stop`
stops the control daemon and leaves Mihomo running; pass `--with-core` to stop Mihomo first.

Use `hoopa groups` to see live selections, strategies, and recursively resolved leaf nodes
with cached delays (e.g., `auto -> primary::US-01 (42ms)`) across both routes and named pools.
`hoopa nodes <route-or-pool>`, `hoopa select <route-or-pool> <idx|auto>`, `hoopa best <route-or-pool>`
(with `--dry-run`, failing closed when zero nodes are reachable), `hoopa pick <route-or-pool> --delay`,
and cancelable `hoopa delay <route-or-pool> <idx>` operate seamlessly on both routes and pools.
Use `hoopa conns list [--route <name>] [--pool <name>]` to inspect active connections and
their attributed pool, and `hoopa conns close-all --route overseas-us` to close connections.
`hoopa watch --route overseas-us --json` streams versioned snapshots as NDJSON.

Use `hoopa core start`, `hoopa core status`, `hoopa core restart`, and
`hoopa core stop` to manage Mihomo through the daemon. Start uses the retained
last known good snapshot when available.
`hoopa core logs --lines 100 [--level debug|info|warning|error] [--match <substr>] [--follow]`
streams filtered redacted logs, and `--direct-errors [--top N]` aggregates recent `DIRECT`
dial timeouts/resets/EOFs (also surfaced in `hoopa doctor`) to help uncover unproxied domains.
`hoopa core geodata check` works with the daemon offline. Configure the source
URLs in `core.geodata_sources` before running `hoopa core geodata download`
or enabling opt-in scheduled refreshes with `hoopa core geodata refresh`.

## Extensible launch profiles and layered diagnostics

Save one command per logical route. Hoopa resolves the current endpoint on each launch, even after a port change or rollback. Only the child receives the new proxy environment.

```sh
hoopa run domestic --target generic -- /bin/true
hoopa run domestic --target node -- node -e "console.log(process.env.HTTPS_PROXY)"
hoopa env show domestic --target exec --json
hoopa env show domestic --target node --launch --json
hoopa doctor
hoopa doctor --route domestic --target node --offline --json
```

Built-in launch profiles are `generic` (default, standard 8 proxy variables) and `node` (adds `NODE_USE_ENV_PROXY=1` and `GLOBAL_AGENT_*`). For static snippet exports (`hoopa env show`), built-in targets also include `bash`, `zsh`, `fish`, `pwsh`, `docker`, `dotenv`, `ide`, and `exec` (a reusable JSON `{"command","args"}` launcher template where callers replace `<command>` with their executable and arguments).

To support custom tools without hardcoding vendor names into Hoopa, define reusable profiles under `env.profiles` in `config.yaml`:

```yaml
env:
  default_no_proxy:
    - localhost
    - 127.0.0.1
    - "::1"
  profiles:
    my-cli:
      extends: node          # optional: generic (default) or node
      resident_warning: true # optional: remind users about resident daemon reuse
      extra_env:
        MY_CLI_PROXY: "{{proxy_url}}"
        MY_CLI_NO_PROXY: "{{no_proxy}}"
        MY_CLI_ROUTE: "{{route}}"
```

An explicit `--home` or `HOOPA_HOME` is captured at launch export. Under XDG, replay with the same XDG directories and no home override. Ordinary static environment snippets capture point-in-time settings. Start a fresh client session when a tool may reuse a resident background process.

Bare `doctor` checks route eligibility, local listener reachability, and subscription health without sending an external probe. It uses the live daemon when available. `--offline` reads local evidence with no network access or writes. Historical signals carry their observation time. A successful listener check alone leaves **client path unknown**.

| Explicit action on one `--route` | What the result means |
| --- | --- |
| `--probe <echo-url>` | One GET through the route reports that request's exit IP and optional region. Supply your own HTTPS service or a loopback HTTP fixture. |
| `--observe <host:port> -- <command> [args...]` | A live managed route can verify one TCP connection from the foreground child. Short requests and missing evidence may stay unknown. |
| `--self-check -- <adapter> [args...]` | A trusted adapter can run **twice**. The second run uses a reserved, closed proxy port. A fresh reply indicates bypass risk. This can incur upstream costs or send a request outside the intended route. |

Use only a repeatable, noninteractive [adapter implementing the challenge protocol](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter). The default total timeout is 10 seconds (`--timeout 1s` to `60s`). Ctrl+C cancels diagnosis with exit 130. For JSON, read both the [exit code](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits) and the report. A completed report may have `ok:true` with exit 1 for a finding or 6 for an unavailable named route.

## v0.2 metering, health, and alerts

If you already use `v0.1`, start the new daemon with your existing configuration. It records usage and events locally by default. These commands show this week's usage by route, quota estimates, health, and recent events without triggering a subscription refresh.

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

Inspect an alert with `hoopa events show <event-id> --json`. Its `diagnostic_command` still narrows the investigation. On this branch you can also run the existing `doctor_command` (`hoopa doctor`) in the same home.

### CLI

The [v0.2 CLI contract](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md) defines these commands.

```text
hoopa usage [summary | by-route | by-pool | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--tz utc|local] [--top <n>]
  [--trend hourly|daily] [--raw-bytes] [--export-csv] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--pool <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa breaker [list [--offline] | reset <target>] [--json]
hoopa events [list | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

Usage windows follow UTC calendar days, Monday-start weeks, and calendar months by default; `--tz local` aggregates local calendar boundaries using hourly buckets (configurable up to `93` days via `metering.retention_hourly_days`, transparently noting UTC daily fallback outside hourly retention). `--compare` compares the two most recently completed periods of the selected kind. Custom ranges via `--from` and `--to` are outside the v0.2 CLI contract.

With `--offline`, usage, quota, health status, and event queries read the published `state/telemetry-ro.db` snapshot with zero reader filesystem writes. `health check`, `notify channels`, and `notify test` require a running daemon.

### Defaults and outbound requests

- **Scheduled external monitoring and traffic guardrails are opt-in.** An unchanged `v0.1` home starts local metering and event recording with zero unsolicited external network requests. Scheduled subscription refresh, outage detection, GFWList refresh, GeoData refresh, rule-set refresh, and bidirectional traffic guardrails all default to disabled (`health.refresh.enabled: false`, `health.outage.enabled: false`, `gfwlist.refresh.enabled: false`, `core.geodata_sources.refresh.enabled: false`, rule-set `refresh.enabled: false`, `auto_apply: false`, and `metering.guardrails.enabled: false` with default `action: alert`). Opt-in Fail-Closed circuit breaking (`action: reject`) rejects only the tripped pool/proxy target on multi-target routes (preserving `DIRECT`) or the tripped `pinned` route plus active connection close, records a top domain/process evidence snapshot, never falls back to `DIRECT`, and supports TTL expiry or manual `hoopa breaker reset <target>`.
- **Outage checks require at least two independent probe targets.** Both scheduled checks and manual `health check --outage` rounds require direct HTTP `200` or `204` responses from at least two independent targets before probing route candidates. Direct checks follow zero redirects. With `health.outage.allow_loopback_targets: false` (the default), Hoopa rejects loopback targets and rejects loopback or unspecified peer IPs at dial time. Loopback targets can be enabled explicitly for local fixtures.
- **External webhook channels are opt-in.** The `0600` file `config/notify.yaml` stores only references for webhook URLs, signing secrets, and headers. Use `url_file`, `secret_file`, and `headers_file` as applicable to point to separate, owner-only `0600` files. Both alert deliveries and test sends follow zero redirects and redact secrets from stdout, stderr, logs, and event history. See the [configuration schema](specs/002-metering-health-alerts/contracts/config-schemas-v2.md).

### What the reports measure

- **Usage** totals come from cumulative Mihomo byte counters and separate proxied, `DIRECT`, and unattributed traffic. `by-route` keeps inbound entry-route attribution while `by-pool` attributes outbound strategy groups (`hoopa-pool::*` / `hoopa-route::*` / `DIRECT`). Terminal output defaults to human-readable units (`KiB`/`MiB`/`GiB`) with `UP / DOWN / TOTAL / CONNS` (`observed_conns` sampled from observed connections; pass `--raw-bytes` for exact integers, while `--json` preserves the `v1` raw-byte contract). External routes report `unknown` with reason `external_route`. Core replacement and daemon downtime are recorded as explicit gaps such as `core_replaced_tail` and `daemon_downtime`. A window that overlaps only part of a gap reports its measured subtotal and incomplete coverage, with zero prorating at UTC midnight or other window boundaries.
- **Quota** estimates keep provider-reported usage separate from `raw_local_delta_bytes`. Unknown sharing status (the default) and explicit `hoopa sub add --shared true` both yield `local_delta_is_lower_bound: true`. Use `--shared false` to declare single-device use. When provider `Subscription-Userinfo` is unavailable, optional local monthly budgets under `metering.guardrails.local_monthly_budgets` can provide warning/critical alerts.
- **Health** reports plan quota, subscription refresh health, and live node availability independently across subscriptions, routes, and named pools (`pool_outage`). Without qualifying probe evidence, node availability is `unknown` with reason `no_probe_evidence`. A failed refresh preserves the last valid cached subscription.

## Architecture

```text
  [Upstream Sources]     Multiple Mihomo Subscriptions  +  External Proxies  +  (Planned) Tailscale
          │
          ▼
  [Policy Compiler]      Local Whitelist/Reject/Blacklist + GFWList + Controlled Rule-Sets
                         Named Pool DAG + Multi-Target & Pinned Rules (mihomo -t · Fail-Closed · Rollback)
          │
          ▼
  [Data Plane]           Official Unmodified Mihomo (Rule & Pinned Listeners)
                         + External Proxy Passthrough
                         + (Planned) Official Userspace tailscaled (On-Demand Gate)
          │
          ▼
  [Hoopa Control Plane]  Single Go Binary: CLI · User Daemon · Local Control API
                         SQLite Metering · Health Checks · Diagnostics · Alerts
          │
          ▼
  [Clients]              Shell env · Extensible Launch Profiles · JSON / NDJSON · Optional UIs
```

## Planned releases

| Release | Focus |
| --- | --- |
| **[v0.3](docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale)** | Generic launch profiles & `env.profiles`, layered `doctor`, and non-root userspace Tailscale egress + TTL-bounded Tailnet Gate via official `tailscaled`. |
| **[v1.0](docs/ROADMAP.md#v10--cross-platform-support--smooth-migration)** | macOS & Windows parity, optional transfer-threshold alerts, and smooth import/migration from existing Mihomo setups. |
| **[Future](docs/ROADMAP.md#future--optional-pluggable-frontends)** | Optional thin frontends reusing the same Control API: `hoopa-ring.nvim`, standalone Go TUI, and lightweight Web console. |

See [docs/ROADMAP.md](docs/ROADMAP.md) for detailed deliverables and release exit criteria.

## Non-Goals

- Forking or patching the Mihomo or Tailscale data-plane binaries.
- Building a heavyweight desktop GUI (Electron / Tauri).
- Hardcoding personal/vendor tool integrations, implementing AI provider APIs, or owning application credentials.
- Silently falling back to `DIRECT` or another route when a pinned exit fails.

## Documentation & Contributing

- [Product Requirements Document (English)](docs/PRD.md) · [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md)
- [Product Roadmap (English)](docs/ROADMAP.md) · [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md)
- [Contributing & Development Guidelines (English)](CONTRIBUTING.md) · [贡献与开发规范（简体中文）](CONTRIBUTING.zh-CN.md)
- [Security Policy](SECURITY.md) · [AI Agent Repository Guidelines](AGENTS.md)
- [简体中文 README](README.zh-CN.md)

Before committing locally, enable the repository's Git guardrail hooks:

```sh
git config core.hooksPath .githooks
```

## License

Released under the [MIT License](LICENSE).
