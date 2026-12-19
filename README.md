<p align="center">
  <img src="assets/icon.svg" width="72" height="72" alt="Hoopa Logo">
</p>

<h1 align="center">Hoopa</h1>

<p align="center">
  <strong>An SSH-native, multi-route proxy control plane built for developers and multi-agent workflows.</strong>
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

> **Project status** — Hoopa implements the Linux `v0.2` feature set. A single Go binary provides the CLI, user daemon, and authenticated loopback Control API. In addition to managing routes, you can now track usage, estimate subscription quotas, check health, and receive alerts.

## Why Hoopa?

Desktop GUI proxy clients such as Clash Verge Rev excel at single-user desktop workflows, while ad-hoc single-port CLI wrappers struggle once you run multiple terminals and AI coding agents (Cursor CLI, T3 Code, Pi, Codex, Claude Code, etc.) on a headless Linux SSH workstation.

Hoopa bridges that gap by combining:

- **Unmodified official Mihomo core** — no custom core forks or binary lock-in; upgrade Mihomo independently.
- **First-class logical routes** — unify existing external proxies (e.g., a local/domestic HTTP proxy) and multiple Mihomo subscriptions/listeners under one route table so concurrent sessions can use different exits without interfering with one another.
- **Fail-Closed safety** — layered config compilation with pre-apply validation and runtime rollback; pinned routes fail explicitly instead of silently falling back to `DIRECT` or another region.
- **Terminal-first ergonomics** — instant per-terminal session proxy toggling (`on` / `switch` / `off` with state restoration) and copy-ready environment snippets for shells, Node/Cursor, Pi, Docker, IDEs, and T3 Local ACP.

## Build and test on Linux

Install Go 1.24 or later. Managed routes use the official unmodified Mihomo binary.
External routes and Tier 1 tests can run without Mihomo.

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

The CLI reports `0.2.0`. The configuration schema, compiler, and Control API remain at `v1`.

The [v0.1 quickstart](specs/001-core-control-plane/quickstart.md) covers core setup and testing. The [v0.2 quickstart](specs/002-metering-health-alerts/quickstart.md) gives the exact test commands, evidence checks, and end-to-end scenarios.

Tier 1 requires `/bin/bash` and `/bin/zsh` for native shell tests. It also tests `fish` and PowerShell (`pwsh`) when available on `PATH`. The race detector needs CGO and a C compiler. The evidence checker uses Python 3.

| Tier | Verification scope |
| --- | --- |
| **1 — Offline unit and contract tests** | Requires no Mihomo binary. Validate the Go test results with `scripts/check-test-evidence.py --mode tier1`. |
| **2 — Local integration tests** | Uses an isolated setup with official, unmodified `/bin/mihomo` (`v1.19.9+`) and local fixtures. Validate the combined Tier 1 and Tier 2 results with `scripts/check-test-evidence.py --mode full`. |
| **3 — Live external verification** | Opt-in manual verification outside offline CI using the external network, real subscription URLs, or real DingTalk or Feishu webhooks. This repository currently has no automated Go test target wired to `HOOPA_LIVE_TESTS=1`. [`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) explicitly reports Tier 3 as unexecuted. |

## Route and session management

Put `hoopa` on your PATH. For an existing HTTP proxy on port 28080, configure an external route and use it from Bash.

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa env resolve domestic --json
hoopa env show domestic --target cursor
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
or use `--url-file` with a private `0600` file containing the URL. `hoopa sub update --all`
refreshes the cache without reloading Mihomo. Remote refreshes connect directly by
default and accept `--route <name>` to use a specific proxy route. Manage persistent
local rules separately with commands such as
`hoopa policy blacklist add --type domain_suffix example.org`.

For a managed route, use `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US`.
Run `hoopa apply --dry-run` to preview changes. Start `hoopa daemon run` in a separate
terminal, then run `hoopa apply` to publish. Use `hoopa daemon status`, `hoopa status`,
or `hoopa status --offline` to inspect state and `hoopa rollback` to restore the
last known good snapshot. `hoopa daemon stop` stops the control daemon and leaves Mihomo running.

Use `hoopa groups` to see live selections, `hoopa nodes overseas-us` to list indexed
candidates, and `hoopa select overseas-us 2` to select the second candidate.
`hoopa pick overseas-us --delay` checks the displayed nodes before prompting
for a selection. Use `hoopa delay overseas-us 2` to probe one node, or press
Ctrl-C to stop waiting and cancel queued probes. Use `hoopa conns list` to
inspect connections and `hoopa conns close-all --route overseas-us` to close
the connections on that route. `hoopa watch --route overseas-us --json` streams
versioned snapshots as NDJSON.

Use `hoopa core start`, `hoopa core status`, `hoopa core restart`, and
`hoopa core stop` to manage Mihomo through the daemon. Start uses the retained
last known good snapshot when available.
`hoopa core logs --lines 100 --follow` streams recent and new redacted logs.
`hoopa core geodata check` works with the daemon offline. Configure the source
URLs in `core.geodata_sources` before running `hoopa core geodata download`
to refresh the cache for a future apply.

## v0.2 metering, health, and alerts

If you already use `v0.1`, start the new daemon with your existing configuration. It records usage and events locally by default. These commands show this week's usage by route, quota estimates, health, and recent events without triggering a subscription refresh.

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

Inspect an alert with `hoopa events show <event-id> --json`. Use its `diagnostic_command` to investigate in v0.2. The `doctor_command` field points to the planned v0.3 command.

### CLI

The [v0.2 CLI contract](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md) defines these commands.

```text
hoopa usage [summary | by-route | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa events [list | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

Usage windows follow UTC calendar days, Monday-start weeks, and calendar months. `--compare` compares the two most recently completed periods of the selected kind. Custom ranges via `--from` and `--to` are outside the v0.2 CLI contract.

With `--offline`, usage, quota, health status, and event queries read the published `state/telemetry-ro.db` snapshot with zero reader filesystem writes. `health check`, `notify channels`, and `notify test` require a running daemon.

### Defaults and outbound requests

- **Scheduled external monitoring is opt-in.** An unchanged `v0.1` home starts local metering and event recording with zero unsolicited external network requests. Scheduled subscription refresh and outage detection default to `health.refresh.enabled: false` and `health.outage.enabled: false`.
- **Outage checks require at least two independent probe targets.** Both scheduled checks and manual `health check --outage` rounds require direct HTTP `200` or `204` responses from at least two independent targets before probing route candidates. Direct checks follow zero redirects. With `health.outage.allow_loopback_targets: false` (the default), Hoopa rejects loopback targets and rejects loopback or unspecified peer IPs at dial time. Loopback targets can be enabled explicitly for local fixtures.
- **External webhook channels are opt-in.** The `0600` file `config/notify.yaml` stores only references for webhook URLs, signing secrets, and headers. Use `url_file`, `secret_file`, and `headers_file` as applicable to point to separate, owner-only `0600` files. Both alert deliveries and test sends follow zero redirects and redact secrets from stdout, stderr, logs, and event history. See the [configuration schema](specs/002-metering-health-alerts/contracts/config-schemas-v2.md).

### What the reports measure

- **Usage** totals come from cumulative Mihomo byte counters and separate proxied, `DIRECT`, and unattributed traffic. External routes report `unknown` with reason `external_route`. Core replacement and daemon downtime are recorded as explicit gaps such as `core_replaced_tail` and `daemon_downtime`. A window that overlaps only part of a gap reports its measured subtotal and incomplete coverage, with zero prorating at UTC midnight or other window boundaries.
- **Quota** estimates keep provider-reported usage separate from `raw_local_delta_bytes`. Unknown sharing status (the default) and explicit `hoopa sub add --shared true` both yield `local_delta_is_lower_bound: true`. Use `--shared false` to declare single-device use.
- **Health** reports plan quota, subscription refresh health, and live node availability independently. Without qualifying probe evidence, node availability is `unknown` with reason `no_probe_evidence`. A failed refresh preserves the last valid cached subscription.

## Architecture

```text
  [Upstream Sources]     Multiple Mihomo Subscriptions  +  External Local Proxies
          │
          ▼
  [Policy Compiler]      Local Whitelist/Blacklist + GFWList + Route Rules
                         (mihomo -t validation · Fail-Closed · Atomic Rollback)
          │
          ▼
  [Data Plane]           Official Unmodified Mihomo (Rule & Pinned Listeners)
                         + External Proxy Passthrough
          │
          ▼
  [Hoopa Control Plane]  Single Go Binary: CLI · User Daemon · Local Control API
                         SQLite Metering · Health Checks · Event History · Alerts
          │
          ▼
  [Clients]              Shell env · Wrapped Commands · JSON / NDJSON Consumers
```

## Planned releases

| Release | Focus |
| --- | --- |
| **[v0.3](docs/ROADMAP.md#v03--hoopa-ringnvim-multi-agent-integration--deep-diagnostics)** | **`hoopa-ring.nvim`** Neovim control console, Cursor CLI / T3 Local ACP / Pi / Codex integration, layered `doctor`, and cross-route model/stream `diff`. |
| **[v1.0](docs/ROADMAP.md#v10--cross-platform-support-workstation-guardrails--smooth-migration)** | macOS & Windows support, workstation guardrails (large-download audit, scheduled hours, safe idle-agent notices/guard), and smooth import/migration from existing Mihomo setups. |
| **[Future](docs/ROADMAP.md#future--optional-pluggable-frontends)** | Optional standalone Go TUI (if needed on Neovim-less SSH hosts) and lightweight Web UI over SSH port forwarding reusing the same Control API. |

See [docs/ROADMAP.md](docs/ROADMAP.md) for detailed deliverables and release exit criteria.

## Non-Goals

- Forking or patching the Mihomo data-plane binary.
- Building a heavyweight desktop GUI (Electron / Tauri).
- Managing AI agent runtimes, skills, prompts, or model credentials.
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
