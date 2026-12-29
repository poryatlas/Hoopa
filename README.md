<h1 align="center" id="hoopa"><img src="assets/banner.webp" width="100%" alt="Hoopa — a golden ring above the dunes reveals a sunlit valley"></h1>

<p align="center">Hoopa lets developers choose a proxy for each SSH session.</p>

<p align="center">
  <strong><a href="#install-a-prebuilt-linux-binary">Install</a></strong> ·
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

## Install a prebuilt Linux binary

When a version is published, download `SHA256SUMS` and **one** archive from the same [GitHub Release](https://github.com/poryatlas/Hoopa/releases). Choose `hoopa-linux-amd64.tar.gz` for x86-64 or `hoopa-linux-arm64.tar.gz` for 64-bit ARM. For an unreleased build, sign in to GitHub, select a successful `main` run of [Linux binaries](https://github.com/poryatlas/Hoopa/actions/workflows/linux-binaries.yml), and unzip its artifact. Preview artifacts expire after 14 days.

Use GNU tar, coreutils and `cmp`. Run the commands in a fresh, private directory containing the downloads. Leave the names `hoopa` and `hoopa.previous` free for extraction and backup.

**This replaces `~/.local/bin/hoopa`.** An existing target must be a regular executable. Installation stops if that path is a symlink. The commands preserve the original permissions on the backup and verify it before replacing the binary. Keep the download directory for recovery.

```sh
(
  set -eu
  case "$(uname -m)" in
    x86_64)  arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) exit 1 ;;
  esac
  archive="hoopa-linux-$arch.tar.gz"
  grep -F "  $archive" SHA256SUMS | sha256sum --check --strict
  tar -xzkf "$archive" hoopa
  bin="${HOME:?}/.local/bin/hoopa"
  [ ! -L "$bin" ] && [ ! -e hoopa.previous ] && [ ! -L hoopa.previous ] || exit 1
  if [ -e "$bin" ]; then
    [ -f "$bin" ] && [ -x "$bin" ] || exit 1
    cp -pT -- "$bin" hoopa.previous
    cmp "$bin" hoopa.previous
    test -x hoopa.previous
  fi
  install -DTm755 hoopa "$bin"
  "$bin" --version
)
```

Expect an `OK` checksum and the downloaded CLI version. Using the full path avoids running another copy on `PATH`.

**Restore the previous binary** from the same directory. `cmp` should print nothing and `--version` should show the previous version. This leaves configuration and running services alone. Bare `hoopa rollback` revalidates the last known good runtime. Use `hoopa rollback diff previous` before `hoopa rollback previous` to undo a successful publication. Neither command edits the configuration on disk.

```sh
(
  set -eu
  bin="${HOME:?}/.local/bin/hoopa"
  [ ! -L "$bin" ] && [ ! -L hoopa.previous ] || exit 1
  [ ! -e "$bin" ] || [ -f "$bin" ] || exit 1
  [ -f hoopa.previous ] && [ -x hoopa.previous ] || exit 1
  cp -pT --remove-destination hoopa.previous "$bin"
  cmp hoopa.previous "$bin"
  "$bin" --version
)
```

For a first install there is no backup. To undo it, check that `~/.local/bin/hoopa` is still a regular file and matches the extracted binary with `cmp hoopa "$HOME/.local/bin/hoopa"`. Remove only the installed file and verify with `test ! -e "$HOME/.local/bin/hoopa"`.

No Go installation is required. Each archive includes the source commit and toolchain in `BUILD-INFO`. The following commands require a build with these changes. Existing system tools still work. Private installation downloads official packages only on explicit request.

### First use over SSH

```sh
hoopa version --verbose --offline
hoopa setup --scenario managed --dry-run
hoopa deps check --scenario managed --offline
hoopa setup --scenario managed
hoopa deps install mihomo --dry-run
hoopa service install --dry-run
```

`setup` preserves existing configuration. Use `--interactive` for prompts. Opt into shell integration, downloads or a user unit separately with `--shell bash`, `--install-deps` or `--service`. Previews neither download nor write. For a first trial, run `hoopa daemon run` in a persistent terminal. Starting and enabling the unit are separate actions. Survival after SSH logout depends on the user manager, linger and host policy.

Choose `external`, `managed`, `gate`, `outbound` or `host` for your use case. External-only and Gate-only setups can skip Mihomo. See [installation, migration and acceptance](docs/LINUX-SSH.md), [recovery](docs/RECOVERY.md) and [draft release notes](docs/RELEASE-NOTES.md). Preview `hoopa diagnostics --json` locally before sharing.

**After installation**

- [Set up your shell](#first-run-and-shell-completion) and [switch session routes](#route-and-session-management).
- [Diagnose a route](#extensible-launch-profiles-and-layered-diagnostics) or [check usage and alerts](#v02-metering-health-and-alerts).
- [Set up Tailscale egress or temporary inbound access](#unified-tailscale-egress-and-time-bounded-gate-v03).

## Build and test on Linux

Install Go 1.24 or later. Managed routes use the official unmodified Mihomo binary.
External routes and Tier 1 tests can run without Mihomo.

```sh
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

The CLI reports `0.2.2`. The configuration schema, compiler, and Control API remain at `v1`.

The [v0.1 quickstart](specs/001-core-control-plane/quickstart.md) covers core setup and testing. The [v0.2 quickstart](specs/002-metering-health-alerts/quickstart.md) covers metering and alerts. Use the [v0.3 M1 validation guide](specs/003-nvim-agents-diagnostics/quickstart.md) for diagnostics test commands and evidence checks, and the [v0.3 Tailscale quickstart](specs/004-userspace-tailscale/quickstart.md) for unified userspace/host Tailscale workflows.

Tier 1 requires `/bin/bash` and `/bin/zsh` for native shell tests. It also tests `fish` and PowerShell (`pwsh`) when available on `PATH`. CI installs Fish for completion and session tests. The race detector needs CGO and a C compiler. The evidence checker uses Python 3.

| Tier | Verification scope |
| --- | --- |
| **1 — Offline unit and contract tests** | Requires no Mihomo binary. Validate the Go test results with `scripts/check-test-evidence.py --mode tier1`. |
| **2 — Local integration tests** | Uses an isolated setup with official, unmodified `/bin/mihomo` (`v1.19.9+`, with CI pinned to `v1.19.36`) and local fixtures. Validate the combined Tier 1 and Tier 2 results with `scripts/check-test-evidence.py --mode full`. |
| **3 — Live external verification** | Opt-in manual verification outside offline CI using real clients, external services, real subscription URLs, real Tailnet/Headscale control planes, or live DingTalk or Feishu webhooks. This repository currently has no automated Go test target wired to `HOOPA_LIVE_TESTS=1`. [`scripts/check-test-evidence.py`](scripts/check-test-evidence.py) explicitly reports Tier 3 as unexecuted. |

## First run and shell completion

Put `hoopa` on your PATH. If you skipped `setup`, run `hoopa config init` once to write the default `config.yaml` with mode `0600` in a private `0700` directory. The command prints the path and refuses to replace an existing file (exit 3). It leaves `default_route` unset and starts no services. The default path is `~/.config/hoopa/config/config.yaml` with the usual XDG settings. With `--home <dir>` or `HOOPA_HOME`, use `<dir>/config/config.yaml`.

`hoopa config show` prints a read-only YAML summary. Use `--json` for the v1 envelope. The summary includes the default route, loopback listeners, profile names and feature settings. It omits paths, URLs, bypass entries and `extra_env` keys and values. With no file, it reports `source: defaults` and creates nothing.

Load the matching commands in your interactive shell. If Zsh completion is not initialized, run `autoload -Uz compinit` followed by `compinit` first.

| Shell | Tab completion | Session functions |
| --- | --- | --- |
| Bash | `source <(hoopa completion bash)` | `eval "$(hoopa env init bash)"` |
| Zsh | `source <(hoopa completion zsh)` | `eval "$(hoopa env init zsh)"` |
| Fish | `hoopa completion fish \| source` | `hoopa env init fish \| source` |

Completion for `hoopa` and `hoopa-env` suggests commands, flags and local route, pool, subscription and profile names. It reads private declarations at Tab time, leaves caches and source files alone, and works without a daemon or network. A busy lock or invalid input can suppress dynamic names. The scripts pin the binary and any redirected home used to generate them. An explicit `--home` on the command line takes precedence for completion.

## Route and session management

For an existing HTTP proxy on port 28080, load the session functions above and try the following.

```sh
hoopa route add domestic --type external --url http://127.0.0.1:28080
hoopa route default set domestic
hoopa env resolve domestic --json
hoopa env show domestic --target node
hoopa-env on --target node
hoopa-env status
hoopa-env switch domestic --target generic
hoopa-env off
hoopa run domestic -- /bin/true
```

Both `hoopa-env on [route] [--target <profile>]` and `hoopa-env switch [route] [--target <profile>]` accept `generic`, `node` or a trusted `env.profiles` name. The same syntax works with `hoopa env on` and `hoopa env switch` after initialization. Each call defaults to `default_route` and `generic`. Switching restores variables dropped by the new profile. A failed switch keeps the previous session, and `off` restores prior values, including empty and unset variables. As before, a child shell cannot turn off its parent’s session. Session profiles reject shell control variables such as `PROMPT_COMMAND`. PowerShell needs 7.5 or later for empty values.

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
For a published managed route, set a default once and omit it from repeat commands. Explicit route or pool names still take precedence. These operations ignore the current shell's `HOOPA_ROUTE`. A missing or deleted default fails with exit 6.

```sh
hoopa route default set overseas-us
hoopa nodes --q US
hoopa delay --node 2
hoopa best --dry-run
hoopa pick --delay
hoopa select 2
```

`delay` probes all candidates by default. Press Ctrl+C to cancel. A single positional argument always names a route or pool, even in `delay 2`. Use `delay --node 2` for index 2 on the default route or `delay overseas-us 2` for an explicit route. Combining a positional node with `--node` is an error. `select` accepts a name, index or `auto`. `best` applies its choice unless you request a dry run and leaves the selection unchanged if no candidate is reachable.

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

Bare `doctor` checks route eligibility, local listener reachability, and subscription health without sending external probes, even when Tailscale is configured. It uses the live daemon when available. `doctor --tailscale` requests a live Tailscale `netcheck` unless `--offline` is set. `--offline` reads local evidence with no network access or writes. Historical signals carry their observation time. A successful listener check alone leaves **client path unknown**.

| Explicit action on one `--route` | What the result means |
| --- | --- |
| `--probe <echo-url>` | One GET through the route reports that request's exit IP and optional region. Supply your own HTTPS service or a loopback HTTP fixture. |
| `--observe <host:port> -- <command> [args...]` | A live managed route can verify one TCP connection from the foreground child. Short requests and missing evidence may stay unknown. |
| `--self-check -- <adapter> [args...]` | A trusted adapter can run **twice**. The second run uses a reserved, closed proxy port. A fresh reply indicates bypass risk. This can incur upstream costs or send a request outside the intended route. |

Use only a repeatable, noninteractive [adapter implementing the challenge protocol](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter). The default total timeout is 10 seconds (`--timeout 1s` to `60s`). Ctrl+C cancels diagnosis with exit 130. For JSON, read both the [exit code](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits) and the report. A completed report may have `ok:true` with exit 1 for a finding or 6 for an unavailable named route.

## Unified Tailscale egress and time-bounded Gate (`v0.3`)

Tailscale integration is **opt-in and disabled by default**. An absent `config/tailscale.yaml`, or `mode: disabled` with both `coexistence.direct_tailnet_cidrs` and `coexistence.direct_ts_net_suffix` false and an empty `extra_mihomo_outbounds` list, yields byte-identical compiled Mihomo configuration and desired-input digest. With no recorded Gate provider, ordinary `doctor` and `status` omit Tailscale fields in that baseline.

The coexistence flags and extra native outbounds are independent of provider mode and of each other. Turning off the primary Gate provider leaves explicitly configured direct rules and extra outbounds in effect. While the managed node is in `NeedsLogin`, unrelated Hoopa routes still compile, apply, and carry traffic. Gate opens on that node and connections using its Tailscale outbound fail closed until authentication completes.

To avoid multi-identity node proliferation on one host, Hoopa models one primary Tailscale provider in `config/tailscale.yaml` plus optional Mihomo-native secondary outbounds:

- **`mode: host`** — reuses an already-running system `tailscaled` via `DIRECT` coexistence rules (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`) for outbound traffic and uses `tailscale serve` (requiring `sudo tailscale set --operator=$USER`) for non-destructive per-mapping Gate leases without touching pre-existing host serve rules or stopping the host daemon.
- **`mode: userspace`** — runs one Hoopa-managed non-root `tailscaled --tun=userspace-networking` in an isolated `0700` state directory and private Unix socket. One node can serve both time-bounded multi-port Gates and optional Mihomo outbound through Hoopa’s loopback SOCKS5 guard (`hoopa-ts-default`). The guard requires a running node and, when configured, an online exit node that matches the configured IP or name. Mihomo also fails closed when Hoopa cannot bind the configured guard port or loses the listener. Unrelated routes remain available. New connections fail closed when the guard cannot refresh stale status. In Tailnet-only mode it limits connections to known Tailnet IPs, known peer names, and accepted non-default subnet routes. Stopping the Hoopa daemon (`hoopa daemon stop`) tears down active Gates Fail-Closed and stops any Hoopa-managed userspace `tailscaled`.
- **`extra_mihomo_outbounds`** (optional) — declares secondary Tailnets or Headscale networks compiled into official Mihomo `type: tailscale` proxies (`hoopa-ts-<name>`) with isolated `0700` `state-dir`s outside read-only `mihomo-home` (scoped via controlled `SAFE_PATHS`) and optional portless internal `ts://` MagicDNS (`enhanced-mode: redir-host`). Remote subscriptions are never allowed to supply `type: tailscale` or `*-dir` fields.

**Prepare one userspace node.** In a fresh workspace, provide a matching `tailscale` and `tailscaled` pair, configure the node below and run `hoopa daemon run` in a separate persistent terminal. Only the outbound example requires Mihomo. Login contacts the control server and requires authorization.

```sh
hoopa deps check --scenario gate --offline
hoopa tailscale userspace set --hostname devbox-hoopa
hoopa tailscale mode set userspace
```

**Gate only.** Check private Tailnet policy and permission to share the local service on port 8080 first.

```sh
hoopa tailscale login
hoopa gate open demo --target 127.0.0.1:8080 --proto tcp --port 18080 --ttl 10m
hoopa gate audit
hoopa gate close demo
```

**Outbound only.** A pool has no listener. Create a pinned route with its own port, review all pending changes and log in if needed.

```sh
hoopa deps check --scenario outbound
hoopa tailscale userspace set --outbound true
hoopa route add private-net --type pinned --port 28181 --tailscale default
hoopa apply --dry-run
hoopa apply --json
hoopa tailscale login
hoopa status --require-ready --route private-net
hoopa doctor --route private-net
```

**Both.** Run the Gate open, audit and close commands above on the authenticated outbound node. Check outbound again after closing the Gate. Without an Exit Node, test an authorized private destination. Hoopa schedules removal of background Serve mappings. Access can persist past expiry during a crash. After restart, inspect `hoopa gate audit` and retry due removals with `hoopa gate reap`.

Apply's `ok=true` confirms publication. The legacy `available` field retains its meaning. Inspect `data.readiness` or status `data.routes[].readiness` for listener ownership, dependencies, authentication and outbound. Mixed pools can be `partial`. A rule set that only directs or rejects traffic has no proxy target. An unconfirmed selector write or a missing private userspace bridge prevents the affected route from passing the strict check. Local `ready` still needs a real destination test. Add `--require-ready` to `apply`, `status` or `doctor` for exit 6 when readiness fails or remains unknown. A failed postcondition preserves the committed snapshot and success envelope. On apply, `--route` scopes only this check. All changes are still published.

`hoopa gate login` displays the authentication URL before waiting. Ctrl+C or a login timeout cleans up the unauthenticated Gate-only process for the current login attempt. In `hoopa gate status --netcheck --json`, unmeasured flags are omitted and probe failures appear in `netcheck_error`. Peer paths distinguish direct, peer relay, DERP, idle, and unknown.

If Gate cleanup fails, a mapping may remain exposed even when the active lease count is zero. `hoopa status` and `hoopa gate list` warn about pending cleanup, and `hoopa doctor --tailscale` reports a failure. Use `hoopa gate status` to inspect the provider and retry a failed lease with `hoopa gate close <name>`.

**Security red lines and networking boundaries**:
- Gates are strictly **private Tailnet `serve`** (public `funnel` is unconditionally rejected), accept only loopback addresses or published Hoopa routes (no static file/directory serving, no Unix sockets, no reserved Hoopa control/outbound ports), redact `auth-key` secrets from all logs/JSON/events, and enforce mandatory bounded TTLs with crash-restart `pidfd` reconciliation.
- Managed `userspace` `tailscaled` strips all ambient `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` variables by default (`control_proxy.mode: direct`) so direct UDP NAT traversal works cleanly. Optional `control_proxy.mode: route` injects `HTTP_PROXY`/`HTTPS_PROXY` solely for control-plane HTTPS and TCP DERP fallback through an explicit non-Tailscale Hoopa route (with anti-loop guards); it does **not** proxy UDP WireGuard packets.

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

## Why Hoopa?

Desktop GUI proxy clients such as Clash Verge Rev excel at single-user desktop workflows, while ad-hoc single-port CLI scripts break down once you run multiple terminals, containers, background tasks, or concurrent coding workflows on a headless Linux SSH workstation.

Hoopa bridges that gap by combining:

- **Official unmodified data planes** — no custom core forks or binary lock-in; orchestrates official Mihomo (upgraded independently), existing external proxies, and official unmodified `tailscaled` / `tailscale` (both host-shared and non-root userspace).
- **First-class logical routes** — unify existing external proxies (e.g., a local or corporate HTTP proxy) and multiple Mihomo subscriptions/listeners under one route table so concurrent sessions can use different exits without interfering with one another.
- **Fail-Closed safety** — layered config compilation with pre-apply validation and runtime rollback; pinned routes fail explicitly instead of silently falling back to `DIRECT` or another region.
- **Terminal-first & tool-agnostic ergonomics** — instant per-terminal session proxy toggling (`on` / `switch` / `off` with exact state restoration), copy-ready snippets for shells, Node, Docker, dotenv/IDEs, and reusable `exec` wrappers, plus user-configurable `env.profiles` with zero vendor lock-in.

## Architecture

```text
  [Upstream Sources]     Multiple Mihomo Subscriptions  +  External Proxies  +  Local Tailscale Outbounds
          │
          ▼
  [Policy Compiler]      Local Whitelist/Reject/Blacklist + GFWList + Controlled Rule-Sets
                         Named Pool DAG + Tailscale Coexistence & Outbounds (mihomo -t · Fail-Closed · Rollback)
          │
          ▼
  [Data Plane]           Official Unmodified Mihomo (Rule & Pinned Listeners · Native type: tailscale)
                         + External Proxy Passthrough
                         + Official tailscaled (Userspace Shared Node / Host Non-Destructive Gate)
          │
          ▼
  [Hoopa Control Plane]  Single Go Binary: CLI · User Daemon · Local Control API
                         SQLite Metering · Health Checks · Diagnostics · Gate Leases · Alerts
          │
          ▼
  [Clients]              Shell env · Extensible Launch Profiles · JSON / NDJSON · Optional UIs
```

## Planned releases

> **Project status** — This branch includes the Linux `v0.2.2` multi-target routing, named outbound pools, controlled rule-sets, and bidirectional traffic guardrail enhancements on top of `v0.2.1`, plus unreleased `v0.3` extensible launch profiles, layered `doctor` diagnostics, and unified userspace/host Tailscale egress & time-bounded Gate orchestration. A single Go binary provides the standalone CLI, user daemon, and authenticated loopback Control API. In addition to managing routes and pools, you can track usage, estimate subscription quotas, check health, diagnose routing layers, manage Tailscale outbound/Gate leases, and receive alerts.

| Release | Focus |
| --- | --- |
| **[v0.3](docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale)** | Generic launch profiles & `env.profiles`, layered `doctor`, and non-root userspace Tailscale egress + TTL-bounded Tailnet Gate via official `tailscaled`. |
| **[v1.0](docs/ROADMAP.md#v10--linux-ssh-stability-and-mihomo-migration)** | Linux SSH stability and reversible migration from existing Mihomo setups. |
| **[Future](docs/ROADMAP.md#future--optional-extensions)** | Optional native macOS and Windows support, `hoopa-ring.nvim`, a standalone Go TUI and a lightweight web console. |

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

Hoopa’s code is released under the [MIT License](LICENSE).

<img src="assets/icon.png" width="48" height="48" align="left" alt="Hoopa emblem with curved horns, a forehead ring and a red flame">

The [icon](assets/icon.png) and [banner](assets/banner.webp) are [unofficial Pokémon fan art by Pory Atlas](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/docs/ARTWORK.md#hoopa). The source specifies no reuse license for either image. The MIT license does not cover the character.

The WebP banner is a compressed version of the [original PNG](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/assets/banners/hoopa.png) and retains the full 2172 × 724 image. The [standard SVG](https://github.com/poryatlas/poryatlas/blob/faef3e520bc75c57fa13937e981eac817a015389/assets/hoopa.svg) keeps the horns and forehead ring distinct at 48 px. We exported it with `rsvg-convert` at 512 × 512 px to match the [previous icon](https://github.com/poryatlas/Hoopa/blob/ffc4ce7d9648ac224d2ecdc50ca864a04036df3b/assets/icon.png).
