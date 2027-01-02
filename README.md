<h1 align="center" id="hoopa"><img src="assets/banner.webp" width="100%" alt="Hoopa — a golden ring above the dunes reveals a sunlit valley"></h1>

<p align="center">Hoopa lets developers choose a proxy route for each Linux SSH or macOS terminal session — with optional private Tailnet access via <code>hoopa-ring</code>.</p>

<p align="center">
  <strong><a href="#install-a-prebuilt-binary">Install</a></strong> ·
  English · <a href="README.zh-CN.md">简体中文</a>
</p>

**007 · v1.0 ingress extension (in development)** — Inbound stays off by default. Temporary Gates default to TCP and expire within 12 hours. Explicitly approved services use finite, revocable grants. Both support single-target HTTPS. Issuance requires confirmation of the bound node’s full name, which becomes public in certificate transparency logs. Access stays private to the Tailnet. Existing pairings remain intact. [Scope and acceptance](specs/007-ring-https-services/spec.md) · [Ring services and T3 routes](docs/RING-SERVICES.md)

## Install a prebuilt binary

Hoopa v1.0 targets **Linux (`amd64`, `arm64`)** and **macOS (`darwin/arm64`, `darwin/amd64`)** as first-class platforms with zero host TUN, VPN, or admin privilege requirements. On macOS, Hoopa runs via foreground daemon supervision (`hoopa daemon run`) with zero automatic LaunchAgent setup; on Linux, `systemd --user` integration is opt-in alongside foreground `hoopa daemon run`.

When a release is published, download `SHA256SUMS` and **one** matching archive from the same [GitHub Release](https://github.com/poryatlas/Hoopa/releases) (`hoopa-linux-amd64.tar.gz`, `hoopa-linux-arm64.tar.gz`, `hoopa-darwin-arm64.tar.gz`, or `hoopa-darwin-amd64.tar.gz`). For an unreleased Linux preview build, sign in to GitHub, select a successful `main` run of [Linux binaries](https://github.com/poryatlas/Hoopa/actions/workflows/linux-binaries.yml), and unzip its artifact (preview artifacts expire after 14 days). On macOS, you can also build natively from source with Go `1.27.4` (see [Build and test](#build-and-test-on-linux-and-macos)).

For Linux binary replacement below, use GNU tar, coreutils, and `cmp` in a fresh, private directory containing the downloads. Leave `hoopa` and `hoopa.previous` free for extraction and backup.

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

No Go installation is required for prebuilt archives. Each archive includes the source commit and toolchain in `BUILD-INFO`. Private dependency installation downloads official packages (`mihomo`, optional `hoopa-ring`) only on explicit request.

### First use over SSH or macOS terminal

```sh
hoopa version --verbose --offline
hoopa setup --scenario managed --dry-run
hoopa deps check --scenario managed --offline
hoopa setup --scenario managed
hoopa deps install mihomo --dry-run
hoopa deps install hoopa-ring --dry-run   # optional: only if you use private Tailnet Ring
```

`setup` preserves existing configuration. Use `--interactive` for prompts. Opt into shell integration, official Mihomo downloads, or (on Linux) a `systemd --user` unit separately with `--shell bash`, `--install-deps`, or `--service`. Previews neither download nor write. For a first trial on Linux — or as the standard workflow on macOS — run `hoopa daemon run` in a persistent terminal. On Linux, starting and enabling a user unit are separate actions; survival after SSH logout depends on the user manager, linger, and host policy.

Choose `external` or `managed` for proxy routes (`external`-only and standalone `hoopa ring` inbound/relay setups can skip Mihomo). Install the optional `hoopa-ring` companion plugin on demand with `hoopa deps install hoopa-ring`. See [installation, migration and acceptance](docs/LINUX-SSH.md), [recovery](docs/RECOVERY.md), and [draft release notes](docs/RELEASE-NOTES.md). Preview `hoopa diagnostics --json` locally before sharing.

**After installation**

- [Set up your shell](#first-run-and-shell-completion) and [switch session routes](#route-and-session-management).
- [Diagnose a route](#extensible-launch-profiles-and-layered-diagnostics) or [check usage and alerts](#v02-metering-health-and-alerts).
- [Enable optional private Tailnet access with `hoopa ring`](#hoopa-ring-optional-tailnet-plugin-v10) or [migrate from v0.3](#upgrading-from-v03-breaking-migration).

## Build and test on Linux and macOS

Install **Go 1.27.4**. Hoopa uses a strict **dual-module layout** (`GOWORK=off`; never create `go.work`):

- **Core control-plane binary (`hoopa`)** — root Go module (`github.com/poryatlas/hoopa`), built offline with `-mod=vendor` and **zero `tailscale.com` dependencies**. Managed routes orchestrate the official unmodified **Mihomo `v1.19.36`** binary (`debug/elf` on Linux, thin `debug/macho` on macOS). External routes and Tier 1 tests run without Mihomo.
- **Optional companion plugin (`hoopa-ring`)** — separate Go module under `plugins/hoopa-ring/`, linking official unmodified `tailscale.com@v1.106.8` (`tsnet` + `feature/relayserver`) compiled with stripped release omit tags (`ts_omit_*`).

```sh
GOWORK=off GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa
./bin/hoopa --version
```

Core configuration (`config.yaml`, `routes.yaml`, `routing.yaml`, `pools.yaml`, `notify.yaml`), compiler, and existing `/v1/*` Control API retain `v1` compatibility. Ring declarative policy (`config/ring.yaml`) and `/v2/ring/*` Control API use `schema_version: v2`, and SQLite telemetry upgrades transactionally from schema `1` to `2` with a verified backup.

The [v0.1 quickstart](specs/001-core-control-plane/quickstart.md) covers core setup and testing, the [v0.2 quickstart](specs/002-metering-health-alerts/quickstart.md) covers metering and alerts, the [v0.3 M1 validation guide](specs/003-nvim-agents-diagnostics/quickstart.md) covers layered diagnostics, and the [v1.0 Hoopa Ring & Cross-Platform quickstart](specs/006-hoopa-ring-cross-platform/quickstart.md) covers dual-module offline gates, isolated Ring integration, native Linux/macOS verification, and opt-in live Tailnet testing.

Tier 1 requires `/bin/bash` and `/bin/zsh` for native shell tests (and runs `fish` and `pwsh` when present on `PATH`). The race detector requires CGO and a C compiler; the evidence checker requires Python 3.

| Tier | Verification scope |
| --- | --- |
| **Tier 1 — Offline unit, contract, golden & migration gate** | Runs completely offline across both Go `1.27.4` modules via `scripts/offline-gate.sh` (verifying zero `tailscale.com` in root, shared `contracts/ring/v2/` goldens, OS-aware `scripts/check-test-evidence.py --mode tier1 --os linux\|darwin`, plugin release-tag tests, and 4-target `CGO_ENABLED=0` builds) plus `scripts/bench-footprint.sh` for SC-001 binary/startup/RSS budgets. |
| **Tier 2 — Isolated local multi-process integration** | Uses official unmodified Mihomo `v1.19.36`, release-tagged `hoopa-ring`, and loopback-only `plugins/hoopa-ring/cmd/hoopa-ring-lab-control` with zero public network calls. Validated via `scripts/check-test-evidence.py --mode tier2 --os linux\|darwin` and `--mode tier2-ring`. |
| **Tier 3 — Native Linux & macOS dual-architecture host verification** | Executed natively on real hardware for each claimed target: Linux (`amd64`/`arm64`, `netns-lo-only`, `--mode tier3-linux`) and macOS (`arm64`/`amd64`, `loopback-control+socket-audit`, `--mode tier3-darwin`). Cross-builds and Rosetta never substitute for native verification; unverified targets remain labeled preview/unverified. |
| **Tier 4 — Opt-in live external & Tailnet verification** | Explicit manual verification outside offline CI with real subscriptions, real Tailnets (including 3-node Peer Relay and real NAT/DERP behavior), live webhooks, or real AI agents. Reported separately and never claimed unless executed. |

## First run and shell completion

Put `hoopa` on your `PATH`. If you skipped `setup`, run `hoopa config init` once to write the default `config.yaml` with mode `0600` in a private `0700` directory. The command prints the path and refuses to replace an existing file (exit 3). It leaves `default_route` unset and starts no services. The default path uses standard XDG settings on Linux (`~/.config/hoopa/config/config.yaml`) and private user directories on macOS. With `--home <dir>` or `HOOPA_HOME`, use `<dir>/config/config.yaml`.

`hoopa config show` prints a read-only YAML summary. Use `--json` for the v1 envelope. The summary includes the default route, loopback listeners, profile names, and feature settings. It omits paths, URLs, bypass entries, and `extra_env` keys and values. With no file, it reports `source: defaults` and creates nothing.

Load the matching commands in your interactive shell. If Zsh completion is not initialized, run `autoload -Uz compinit` followed by `compinit` first.

| Shell | Tab completion | Session functions |
| --- | --- | --- |
| Bash | `source <(hoopa completion bash)` | `eval "$(hoopa env init bash)"` |
| Zsh | `source <(hoopa completion zsh)` | `eval "$(hoopa env init zsh)"` |
| Fish | `hoopa completion fish \| source` | `hoopa env init fish \| source` |

Completion for `hoopa` and `hoopa-env` suggests commands, flags, and local route, pool, subscription, and profile names. It reads private declarations at Tab time, leaves caches and source files alone, and works without a daemon or network. A busy lock or invalid input can suppress dynamic names. The scripts pin the binary and any redirected home used to generate them. An explicit `--home` on the command line takes precedence for completion.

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

Both `hoopa-env on [route] [--target <profile>]` and `hoopa-env switch [route] [--target <profile>]` accept `generic`, `node`, or a trusted `env.profiles` name. The same syntax works with `hoopa env on` and `hoopa env switch` after initialization. Each call defaults to `default_route` and `generic`. Switching restores variables dropped by the new profile. A failed switch keeps the previous session, and `off` restores prior values, including empty and unset variables. A child shell cannot turn off its parent's session. Session profiles reject shell control variables such as `PROMPT_COMMAND`. PowerShell needs 7.5 or later for empty values.

In PowerShell, reload the shell integration after upgrading. Use `hoopa -- run` in scripts that pass options such as `-v` to a child. The first `--` ends PowerShell parameter binding. If PowerShell captures a child option with the older `hoopa run domestic '--' …` syntax, the wrapper rejects the command to avoid dropping the option.

```powershell
Invoke-Expression ((hoopa env init pwsh) -join [Environment]::NewLine)
hoopa -- run domestic -- /bin/true
```

Register a local subscription with `hoopa sub add primary --file ./primary.yaml`, or use `--url-file` with a private `0600` file containing the URL. Built-in Mihomo non-remote pseudo-nodes (`direct`, `reject`, `reject-drop`, `pass`, `compatible`) are safely skipped during import (while unknown proxy types remain rejected), and supported inline `rules:` entries are sanitized for optional route-level reuse. `hoopa sub update --all` refreshes the cache without reloading Mihomo. Remote refreshes connect directly by default and accept `--route <name>` to use a specific proxy route. Manage persistent local rules separately with commands such as `hoopa policy whitelist add ...`, `hoopa policy reject add --type domain_suffix telemetry.example`, and `hoopa policy blacklist add --type domain_suffix example.org`, update GFWList with `hoopa policy gfwlist update [--file | --url | --url-file]` (including conservative domain-level `@@` direct exceptions), and optionally configure scheduled GFWList refreshes with `hoopa policy gfwlist refresh`. For third-party open-source rule-sets, use `hoopa policy ruleset <add|update|remove|list|show|refresh>`: Hoopa fetches text/YAML (`domain`/`ipcidr`/`classical`) rule-sets via an explicit `--direct` or `--route <name>` policy, sanitizes and caches them by SHA256, and inlines them into `sub-rules` for zero-drop hot reload; `.mrs` binary rule-sets are validated and pinned locally under the read-only `mihomo-home/rulesets/` directory via local `type: file` `rule-providers` (Hoopa never passes uncontrolled remote HTTP `rule-providers` to Mihomo). Test any host or IP offline against the compiled rule stack with `hoopa policy test <host-or-ip> [--route <name>] [--json]`.

Define portless named outbound pools in `config/pools.yaml` with `hoopa pool <add|update|remove|list|show>` — either leaf pools (`--sub` + filters + `--strategy select|url-test|fallback`) or bounded acyclic composite pools (`--pool`, up to 3 levels, e.g., cross-subscription `fallback` across `url-test` pools or a top-level `select` across regional pools). Pool names share a collision-free namespace with routes. For a managed route, use `hoopa route add overseas-us --type pinned --port 28089 --sub primary --include US` (or repeatable `--tier` flags on `pinned` routes for isolated cross-subscription failover tiers without sharing selectors with pools). Managed routes support optional failover strategies via `--strategy select|url-test|fallback` (with `--strategy-url`, `--strategy-interval`, `--strategy-tolerance`, `--strategy-timeout`, and `--strategy-lazy`), and `rule-routed` routes support `--rule-mode custom|hybrid|subscription|rules` (with `--rule-source <sub-name>` or `--default-target <DIRECT|REJECT|PROXY|pool>`) plus optional automatic Ring steering (`--ring auto|off` and `--ring-domain NAME`). In `rule_mode: rules`, global ordered rules managed via `hoopa policy rule <add|remove|list|move>` can dispatch traffic from a single port to `DIRECT`, `REJECT`, `PROXY`, `ring`, or named pools (and omit route `subscriptions` for pure dispatchers), while strictly forbidding rules from targeting isolated `pinned` routes. Run `hoopa apply --dry-run` to preview changes. Start `hoopa daemon run` (or on Linux optionally render a `systemd --user` unit with `hoopa service render systemd`), then run `hoopa apply` to publish. Use `hoopa daemon status`, `hoopa status`, or `hoopa status --offline` to inspect state and `hoopa rollback` to restore the last known good snapshot. `hoopa daemon stop` stops the control daemon and leaves Mihomo running; pass `--with-core` to stop Mihomo first.

Use `hoopa groups` to see live selections, strategies, and recursively resolved leaf nodes with cached delays (e.g., `auto -> primary::US-01 (42ms)`) across both routes and named pools. For a published managed route, set a default once and omit it from repeat commands. Explicit route or pool names still take precedence. These operations ignore the current shell's `HOOPA_ROUTE`. A missing or deleted default fails with exit 6.

```sh
hoopa route default set overseas-us
hoopa nodes --q US
hoopa delay --node 2
hoopa best --dry-run
hoopa pick --delay
hoopa select 2
```

`delay` probes all candidates by default. Press Ctrl+C to cancel. A single positional argument always names a route or pool, even in `delay 2`. Use `delay --node 2` for index 2 on the default route or `delay overseas-us 2` for an explicit route. Combining a positional node with `--node` is an error. `select` accepts a name, index, `auto`, or `ring` (on eligible `ring: auto` rule-routed routes). `best` applies its choice unless you request a dry run and leaves the selection unchanged if no candidate is reachable.

Use `hoopa conns list [--route <name>] [--pool <name>]` to inspect active connections and their attributed pool, and `hoopa conns close-all --route overseas-us` to close connections. `hoopa watch --route overseas-us --json` streams versioned snapshots as NDJSON.

Use `hoopa core start`, `hoopa core status`, `hoopa core restart`, and `hoopa core stop` to manage Mihomo through the daemon. Start uses the retained last known good snapshot when available. `hoopa core logs --lines 100 [--level debug|info|warning|error] [--match <substr>] [--follow]` streams filtered redacted logs, and `--direct-errors [--top N]` aggregates recent `DIRECT` dial timeouts/resets/EOFs (also surfaced in `hoopa doctor`) to help uncover unproxied domains. `hoopa core geodata check` works with the daemon offline. Configure the source URLs in `core.geodata_sources` before running `hoopa core geodata download` or enabling opt-in scheduled refreshes with `hoopa core geodata refresh`.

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

Bare `hoopa doctor` checks route eligibility, local listener reachability, and subscription health without sending external probes. It uses the live daemon when available. `--offline` reads local evidence with no network access or writes. Historical signals carry their observation time. A successful listener check alone leaves **client path unknown**. For Tailnet connectivity diagnostics, use `hoopa ring doctor` (legacy `hoopa doctor --tailscale` is retired and exits 3 with `migration_required`).

| Explicit action on one `--route` | What the result means |
| --- | --- |
| `--probe <echo-url>` | One GET through the route reports that request's exit IP and optional region. Supply your own HTTPS service or a loopback HTTP fixture. |
| `--observe <host:port> -- <command> [args...]` | A live managed route can verify one TCP connection from the foreground child. Short requests and missing evidence may stay unknown. |
| `--self-check -- <adapter> [args...]` | A trusted adapter can run **twice**. The second run uses a reserved, closed proxy port. A fresh reply indicates bypass risk. This can incur upstream costs or send a request outside the intended route. |

Use only a repeatable, noninteractive [adapter implementing the challenge protocol](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#self-check-adapter). The default total timeout is 10 seconds (`--timeout 1s` to `60s`). Ctrl+C cancels diagnosis with exit 130. For JSON, read both the [exit code](specs/003-nvim-agents-diagnostics/contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits) and the report. A completed report may have `ok:true` with exit 1 for a finding or 6 for an unavailable named route.

## Hoopa Ring optional Tailnet plugin (`v1.0`)

Private Tailnet support is **completely optional and off by default**. The core `hoopa` binary contains zero `tailscale.com` dependencies. Users who do not install `hoopa-ring` incur zero plugin processes, zero extra RSS, and byte-identical ordinary Mihomo configs.

When private Tailnet access is needed, install the release-matched, checksum-verified companion plugin on demand (compiled with stripped release omit tags, communicating with the daemon solely over a private short-path `0600` UDS with inherited-FD secrets, bidirectional HMAC, and a parent-death pipe):

```sh
hoopa deps install hoopa-ring [--file ARCHIVE] [--dry-run]
hoopa deps check hoopa-ring --strict
```

### Three independent Fail-Closed capabilities

Declarative defaults live in `config/ring.yaml` (`schema_version: v2`; all three switches default to `false` / `stopped`). All three capabilities share **one** managed persistent Tailnet identity per workspace (`state/ring/node/`, bound to its confirmed `StableID`) and can be toggled independently at runtime without reloading or restarting Mihomo:

1. **Outbound (`Reach`) — Fail-Closed Peer TCP**:
   - **Dynamic split-routing (`rule-routed` + `ring: auto`)**: Automatically routes Tailnet CIDRs (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), `*.ts.net`, and custom `ring_domains` aliases through `hoopa-ring` while normal internet traffic follows your regular proxy/direct rules.
   - **Live selector switching**: Switch an eligible `ring: auto` route's proxy group to and from `ring` with `hoopa select <route> ring` without dropping unrelated streams.
   - **Dedicated `pinned` route (`target: ring`)**: Restricts all non-loopback traffic on that listener strictly to authorized Tailnet peers (`hoopa route add private-net --type pinned --port 28081 --target ring`).
   - Enforces a 3-state `outbound.allowed_peers` allowlist (omitted/`null` = currently visible peers, explicit `[]` = deny all, non-empty = exact stable peer IDs) and netstack-only dialing with zero fallback to host networking, host DNS, or subscription proxies.
2. **Inbound Gates and services (`Expose`)**:
   - Temporarily expose a local loopback TCP service (`127.0.0.1:<port>` or `[::1]:<port>`) to authorized Tailnet peers via `hoopa ring open|list|extend|close|audit` (or reusable presets in `config/ring.yaml`).
   - Temporary TCP Gates enforce bounded TTLs (default `2h`, max `12h`), 3-layer `WhoIs` source allowlists (`global`, `preset`, and CLI layers combined by strict intersection — rejecting omitted-all or explicitly empty layers), CAS revision protection (`--lease-id` / `--revision`), and a prohibited-port guard that blocks exposing Hoopa's Control API, managed proxy/controller/DNS ports, or Relay/plugin ports.
   - Choose `--protocol https` for TLS termination at Ring and HTTP/WSS forwarding to one loopback application. A long-lived TCP or HTTPS service needs a declaration under `inbound.services` and separate approval. Source and port restrictions apply to both lifetimes.
3. **Opt-In Private Peer Relay (`Relay`)**:
   - Explicitly opt in via `relay.enabled: true` with a dedicated UDP port (`1024-65535`) and `tailscale.com/cap/relay` Tailnet Grant (`hoopa ring relay on|off|status` or `enable|disable`), usable even in `relay-only` mode with `outbound` and `inbound` off.
   - Requires verified 3-way revocation confirmation (zero active sessions, `RelayServerPort == nil` readback, and OS-level UDP port release) and a proven OS pre-sleep barrier — refusing activation with `relay_suspend_guard_unavailable` (exit 6) on any host where pre-sleep 3-way revocation cannot be proven.
   - **Exit Nodes are explicitly NOT supported** (neither advertising nor consuming Exit Nodes; public internet egress stays on Hoopa's proxy subscriptions). Subnet routing (`accept_routes`), public Tailnet Funnel, and HTTP/HTTPS path-rewriting Serve are also excluded.

### Strict security controls & scheduled lifecycle

- **Independent switches & shortcuts**: `hoopa ring up`, `down`, `mode <stopped|outbound-only|inbound-only|relay-only|bidirectional>`, and single-bit `hoopa ring outbound|inbound|relay enable|disable` (non-zero manual overrides require explicit `--for <dur>`, bounded by `schedule.max_session` default `12h` up to `72h`; bare `hoopa ring up` activates only a non-zero committed template, and disabling all three exits `hoopa-ring` cleanly).
- **Revocation-first enforcement**: Disabling a capability, narrowing `allowed_peers`, closing/expiring a Gate, or running `lockdown` immediately blocks new admissions and terminates affected active connections within `<= 2s` while leaving unchanged capabilities and non-Ring proxy routes uninterrupted.
- **Persistent emergency lockdown**: `hoopa ring lockdown` shuts down all capabilities, confirms teardown/Relay release, reaps `hoopa-ring`, and persists a lock that overrides daemon restarts, `hoopa apply`, and recurring windows until explicit `hoopa ring unlock` (which clears the lock into durable stopping protection without auto-starting Ring).
- **Five-level precedence, schedules & sleep/wake protection**:
  1. Durable `lockdown` >
  2. Manual stop / per-capability stop mask / session expiry >
  3. Current-window idle auto-stop suppression (`schedule.idle_timeout`, persisting across restarts within that window) >
  4. Bounded temporary override (`--for <dur>`, never rewrites `config/ring.yaml`) >
  5. Recurring IANA timezone/DST schedule windows (`schedule.windows` in `config/ring.yaml`).
  Ring checks wall time, monotonic time and elapsed time including sleep. It denies forwarding (`clock_untrusted`) if the host sleeps past a deadline/window or experiences an untrusted clock jump. Ordinary proxy traffic while `stopped` never triggers surprise auto-wake.

### First-time Ring login

With the daemon running and Ring unlocked, run `hoopa ring login` to enroll a workspace without a binding or a configured `node.tailnet_id`. `hoopa ring login` is AuthN-only: it binds or refreshes the Tailnet identity and leaves Ring `stopped` with `template_armed=false` and zero active capabilities. Afterwards, run bare `hoopa ring up` to activate a non-zero committed template (or `hoopa ring up --mode outbound-only --for 1h` with an explicit `--for` for a bounded manual session). If `hoopa ring up` returns `needs_login`, complete `hoopa ring login` first.

Open the one-time URL printed by the terminal. After browser sign-in, verify the displayed Tailnet StableID and MagicDNS suffix, then confirm the binding. Ring stays in `needs_confirmation` with all business access closed until you confirm and the original policy is committed. Complete enrollment within the original five-minute limit or the shorter remaining request duration. Enter `y` or `yes` to confirm. Declining or pressing Ctrl+C cancels the pending attempt. You can also use `hoopa ring login --cancel <operation-id>` or `hoopa ring down`.

Cancellation stops local enrollment. A completed browser sign-in may appear again the next time you run `hoopa ring login`. If you chose the wrong network, run `hoopa ring logout` in a second terminal while the confirmation prompt is open, then start a new login.

Without a TTY or with `--json`, login returns immediately. After browser sign-in, run `hoopa ring login` or `hoopa ring login --json` again to see the candidate, then run `hoopa ring login --confirm-tailnet <tailnet-id> --operation-id <operation-id>` with the verified StableID and the `operation_id` from that same response. Ordinary status reports the login phase and operation ID. The one-time URL and any auth key stay out of status and logs. Authorize inbound access separately.

### Choose an inbound lifetime

For a temporary TCP Gate, keep using `hoopa ring open`. Port 443 alone never selects HTTPS. For a service, review `hoopa ring apply --dry-run --json` and commit eligible inbound changes with `hoopa ring apply`. A standalone inbound host needs no Mihomo. Review `hoopa ring service plan NAME --json` while Ring is authorized. Only approve renewable access with `--confirm-long-lived` after checking the target and sources. HTTPS also requires `--confirm-fqdn` with the exact reviewed hostname, even for a temporary Gate.

Follow the [configuration and approval examples](docs/LINUX-SSH.md#approve-a-ring-service-or-preview-a-temporary-https-gate) and [check readiness, recovery and existing T3 routes](docs/RING-SERVICES.md).

### Layered diagnostics, watch & isolated telemetry

```sh
hoopa route set daily --ring auto --ring-domain db.corp.internal
hoopa apply --dry-run
hoopa apply
hoopa ring up --mode outbound-only --for 2h
hoopa ring login   # if up returns needs_login
hoopa ring status --require-ready --json
hoopa ring peers --json
hoopa ring ping build --method disco --samples 5 --json
hoopa ring netcheck --standalone --json
hoopa ring doctor --peer build --port 22 --route daily --json
hoopa ring watch --peer build --json
hoopa ring history --peer build --since 2h --json
hoopa ring logs --lines 100
hoopa ring inbound enable --for 30m
hoopa ring open demo --target 127.0.0.1:8080 --port 18080 --allow-peer n-admin --ttl 30m
hoopa ring extend demo --ttl 45m
hoopa ring audit --json
hoopa ring close demo
hoopa ring lockdown
hoopa ring unlock
```

- **Six-state path classifier & 15 root-cause rules**: Classifies peer transport into `direct`, `peer_relay`, `derp`, `derp_likely`, `idle`, and `unknown` with timestamps, sources, and confidence (never inferring active relay from Home DERP alone), separates cold-start Disco warm-up from real degradation, and produces structured findings across L0–L6 + Relay. L6 route verification performs safe zero-payload TCP handshake checks by default (reporting `application_outcome: "inconclusive_no_app_probe"` on arbitrary ports such as `:22`).
- **Security-state gated diagnostics**: In `stopped`, `lockdown`, outside schedule windows, `inbound-only`, `relay-only`, or `inbound+relay`, diagnostics never cold-start `hoopa-ring` or emit active outbound probes — returning clearly timestamped cached or passive observations only.
- **Scoped events, redacted alerts & zero double-counting**: Inspect Ring and historical Gate events via `hoopa events list --scope-kind ring|ring_peer|gate`. Opt-in `diagnostics.alerts` routes debounced, field-whitelisted redacted `ring_*` alerts (`ring_control_disconnected`, `ring_peer_unreachable`, `ring_path_degraded`, `ring_path_flapping`, `ring_latency_high`, `ring_key_expiring`, `ring_observation_gap`, `ring_plugin_failed`, `ring_relay_unavailable`, `ring_gate_expiring`) through `config/notify.yaml`. Ring counters remain strictly separated from Mihomo subscription usage so traffic is never double-counted.

See the [Ring configuration contract](specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md), [CLI & exit codes contract](specs/006-hoopa-ring-cross-platform/contracts/cli-and-exit-codes-v6.md), and [Control API v2 contract](specs/006-hoopa-ring-cross-platform/contracts/control-api-v6.md).

## Upgrading from v0.3 (breaking migration)

Hoopa v1.0 retires v0.3 external `tailscaled` orchestration (`config/tailscale.yaml`, host `tailscale serve`, Exit Nodes, subnet routing, HTTP/HTTPS/path Serve, and extra Mihomo `type: tailscale` outbounds) in favor of `hoopa ring` and enforces a mandatory cleanup interlock (zero `--force` bypass) so no legacy Serve mappings stay open behind Hoopa's back.

Follow this **4-step safe upgrade path**:

1. **Seal & close legacy exposures on the transition v0.3 release**:
   Run `hoopa gate close --all --seal-migration` on the v0.3 transition release to seal new Gate opens, close Hoopa-owned Serve mappings, independently verify clean Serve state, and write the one-time `cleanup_receipt`. Disable legacy autostart, then run `hoopa daemon stop --with-core`.
2. **Install v1.0 binaries**:
   Install v1.0 `hoopa` (see [Install a prebuilt binary](#install-a-prebuilt-binary)) and install the companion plugin via `hoopa deps install hoopa-ring` (plus official Mihomo if using managed proxy routes).
3. **Preview & apply offline migration**:
   With both old and new daemons stopped, run:
   ```sh
   hoopa ring migrate --dry-run [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX]
   hoopa ring migrate --apply   [--coexistence-route ROUTE=auto|off]... [--magic-dns-suffix SUFFIX]
   ```
   Pass `--coexistence-route ROUTE=auto|off` for every detected legacy host-coexistence route, and `--magic-dns-suffix <tailnet>.ts.net` whenever any route converts to `auto` (missing suffix exits 3 with `ring_suffix_required`). Legacy `tailscaled.state` files are never copied directly; v1.0 creates a clean new persistent identity in `state/ring/node/`.
4. **Publish & enroll cleanly**:
   Start the v1.0 daemon (`hoopa daemon run` or `hoopa service start` on Linux), run `hoopa apply`, then explicitly activate Ring with `hoopa ring up` (if it returns `needs_login`, follow [first-time Ring login](#first-time-ring-login)).

**Retired surfaces & read-only compatibility**:
- `hoopa tailscale ...`, `hoopa gate ...`, and `hoopa doctor --tailscale` fail closed with **exit `3` (`migration_required`)** and a safe Ring command hint.
- Former authenticated Gate/Tailscale HTTP API endpoints return **HTTP `410 Gone` (`migration_required`)**.
- Historical `gate` events remain readable via `hoopa events list --scope-kind gate` and `GET /v1/events?scope_kind=gate` (with zero new `gate` scope writes; SQLite upgrades transactionally from schema `1` to `2`).

## v0.2 metering, health, and alerts

If you already use `v0.1`–`v0.3`, start the daemon with your existing configuration. It records usage and events locally by default (on v1.0 startup, SQLite telemetry upgrades transactionally from schema `1` to `2` with a verified backup so `ring` and `ring_peer` scopes are supported alongside read-only historical `gate` records). These commands show this week's usage by route, quota estimates, health, and recent events without triggering a subscription refresh.

```sh
hoopa usage by-route --window week
hoopa quota list
hoopa health status
hoopa events list
```

Inspect an alert with `hoopa events show <event-id> --json`. Filter Ring or historical Gate events with `hoopa events list --scope-kind ring|ring_peer|gate`.

### CLI

The [v0.2 CLI contract](specs/002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md) defines these commands (extended additively with `--scope-kind ring|ring_peer|gate` in v1.0).

```text
hoopa usage [summary | by-route | by-pool | by-sub | by-node | by-process | by-domain]
  [--window day|week|month] [--compare] [--tz utc|local] [--top <n>]
  [--trend hourly|daily] [--raw-bytes] [--export-csv] [--offline] [--json]
hoopa quota [list | show <sub-name>] [--offline] [--json]
hoopa health [status] [--sub <name>] [--route <name>] [--pool <name>] [--offline] [--json]
hoopa health check [--sub <name> | --all] [--outage] [--json]
hoopa breaker [list [--offline] | reset <target>] [--json]
hoopa events [list [--scope-kind route|subscription|pool|core|ring|ring_peer|gate] | show <event-id>] [--offline] [--json]
hoopa notify channels [--json]
hoopa notify test <channel-name> [--json]
hoopa sub add <name> (--file <path> | --url-file <path>)
  [--direct | --route <name>] [--shared true|false|unknown] [--json]
```

Usage windows follow UTC calendar days, Monday-start weeks, and calendar months by default; `--tz local` aggregates local calendar boundaries using hourly buckets (configurable up to `93` days via `metering.retention_hourly_days`, transparently noting UTC daily fallback outside hourly retention). `--compare` compares the two most recently completed periods of the selected kind. Custom ranges via `--from` and `--to` are outside the CLI contract.

With `--offline`, usage, quota, health status, and event queries read the published `state/telemetry-ro.db` snapshot with zero reader filesystem writes. `health check`, `notify channels`, and `notify test` require a running daemon.

### Defaults and outbound requests

- **Scheduled external monitoring and traffic guardrails are opt-in.** An unchanged home starts local metering and event recording with zero unsolicited external network requests. Scheduled subscription refresh, outage detection, GFWList refresh, GeoData refresh, rule-set refresh, bidirectional traffic guardrails, and Ring active probes/alerts all default to disabled (`health.refresh.enabled: false`, `health.outage.enabled: false`, `gfwlist.refresh.enabled: false`, `core.geodata_sources.refresh.enabled: false`, rule-set `refresh.enabled: false`, `auto_apply: false`, `metering.guardrails.enabled: false` with default `action: alert`, and `diagnostics.active_probes: false` / `diagnostics.alerts: false`). Opt-in Fail-Closed circuit breaking (`action: reject`) rejects only the tripped pool/proxy target on multi-target routes (preserving `DIRECT`) or the tripped `pinned` route plus active connection close, records a top domain/process evidence snapshot, never falls back to `DIRECT`, and supports TTL expiry or manual `hoopa breaker reset <target>`.
- **Outage checks require at least two independent probe targets.** Both scheduled checks and manual `health check --outage` rounds require direct HTTP `200` or `204` responses from at least two independent targets before probing route candidates. Direct checks follow zero redirects. With `health.outage.allow_loopback_targets: false` (the default), Hoopa rejects loopback targets and rejects loopback or unspecified peer IPs at dial time. Loopback targets can be enabled explicitly for local fixtures.
- **External webhook channels are opt-in.** The `0600` file `config/notify.yaml` stores only references for webhook URLs, signing secrets, and headers. Use `url_file`, `secret_file`, and `headers_file` as applicable to point to separate, owner-only `0600` files. Both alert deliveries and test sends follow zero redirects and redact secrets (and Ring keys, auth URLs, raw endpoints, and private identifiers) from stdout, stderr, logs, and event history. See the [v0.2 notification schema](specs/002-metering-health-alerts/contracts/config-schemas-v2.md) and [v1.0 Ring notification redaction](specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md#notification-scopes-and-redaction).

### What the reports measure

- **Usage** totals come from cumulative Mihomo byte counters and separate proxied, `DIRECT`, and unattributed traffic. `by-route` keeps inbound entry-route attribution while `by-pool` attributes outbound strategy groups (`hoopa-pool::*` / `hoopa-route::*` / `DIRECT`). Terminal output defaults to human-readable units (`KiB`/`MiB`/`GiB`) with `UP / DOWN / TOTAL / CONNS` (`observed_conns` sampled from observed connections; pass `--raw-bytes` for exact integers, while `--json` preserves the `v1` raw-byte contract). External routes report `unknown` with reason `external_route`. Core replacement and daemon downtime are recorded as explicit gaps such as `core_replaced_tail` and `daemon_downtime`. Ring Peer, Gate, and Relay counters remain strictly separate from Mihomo subscription totals so shared traffic is never double-counted.
- **Quota** estimates keep provider-reported usage separate from `raw_local_delta_bytes`. Unknown sharing status (the default) and explicit `hoopa sub add --shared true` both yield `local_delta_is_lower_bound: true`. Use `--shared false` to declare single-device use. When provider `Subscription-Userinfo` is unavailable, optional local monthly budgets under `metering.guardrails.local_monthly_budgets` can provide warning/critical alerts.
- **Health** reports plan quota, subscription refresh health, live node availability, and Ring transport health independently across subscriptions, routes, named pools (`pool_outage`), and Ring peers. Without qualifying probe evidence, node availability is `unknown` with reason `no_probe_evidence`. A failed refresh preserves the last valid cached subscription.

## Why Hoopa?

Desktop GUI proxy clients such as Clash Verge Rev excel at single-user desktop workflows, while ad-hoc single-port CLI scripts break down once you run multiple terminals, containers, background tasks, or concurrent coding workflows across headless Linux SSH servers and macOS workstations.

Hoopa bridges that gap by combining:

- **Official unmodified data planes & lean optional plugin** — no custom core forks or binary lock-in; orchestrates official unmodified Mihomo `v1.19.36` and existing external proxies in a lightweight Go `1.27.4` binary with zero Tailnet dependencies, plus the optional on-demand `hoopa-ring` companion plugin when private Tailnet access is needed.
- **First-class logical routes** — unify existing external proxies, multiple Mihomo subscriptions/listeners, named outbound pools, and optional `hoopa-ring` peer routing under one route table so concurrent sessions use independent exits without interfering with one another.
- **Fail-Closed safety** — layered config compilation with pre-apply validation and runtime rollback; pinned routes and protected Ring matches fail explicitly instead of silently falling back to `DIRECT` or another region, and Ring enforces 3 default-off switches, persistent `lockdown`, and zero-reload toggles.
- **Terminal-first & tool-agnostic ergonomics** — instant per-terminal session proxy toggling (`on` / `switch` / `off` with exact state restoration), copy-ready snippets for shells, Node, Docker, dotenv/IDEs, and reusable `exec` wrappers, plus user-configurable `env.profiles` with zero vendor lock-in.

## Architecture

```text
  [Upstream Sources]     Multiple Mihomo Subscriptions  +  External Proxies  +  Optional hoopa-ring (Tailnet)
          │
          ▼
  [Policy Compiler]      Local Whitelist/Reject/Blacklist + GFWList + Controlled Rule-Sets
                         Named Pool DAG + Ring Protected Prefix & Aliases (mihomo -t · Fail-Closed · Rollback)
          │
          ▼
  [Data Plane]           Official Unmodified Mihomo v1.19.36 (Rule & Pinned Listeners)
                         + External Proxy Passthrough
                         + Optional On-Demand hoopa-ring (tsnet Peer TCP · Inbound Gates · Opt-In Peer Relay)
          │
          ▼
  [Hoopa Control Plane]  Lightweight Go 1.27.4 Binary (0 tailscale.com deps):
                         CLI · User Daemon · Authenticated Loopback Control API (/v1/* & /v2/ring/*)
                         SQLite v2 Metering · Health Checks · Layered Diagnostics · Ring Coordinator · Alerts
          │
          ▼
  [Clients]              Shell env · Extensible Launch Profiles · JSON / NDJSON · Optional hoopa.nvim / TUI
```

## Planned releases

> **Project status** — This branch implements the `v1.0` milestone (`006-hoopa-ring-cross-platform`) on top of `v0.1`–`v0.3`: dual-platform Linux (`amd64`, `arm64`) and macOS (`arm64`, `amd64`) parity, the optional on-demand `hoopa-ring` companion plugin with three default-off security switches, layered Ring diagnostics, SQLite v1→v2 telemetry isolation, and the safe v0.3 legacy migration interlock. Native platform support is claimed only for OS/architectures verified natively under Tier 3; opt-in Tier 4 live Tailnet checks are reported separately.

| Release | Focus |
| --- | --- |
| **[v0.3](docs/ROADMAP.md#v03--extensible-profiles-layered-diagnostics--userspace-tailscale)** | Historical milestone: generic launch profiles & `env.profiles`, layered `doctor`, and initial external `tailscaled` orchestration (retired in v1.0 via safe migration interlock). |
| **[v1.0](docs/ROADMAP.md#v10--hoopa-ring-optional-plugin-security-controls-diagnostics--linuxmacos-parity)** | Optional on-demand `hoopa-ring` plugin (`hoopa ring`), 3-switch security controls & lockdown/schedules, L0–L6 + Relay diagnostics, v0.3 migration interlock, and Linux/macOS dual-platform parity. |
| **[Future](docs/ROADMAP.md#future--optional-extensions)** | Optional native Windows support, thin `hoopa.nvim` Neovim client, standalone Go TUI, and lightweight Web console. |

See [docs/ROADMAP.md](docs/ROADMAP.md) for detailed deliverables and release exit criteria.

## Non-Goals

- Forking or patching Mihomo or Tailscale forwarding cores, or linking `tailscale.com` into the core `hoopa` binary.
- Providing Tailnet Exit Nodes, subnet routing (`accept_routes`), public Tailnet Funnel, host TUN/VPN interfaces, or automatic external `tailscaled` orchestration.
- Building a heavyweight desktop GUI (Electron / Tauri).
- Hardcoding personal/vendor tool integrations, implementing AI provider APIs, or owning application credentials.
- Silently falling back to `DIRECT` or another route when a pinned exit or protected Ring match fails, or auto-waking a `stopped` Ring on ordinary proxy traffic.

## Documentation & Contributing

- [Product Requirements Document (English)](docs/PRD.md) · [顶层产品需求文档（简体中文）](docs/PRD.zh-CN.md)
- [Product Roadmap (English)](docs/ROADMAP.md) · [产品路线图（简体中文）](docs/ROADMAP.zh-CN.md)
- [Linux SSH & macOS Setup and Migration (English)](docs/LINUX-SSH.md) · [安装与迁移指南（简体中文）](docs/LINUX-SSH.zh-CN.md)
- [Recovery Guide (English)](docs/RECOVERY.md) · [故障恢复指南（简体中文）](docs/RECOVERY.zh-CN.md)
- [Contributing & Development Guidelines (English)](CONTRIBUTING.md) · [贡献与开发规范（简体中文）](CONTRIBUTING.zh-CN.md)
- [Security Policy](SECURITY.md) · [AI Agent Repository Guidelines](AGENTS.md)
- [简体中文 README](README.zh-CN.md)

Before committing locally, enable the repository's Git guardrail hooks:

```sh
git config core.hooksPath .githooks
```

## License

Hoopa's code is released under the [MIT License](LICENSE).

<img src="assets/icon.png" width="48" height="48" align="left" alt="Hoopa emblem with curved horns, a forehead ring and a red flame">

The [icon](assets/icon.png) and [banner](assets/banner.webp) are [unofficial Pokémon fan art by Pory Atlas](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/docs/ARTWORK.md#hoopa). The source specifies no reuse license for either image. The MIT license does not cover the character.

The WebP banner is a compressed version of the [original PNG](https://github.com/poryatlas/poryatlas/blob/fd65c8c0832ef86fd9b7f7397616969817ee696d/assets/banners/hoopa.png) and retains the full 2172 × 724 image. The [standard SVG](https://github.com/poryatlas/poryatlas/blob/faef3e520bc75c57fa13937e981eac817a015389/assets/hoopa.svg) keeps the horns and forehead ring distinct at 48 px. We exported it with `rsvg-convert` at 512 × 512 px to match the [previous icon](https://github.com/poryatlas/Hoopa/blob/ffc4ce7d9648ac224d2ecdc50ca864a04036df3b/assets/icon.png).
