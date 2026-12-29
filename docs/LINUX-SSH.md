# Install and migrate on Linux over SSH

English · [简体中文](LINUX-SSH.zh-CN.md) · [README](../README.md) · [Recovery](RECOVERY.md)

Keep the old proxy, its configuration and a second SSH session available until you have tested a return to the old setup. Use a normal account. Start with unused ports and a fresh workspace. Choose the examples for your scenario.

For an existing v1 installation, back up private declarations first. Compare the CLI and daemon revisions with `hoopa version --verbose`. Older daemons can omit the new fields. Treat missing evidence as unknown. Never copy runtime state into an unrelated workspace or run two daemons against the same state.

## Choose a workspace and tools

Follow the [binary installation and backup instructions](../README.md) or build the branch locally. Keep the archive, matching checksums and previous executable. Run `uname -m` on the **target** host.

| Host | Hoopa archive | Optional upstream archives for offline installation |
| --- | --- | --- |
| x86_64 | `hoopa-linux-amd64.tar.gz` | `mihomo-linux-amd64-v1.19.36.gz`, `tailscale_1.106.6_amd64.tgz` |
| aarch64 | `hoopa-linux-arm64.tar.gz` | `mihomo-linux-arm64-v1.19.36.gz`, `tailscale_1.106.6_arm64.tgz` |

Put the intended `hoopa` on PATH. In each trial shell, use the same absolute path to a new private workspace. Omit the export to use the standard XDG directories. A separate workspace isolates Hoopa files. Shell startup files, the user service name and network ports are still shared.

```sh
export HOOPA_HOME="$HOME/.local/share/hoopa-trial"
hoopa version --verbose --offline
hoopa setup --scenario external --dry-run
hoopa setup --scenario external
hoopa config show
hoopa deps check --offline
```

`setup` preserves existing configuration. Use `hoopa setup --interactive --dry-run` to rehearse the prompts, or pass flags for scripts. A scenario chooses dependency checks. You still declare routes, choose the Tailscale mode and authorize any login separately.

| Scenario | What to prepare |
| --- | --- |
| `auto` (default) | Infer from declared routes and Tailscale mode. An empty workspace has no required tools. |
| `external` | An existing proxy. No managed core or daemon is needed for session injection. |
| `managed` | Official Mihomo. Use `hoopa core geodata check` if your rules need GeoData. |
| `gate` | Official matched Tailscale CLI and daemon for userspace ingress. |
| `outbound` | Both the pair and Mihomo for a userspace exit, with or without Gates. |
| `host` | The Tailscale CLI and an existing host daemon. Confirm operator permissions before managing Serve. |

Check system tools first with `hoopa deps check --scenario outbound --strict`, substituting your scenario. Exit 3 means a required binary failed inspection or a live daemon report could not be verified. Only install what you need. For example, preview `hoopa setup --scenario outbound --install-deps --dry-run`. Removing `--dry-run` permits official downloads and workspace selection.

For an offline transfer, fetch the matching [Mihomo release](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) and [Tailscale stable package](https://pkgs.tailscale.com/stable/) on a connected machine. Copy the archives intact. Set `arch` to `arm64` instead for aarch64.

```sh
arch=amd64
hoopa deps list
hoopa deps install mihomo --file "mihomo-linux-${arch}-v1.19.36.gz" --dry-run
hoopa deps install mihomo --file "mihomo-linux-${arch}-v1.19.36.gz"
hoopa deps install tailscale --file "tailscale_1.106.6_${arch}.tgz"
hoopa deps check --scenario outbound --offline --strict
```

Explicit executable paths take priority over managed selections, then PATH. For an upgrade, stage with `hoopa deps update mihomo --no-select`, inspect `hoopa deps list`, then select with `hoopa deps use mihomo --release 1.19.36`. Versions are pinned in Hoopa. Selection affects the next launch. Compare disk and running versions before restarting. Preview `hoopa deps rollback mihomo --dry-run` or return to PATH using `hoopa deps use mihomo --release path`. The same commands accept `tailscale`. Keep the prior version until acceptance. See the [dependency contract](../specs/005-linux-ssh-readiness/contracts/deps.md) for checksums, cleanup and interruption behavior.

## Start alongside the old setup

An existing local HTTP proxy can be used immediately. Replace the example port with its actual port.

```sh
hoopa route add previous --type external --url http://127.0.0.1:28080
hoopa env resolve previous --json
hoopa run previous -- /bin/true
```

The last command checks process launch only. For a reversible Bash trial use `eval "$(hoopa env init bash)"`, then `hoopa-env on previous` and `hoopa-env off`. To opt into persistent integration, preview `hoopa setup --shell bash --dry-run` before repeating without the preview flag. Zsh and Fish are also supported. Back up the startup file first. Inspect any existing Hoopa block if setup refuses to change it.

For managed routes or Gates, review `hoopa config show` and `ss -ltn`. The daemon and Mihomo controller default to loopback ports 17890 and 19090. Reserve separate route and userspace guard ports too (guard default 10855). If needed, change settings **before** starting. These changes affect declarations on disk.

```sh
hoopa config set daemon.listen 127.0.0.1:27890 --dry-run
hoopa config set daemon.listen 127.0.0.1:27890
hoopa config set core.controller_listen 127.0.0.1:29090
hoopa config set --help
```

Run one daemon per workspace. Keep `hoopa daemon run` in a persistent terminal for the trial. Alternatively, if the account has no conflicting unit and you want a user service, inspect `hoopa service render systemd` privately and run the following.

```sh
hoopa service install --dry-run
hoopa service install
hoopa service status
hoopa service start
hoopa deps check --json
```

`setup --service` also installs the unit without enabling or starting it. If `manager=unavailable`, use the foreground method and check the user bus with your administrator. Compare CLI and daemon path IDs. The unit uses its own PATH. Prefer managed tools or set an absolute path with `hoopa config set core.binary "$mihomo_path"`. See `hoopa tailscale userspace set --help` for both Tailscale paths. Use `hoopa service enable` only for future user-manager startup. Check `linger` and host policy before relying on SSH logout survival or pre-login startup. Hoopa leaves linger unchanged.

## Rehearse publication and undo without a subscription

In an isolated trial with Mihomo and the daemon, try a reject-only listener on two free ports. Review **all** pending changes before each apply. No usable exit is expected here.

```sh
hoopa route add rehearsal --type rule-routed --port 28191 --rule-mode rules --default-target REJECT
hoopa apply --dry-run
hoopa apply
hoopa route update rehearsal --port 28192
hoopa apply --dry-run
hoopa apply
hoopa rollback list
hoopa rollback diff previous
hoopa rollback previous
hoopa env resolve rehearsal --json
hoopa apply --dry-run
```

Expect the runtime to return to 28191 and the last preview to propose 28192 again. Reconcile the disk declaration before publishing further changes. To retire the rehearsal, remove it with `hoopa route remove rehearsal` and review the next dry run. Bare `rollback` revalidates the last known good version, which may already be active. Failed activation retains its own recovery path. Set `snapshot` to a retained ID and inspect `hoopa rollback diff "$snapshot"` before `hoopa rollback --to "$snapshot"`. Recovery checks current restrictions and references. It cannot restore expired Gate leases or clear breakers.

## Connect a private network

Only continue on an authorized test Tailnet. Use a fresh userspace identity. For an existing installation first inspect `hoopa tailscale show` and `hoopa gate list` privately. Avoid changing modes while leases exist.

```sh
hoopa tailscale userspace set --hostname hoopa-trial
hoopa tailscale mode set userspace
```

**Gate only.** Run `hoopa tailscale login` (also `hoopa gate login`), follow the private authorization prompt and check `hoopa gate status`. Login opens no Gate. With permission to share a running loopback service, review the Tailnet access policy, target, port and expiry, then open one mapping.

```sh
hoopa gate open demo --target 127.0.0.1:8080 --proto tcp --port 18080 --ttl 5m
hoopa gate audit --json
```

Verify from a second authorized device before closing with `hoopa gate close demo`. Audit again. Hoopa schedules removal of background Serve mappings. A crash can extend access beyond TTL while Serve survives. Check `verified` and `cleanup_pending` even with zero active leases. Use `hoopa gate reap` for due cleanup. Arrange an independent cutoff for hard deadlines.

**Outbound only.** After choosing userspace mode, enable outbound, declare an actual listener and publish. A pool alone has no port. Authorize login if required. Without an Exit Node, test a permitted private destination.

```sh
hoopa tailscale userspace set --outbound true
hoopa route add private-net --type pinned --port 28181 --tailscale default
hoopa apply --dry-run
hoopa apply --json
hoopa tailscale login
hoopa tailscale status
hoopa status --require-ready --route private-net --json
hoopa doctor --route private-net
```

**Both.** Start with outbound, then open the Gate on that same identity. Close it and verify outbound still works. Do not run system-wide Tailscale login or a global Serve reset.

Read `data.readiness` on apply and `data.routes[].readiness` on status. Check listener ownership, dependencies, authentication, outbound and eligible candidates separately. A mixed selection can be `partial`. Check `hoopa groups` before using it. Missing tools or login can leave the listener available and the exit blocked. A successful publication can carry `gate_reconcile_error`.

`hoopa apply --require-ready --route private-net` still publishes **all** pending changes. Exit 6 can accompany `ok=true` after publication. Recheck status before retrying. Strict checks require `ready` for the selected scope. Offline and unknown evidence cannot certify it. Local readiness cannot prove the destination or the client path. `doctor --tailscale` requests a network check unless used with `--offline`.

## Acceptance before retiring the old setup

For a source checkout, run `go test -mod=vendor -race -run '^TestDeps' ./internal/deps/... ./internal/cli ./internal/daemon` for targeted offline coverage. Follow the [verification guide](../README.md) for full Tier 1 fixtures and Tier 2 isolated official Mihomo checks.

The following manual checks still need separate authorization, test accounts and approved destinations. Record each Tier 3 result only after running it. Keep raw data private.

1. **Subscriptions and isolation.** Place an authorized URL in a private 0600 file and set `url_file` to its path. Run `hoopa sub add trial --url-file "$url_file"`, then `hoopa route add isolated --type pinned --sub trial --port 28182`. Review `hoopa apply --dry-run`, publish and inspect `hoopa status --require-ready --route isolated`. Run `hoopa sub update trial` and review again. On a controlled refresh failure, confirm the old cache remains. With a deliberately unavailable test upstream, confirm refusal without DIRECT or a different exit.
2. **Actual traffic.** Set `target` to a permitted HTTPS endpoint with known expected output. Run `hoopa run isolated -- curl -qfsS --noproxy '' --max-time 15 "$target"`. Verify the observed exit or server-side path. In another shell keep a stream on `previous` while switching only `isolated`. Confirm no interruption. Repeat on `private-net` with a private target.
3. **Gate expiry.** From the second device, test the authorized node on port 18080 during and after the lease. Repeat with graceful shutdown. In a disposable lab, interrupt only the trial daemon, let TTL pass, restart it and audit. Verify removal remotely and preserve unrelated host mappings. Treat unknown audit results as unresolved.
4. **Notifications and accounting.** Inspect `hoopa notify channels`, `hoopa events list --state open` and `hoopa usage --window month`. Set `channel` to a configured test channel. With recipient approval, run `hoopa notify test "$channel"`, induce and resolve a test incident and verify receipt. After repair preview `hoopa notify replay --dry-run`. Use `--apply` only for approved eligible deliveries. Check the event ledger. With the daemon stopped, exercise `hoopa telemetry check` and `hoopa telemetry backup`. Use only a disposable damaged copy for the [restore drill](RECOVERY.md). Verify gaps and unchanged breaker restrictions.
5. **Logout and reboot.** On an approved test host, preview `hoopa config set core.startup restore --dry-run`, then run `hoopa config set core.startup restore`. Verify a healthy publication, reconnect after SSH logout, then test a real reboot. Check `hoopa service status`, `hoopa core status` and `hoopa status --json`. A missing verified core gets at most one startup attempt. Repeat after `hoopa core stop` and confirm it stays stopped. Use `hoopa config set core.startup manual` to return to manual recovery.
6. **Cutover and return.** Move one session first. Test `hoopa-env off` and restart the old setup independently before retiring its scripts. To withdraw Hoopa, close and audit Gates, stop the core with `hoopa core stop`, then stop a foreground daemon with `hoopa daemon stop`. For a trial user unit, run `hoopa service stop`, `hoopa service disable` and `hoopa service uninstall` in order. Keep backups until usage, refresh, alerts and recovery have passed.

Preview `hoopa diagnostics --json` locally before sharing any evidence. Record versions, scenario, expected versus observed behavior and sanitized errors. Omit login links, URLs, identities, environment dumps, raw logs and databases. See [recovery steps](RECOVERY.md) and the [acceptance matrix](../specs/005-linux-ssh-readiness/design.md).
