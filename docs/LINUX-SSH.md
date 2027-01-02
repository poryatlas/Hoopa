# Install and migrate on Linux SSH & macOS

English · [简体中文](LINUX-SSH.zh-CN.md) · [README](../README.md) · [Recovery](RECOVERY.md)

Keep your old proxy, its configuration, and a second SSH session available until you have verified a clean return to the old setup. Use a normal unprivileged account (zero root, TUN, or VPN driver privileges required). Start with unused ports and a fresh workspace. Choose the sections that match your workflow.

For an existing installation, back up private declarations first. Compare the CLI and daemon revisions with `hoopa version --verbose`. Never copy runtime state (including legacy `tailscaled.state`) into an unrelated workspace or run two daemons against the same workspace.

## Choose a workspace and tools

Follow the [binary installation and backup instructions](../README.md#install-a-prebuilt-binary) or build locally with Go `1.27.4` (`GOWORK=off`). Keep the archive, matching checksums, and previous executable. Run `uname -sm` on the **target** host.

| Target host | Hoopa archive | Optional official Mihomo | Optional `hoopa-ring` companion plugin |
| --- | --- | --- | --- |
| Linux `x86_64` (`amd64`) | `hoopa-linux-amd64.tar.gz` | `mihomo-linux-amd64-v1.19.36.gz` | `hoopa-ring-linux-amd64.tar.gz` |
| Linux `aarch64` (`arm64`) | `hoopa-linux-arm64.tar.gz` | `mihomo-linux-arm64-v1.19.36.gz` | `hoopa-ring-linux-arm64.tar.gz` |
| macOS Apple Silicon (`darwin/arm64`) | `hoopa-darwin-arm64.tar.gz` | `mihomo-darwin-arm64-v1.19.36.gz` | `hoopa-ring-darwin-arm64.tar.gz` |
| macOS Intel (`darwin/amd64`) | `hoopa-darwin-amd64.tar.gz` | `mihomo-darwin-amd64-v1.19.36.gz` | `hoopa-ring-darwin-amd64.tar.gz` |

Put the intended `hoopa` binary on `PATH`. In each trial shell, export the same absolute path for a new private workspace (or omit `HOOPA_HOME` to use standard XDG directories on Linux or private user directories on macOS). A separate workspace isolates Hoopa files, while shell startup files, Linux user service names, and network ports remain host-shared.

```sh
export HOOPA_HOME="$HOME/.local/share/hoopa-trial"
hoopa version --verbose --offline
hoopa setup --scenario external --dry-run
hoopa setup --scenario external
hoopa config show
hoopa deps check --offline
```

`setup` preserves existing configuration. Use `hoopa setup --interactive --dry-run` to rehearse prompts, or pass flags in scripts.

| Workflow | What to prepare |
| --- | --- |
| `external` | An existing local or corporate proxy. No managed Mihomo core or daemon is needed for shell `env` injection. |
| `managed` | Official unmodified Mihomo `v1.19.36` (`hoopa deps install mihomo`). Run `hoopa core geodata check` if your rules require GeoData. |
| `hoopa ring` (optional private Tailnet) | Install the release-matched `hoopa-ring` companion plugin on demand via `hoopa deps install hoopa-ring`. Standalone inbound Gates, approved inbound services and standalone Peer Relay work without Mihomo. Outbound proxy routes also need Mihomo. |

Check official Mihomo first with `hoopa deps check --scenario managed --strict`, and check `hoopa-ring` separately with `hoopa deps check hoopa-ring --strict` when using Ring. Exit `3` means a required binary failed integrity, architecture, or version inspection, or could not be verified. Only install what you need.

For an air-gapped or offline transfer, fetch the matching [Mihomo `v1.19.36` archive](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) and the paired `hoopa-ring` archive from the matching [Hoopa Release](https://github.com/poryatlas/Hoopa/releases) on a connected machine, then copy both archives intact. Set `os` (`linux` or `darwin`) and `arch` (`amd64` or `arm64`) for your host:

```sh
os=linux
arch=amd64
hoopa deps list
hoopa deps install mihomo --file "mihomo-${os}-${arch}-v1.19.36.gz" --dry-run
hoopa deps install mihomo --file "mihomo-${os}-${arch}-v1.19.36.gz"
hoopa deps install hoopa-ring --file "hoopa-ring-${os}-${arch}.tar.gz" --dry-run
hoopa deps install hoopa-ring --file "hoopa-ring-${os}-${arch}.tar.gz"
hoopa deps check --scenario managed --offline --strict
hoopa deps check hoopa-ring --offline --strict
```

For Mihomo, explicit executable paths take priority over managed selections, then `PATH`; use `hoopa deps update mihomo --no-select`, `hoopa deps use mihomo --release 1.19.36`, or `hoopa deps rollback mihomo --dry-run`. For `hoopa-ring`, Hoopa strictly enforces release-matched, checksum-verified managed copies (`hoopa deps install|check|upgrade|prune hoopa-ring`) and never falls back to unverified executables on `PATH`. See the [dependency contract](../specs/005-linux-ssh-readiness/contracts/deps.md) and [Ring CLI contract](../specs/006-hoopa-ring-cross-platform/contracts/cli-and-exit-codes-v6.md#migration-dependencies-and-route-edits).

## Start alongside the old setup

An existing local HTTP proxy can be used immediately. Replace the example port with its actual port.

```sh
hoopa route add previous --type external --url http://127.0.0.1:28080
hoopa env resolve previous --json
hoopa run previous -- /bin/true
```

The last command checks process launch only. For a reversible Bash trial use `eval "$(hoopa env init bash)"`, then `hoopa-env on previous` and `hoopa-env off`. To opt into persistent shell integration, preview `hoopa setup --shell bash --dry-run` before repeating without `--dry-run` (Zsh and Fish are also supported). Back up your shell rc file first.

For managed routes or Ring, review `hoopa config show` and check active loopback ports (`ss -ltn` on Linux; `lsof -nP -iTCP -sTCP:LISTEN` on macOS). The daemon and Mihomo controller default to loopback ports `17890` and `19090`. Reserve distinct route ports (and an explicit UDP port in `1024-65535` if enabling Peer Relay). Change listen addresses **before** starting the daemon:

```sh
hoopa config set daemon.listen 127.0.0.1:27890 --dry-run
hoopa config set daemon.listen 127.0.0.1:27890
hoopa config set core.controller_listen 127.0.0.1:29090
hoopa config set --help
```

Run one daemon per workspace. Keep `hoopa daemon run` in a persistent terminal (`tmux`/`screen` on SSH, or a dedicated terminal tab on macOS). On Linux, if you prefer a `systemd --user` service and have no conflicting unit, inspect `hoopa service render systemd` privately first:

```sh
hoopa service install --dry-run
hoopa service install
hoopa service status
hoopa service start
hoopa deps check --json
```

`setup --service` installs the Linux user unit without enabling or starting it. If `manager=unavailable`, use foreground `hoopa daemon run` and check the user bus with your administrator. Compare CLI and daemon path IDs because the unit uses its own `PATH`. Use `hoopa service enable` only for future user-manager startup. Check `linger` and host policy before relying on SSH logout survival or pre-login startup; Hoopa leaves `linger` unchanged.

### macOS client & host workflow notes

- **Foreground supervision**: Run `hoopa daemon run` in a persistent terminal session. Hoopa does not install or modify macOS `LaunchAgent` plists automatically.
- **Native verification & zero-CGO security checks**: Hoopa verifies official thin Mach-O Mihomo binaries (`mihomo-darwin-arm64-v1.19.36.gz` / `mihomo-darwin-amd64-v1.19.36.gz`), enforces APFS no-follow `0700`/`0600` permissions, enforces `<= 103`-byte short UDS runtime paths (`LOCAL_PEERCRED` / `LOCAL_PEERPID`), and verifies TCP/UDP listener ownership via zero-CGO `libproc` and `kqueue`.
- **Controlled Mihomo restart vs. zero-restart Ring toggles**: In v1.0 on macOS, same-PID Mihomo reload is deferred — ordinary core topology edits perform a verified controlled Mihomo restart with automatic LKG rollback on failure. Toggling `hoopa ring` capabilities (`outbound`, `inbound`, `relay`, `stopped`, `lockdown`) or restarting `hoopa-ring` **never restarts Mihomo** because Mihomo stays bound to the daemon's stable local TLS bridge.
- **Coexistence with macOS Tailscale desktop app**: `hoopa-ring` operates entirely in user space with its own isolated `state/ring/node/` identity and never touches the system Tailscale app or host network extensions.
- **Peer Relay sleep guard**: Enabling `hoopa ring relay` requires proven OS pre-sleep 3-way revocation. On any macOS or Linux host where the pre-sleep barrier cannot be verified, Hoopa refuses Relay activation with `relay_suspend_guard_unavailable` (exit `6`) rather than risking stale UDP forwarding across sleep.

## Rehearse publication and undo without a subscription

In an isolated trial with Mihomo and the daemon running, try a reject-only listener on two free ports. Review **all** pending changes before each apply.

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

Expect the runtime to return to `28191` and the final dry-run to propose `28192` again. Reconcile disk declarations before publishing further changes, or remove the trial route with `hoopa route remove rehearsal`. Bare `hoopa rollback` revalidates the last known good snapshot. Rollbacks enforce current restrictions: they cannot resurrect expired Ring Gates, clear persistent `lockdown`, or load legacy v0.3 `DIRECT` coexistence snapshots.

## Connect a private Tailnet with `hoopa ring`

Only proceed on an authorized Tailnet. First verify the companion plugin with `hoopa deps check hoopa-ring --strict`. Use a fresh Ring identity for a new workspace. Keep an existing verified binding when adding a service. For inbound-only use, skip the outbound route setup and follow [the service and HTTPS tutorial](#approve-a-ring-service-or-preview-a-temporary-https-gate).

Create a minimal `0600` `$HOOPA_HOME/config/ring.yaml` (`schema_version: v2`, defaulting to `stopped` with all three switches off; see the [full Ring v2 schema](../specs/006-hoopa-ring-cross-platform/contracts/config-schemas-v6.md#ring-yaml-v2)):

```yaml
schema_version: v2
node:
  hostname: hoopa-trial
  identity_mode: persistent
  magic_dns_suffix: lab-example.ts.net
outbound:
  enabled: false
  aliases:
    db.corp.internal: n-db
inbound:
  enabled: false
  default_ttl: 2h
  max_ttl: 12h
  allow_peers: [n-admin]
  presets:
    ssh:
      target: "127.0.0.1:22"
      port: 2222
      ttl: 1h
relay:
  enabled: false
schedule:
  timezone: UTC
  max_session: 12h
```

**1. Configure Ring routes & publish once** (switching Ring capabilities afterward triggers zero Mihomo reloads):

```sh
# Option A: automatic split-routing on an existing rule-routed daily port
hoopa route set daily --ring auto --ring-domain db.corp.internal

# Option B: dedicated Fail-Closed pinned route (requires no proxy subscription)
hoopa route add private-net --type pinned --port 28181 --target ring

hoopa apply --dry-run
hoopa apply
```

**2. Enroll once & enable outbound (`Reach`)**:

```sh
hoopa ring up --mode outbound-only --for 1h
# If up returns needs_login (exit 6), complete the interactive sign-in:
hoopa ring login
hoopa ring status --require-ready --json
hoopa ring peers --json
```

Open the one-time URL from the terminal. After browser sign-in, verify and confirm the displayed Tailnet StableID and MagicDNS suffix to bind the workspace and apply the requested outbound policy. For direct login or login without a TTY, see [first-time Ring login](../README.md#first-time-ring-login).

Test an authorized peer through `daily` (`ring: auto` or `hoopa select daily ring`) or `private-net` (`pinned`), then diagnose the end-to-end path with zero-payload L6 TCP verification (spacing repeat probes to the same peer by `>= 30s` per the active probe budget):

```sh
hoopa ring ping db --method disco --samples 5 --json
hoopa ring doctor --peer db.corp.internal --port 22 --route daily --json
```

**3. Open a time-bounded loopback TCP Gate (`Expose`)**:
Inbound Gates require literal loopback targets (`127.0.0.1:<port>` or `[::1]:<port>`), mandatory bounded TTL (`1m..12h`), and at least one non-empty `WhoIs` source allowlist layer (global, preset, and CLI layers combine by strict intersection). Hoopa strictly forbids exposing its own Control API, managed Mihomo proxy/controller/DNS ports, or Relay ports.

```sh
hoopa ring inbound enable --for 1h
hoopa ring open ssh --ttl 30m --json
# Or ad hoc loopback target:
hoopa ring open demo --target 127.0.0.1:8080 --port 18080 --allow-peer n-admin --ttl 15m --json
hoopa ring list --json
hoopa ring extend demo --ttl 30m
hoopa ring audit --json
hoopa ring close demo
```

When a Gate expires or closes — or if `hoopa daemon` dies unexpectedly — `hoopa-ring` closes the listener and terminates active Gate streams within `<= 2s` (and exits autonomously within `<= 15s` if daemon liveness stops).

**4. Opt-in private Peer Relay (`Relay`) — optional on hosts with a reachable UDP port**:
Configure an explicit `relay.port` (`1024-65535`) in `config/ring.yaml`, grant `tailscale.com/cap/relay` on your Tailnet, and toggle Relay independently (even in `relay-only` mode without Mihomo):

```sh
hoopa ring relay on --for 30m
hoopa ring relay status --json
hoopa ring relay off
```

Exit Nodes are explicitly **not supported**; public internet egress remains on Hoopa's proxy subscriptions.

**5. Emergency lockdown & safe recovery**:

```sh
hoopa ring lockdown   # immediately revokes all 3 switches, tears down flows/Gates/Relay, reaps plugin, persists lock
hoopa ring status --json
hoopa ring unlock     # clears lock into durable stopping protection; Ring stays stopped until explicit up
```

## Approve a Ring service or preview a temporary HTTPS Gate

Use the matching [007 development build](../specs/007-ring-https-services/spec.md) of both programs. These examples use synthetic IDs. Keep an independent management session and any working application routes. Choose **one** of the following lifetimes. Both support TCP and HTTPS.

**Before authorizing HTTPS**, verify the bound Ring node, its exact eligible MagicDNS name, the administrator's HTTPS setting, the actual source Peer StableID and a Tailnet grant to the chosen TCP port. Check `hoopa ring list`, `hoopa ring service list` and `hoopa ring audit` for conflicts. A port in the examples grants no access by itself. Each HTTPS listener forwards to one HTTP loopback target. **Certificate issuance permanently publishes the full hostname in certificate transparency logs.** Access remains private to the Tailnet. Decline by leaving the request unconfirmed. TCP remains the default even on 443 and can pass through an application's own TLS.

### Declare and approve a long-lived service

For a new inbound-only host without a schedule, use this private `config/ring.yaml` (mode `0600`). On a mixed host, merge only the service into the existing inbound block. Preserve all capability switches, schedules and source limits. Replace the example Peer ID and check the actual local application, port and environment. Every configured source layer must match.

```yaml
schema_version: v2
mode: inbound-only
inbound:
  services:
    t3:
      protocol: https
      port: 443
      target: "127.0.0.1:3773"
      allow_peers: [n-example-iphone]
      resume: when-authorized
```

1. Inspect `hoopa ring apply --dry-run --offline` locally. Read-only previews never launch the daemon or plugin, dial the target or request certificates. Offline output cannot authorize access. Run `hoopa daemon run` if needed and leave it in the foreground on macOS.
2. Review `hoopa ring apply --dry-run --json` online, especially the affected services and revocations. Run `hoopa ring apply` to read and commit a fresh plan. To pin a particular review, pass `--desired-digest` and `--expected-revision` from its `data.desired_digest` and `data.committed_revision`. Standalone inbound needs no Mihomo. Follow `global_apply_required` with a reviewed `hoopa apply` for changes involving the core. A configuration commit alone grants no service access.
3. Only if unbound, follow [first-time login](../README.md#first-time-ring-login). Review `hoopa ring service plan t3 --json`. Check the source filters, target proof, identity, stop protection, authorization deadline, rotation and recovery policy. Direct login and manual grants may be time-limited. Only if you intend the configured continuous policy and understand which protections it releases, run bare `hoopa ring up` without overrides. For a scheduled policy wait for the authorized window.
4. Read **a fresh** `hoopa ring service plan t3 --json` after any change. If `plan_digest` is absent, resolve the reported reason. Copy `data.plan_digest`, `expires_at`, `expected_auth_generation`, `expected_service_revision` (including zero) and `fqdn` from this one review into the corresponding shell variables below. Approve renewable access and hostname disclosure separately. For a TCP service use `protocol: tcp` and omit `--confirm-fqdn`.

```sh
hoopa ring service enable t3 --plan-digest "$PLAN_DIGEST" --expires-at "$EXPIRES_AT" \
  --expected-auth-generation "$EXPECTED_AUTH_GENERATION" \
  --expected-service-revision "$EXPECTED_SERVICE_REVISION" \
  --confirm-long-lived --confirm-fqdn "$FQDN"
```

### Choose a temporary HTTPS Gate instead

Use an authorized, free port and an already committed inbound policy. Review the first command, then copy the Gate plan's own values. Run the second command only if you consent to disclosure. Keep all Gate parameters identical. Preparation counts against the TTL, which defaults to two hours and cannot exceed twelve hours from initial opening. Zero is invalid.

```sh
hoopa ring open preview --protocol https --port 8443 --target 127.0.0.1:3000 \
  --ttl 30m --allow-peer n-example-iphone --dry-run --json
```

```sh
hoopa ring open preview --protocol https --port 8443 --target 127.0.0.1:3000 \
  --ttl 30m --allow-peer n-example-iphone --plan-digest "$GATE_PLAN_DIGEST" \
  --expires-at "$GATE_EXPIRES_AT" --expected-auth-generation "$GATE_AUTH_GENERATION" \
  --confirm-fqdn "$GATE_FQDN"
```

### Check progress, stop and recover

- `pending` or `provisioning` means the request was accepted. Check `hoopa ring operation status "$OPERATION_ID"` using `data.operation_id`. Use `hoopa ring operation cancel "$OPERATION_ID"` to cancel unfinished work. Cancellation of a pending service leaves it paused. For a completed operation check the actual result. After a lost reply inspect current status before retrying. Reuse a request ID only for identical inputs.
- Verify `hoopa ring service status t3` or `hoopa ring list`. Check the listener and certificate separately. A valid certificate can remain usable during `renewal_degraded`. For T3, verify the original server offers a web UI and supports remote pairing. Keep existing pairings. Add a direct route only as needed, then verify the same environment ID, path, session and reconnect on each client. A working hosted page or Connect path alone cannot prove direct Ring access. Never paste a pairing secret into Ring.
- `hoopa ring close preview` closes one temporary Gate. **`hoopa ring close --all`, `down`, disabling inbound, switching out of inbound mode and `lockdown` persistently pause services.** To stop just one service use `hoopa ring service pause t3`. To retire its approval use `hoopa ring service disable t3`. If a durable stop is unconfirmed, keep access blocked and check the state before restart.
- The default `resume: manual` requires explicit recovery. `when-authorized` permits renewal only while the host is awake and all grants, identity, target and certificate checks hold. It cannot override a pause or an expired authorization. For a paused service with a valid approval review `hoopa ring service plan t3 --json` again and use the **new** fields below. A disabled service requires a new approval. Neither enable nor resume calls `ring up`.

```sh
hoopa ring service resume t3 --plan-digest "$NEW_PLAN_DIGEST" --expires-at "$NEW_EXPIRES_AT" \
  --expected-auth-generation "$NEW_AUTH_GENERATION" --expected-service-revision "$NEW_SERVICE_REVISION"
```

## Upgrading from v0.3 (`tailscale` / `gate` retired)

Hoopa v1.0 retires v0.3 external `tailscaled` orchestration (`hoopa tailscale`, `hoopa gate`, `hoopa doctor --tailscale`, `config/tailscale.yaml`, host `tailscale serve`, Exit Nodes, subnet routes, and extra native `type: tailscale` Mihomo outbounds). In v1.0, those CLI commands fail closed with exit `3` (`migration_required`) and former authenticated HTTP endpoints return `410 Gone`.

Follow all 4 steps in a maintenance window:

1. **Seal & clean up on the transition v0.3 release**:
   Run `hoopa gate close --all --seal-migration` under your existing v0.3 workspace to seal new Gate opens, close Hoopa-owned Serve mappings, verify clean Serve state, and write the one-time `cleanup_receipt`. Disable legacy autostart (`hoopa service stop && hoopa service disable` if installed), then run `hoopa daemon stop --with-core`.
2. **Install v1.0 `hoopa` and `hoopa-ring`**:
   Replace `hoopa` with v1.0 (keeping `hoopa.previous` for rollback) and install the companion plugin via `hoopa deps install hoopa-ring`.
3. **Preview & apply offline migration**:
   With both old and new daemons stopped, run:
   ```sh
   hoopa ring migrate --dry-run --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
   hoopa ring migrate --apply   --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
   ```
   Supply `--coexistence-route ROUTE=auto|off` for every detected legacy host-coexistence route and `--magic-dns-suffix <tailnet>.ts.net` whenever any route converts to `auto` (otherwise exit `3` `ring_suffix_required`). Any active or unverified legacy Serve exposure blocks migration with zero `--force` bypass.
4. **Publish & enroll fresh Ring identity**:
   Start the v1.0 daemon (`hoopa daemon run` or `hoopa service start` on Linux), run `hoopa apply --dry-run` and `hoopa apply`, then run `hoopa ring up`. If it returns `needs_login`, follow [first-time Ring login](../README.md#first-time-ring-login). Historical `gate` events remain readable via `hoopa events list --scope-kind gate`.

If migration is interrupted or blocked, see [Recovery](RECOVERY.md#recover-an-interrupted-v03-migration).

## Acceptance before retiring the old setup

For a source checkout, run the full dual-module Tier 1 offline gate (`RING_GOMODCACHE="$RING_GOMODCACHE" scripts/offline-gate.sh`) and SC-001 footprint check (`BASELINE_HOOPA="$BASELINE_HOOPA" scripts/bench-footprint.sh`), followed by isolated Tier 2 and native Tier 3 verification per [specs/006-hoopa-ring-cross-platform/quickstart.md](../specs/006-hoopa-ring-cross-platform/quickstart.md).

The following Tier 4 live checks require explicit authorization, test accounts, and approved destinations. Record each result only after running it and keep raw data private:

1. **Subscriptions and Fail-Closed isolation.** Place an authorized URL in a private `0600` file (`url_file`), run `hoopa sub add trial --url-file "$url_file"`, and add `hoopa route add isolated --type pinned --sub trial --port 28182`. Review `hoopa apply --dry-run`, publish, and verify `hoopa status --require-ready --route isolated`. On a controlled refresh failure, confirm cached nodes stay available; with an unavailable test upstream, confirm refusal without falling back to `DIRECT` or another route.
2. **Actual traffic & zero-reload Ring toggles.** Hold an active streaming connection on `previous` or `isolated` while toggling `hoopa ring` between `outbound-only`, `bidirectional`, `stopped`, and `lockdown`. Verify zero dropped frames and unchanged Mihomo PID/reload count. On `daily` (`ring: auto`) and `private-net` (`pinned`), verify authorized peers succeed and unauthorized/revoked targets fail closed with zero host fallback.
3. **Ring Gate expiry & lockdown.** From an authorized second Tailnet device, test an active Gate before and after TTL expiry, during `hoopa ring close`, and during `hoopa ring lockdown`. Confirm unauthorized devices are rejected by `WhoIs` allowlists and forbidden local proxy/control ports cannot be opened.
4. **Notifications and SQLite v2 telemetry.** Inspect `hoopa notify channels`, `hoopa events list --scope-kind ring`, and `hoopa usage --window month`. Confirm Ring bytes never appear in Mihomo subscription usage totals. With recipient approval, run `hoopa notify test "$channel"` and verify redacted webhook delivery. With the daemon stopped, run `hoopa telemetry check` and `hoopa telemetry backup`; practice restores only on a disposable copy per [Recovery](RECOVERY.md).
5. **Logout and reboot (Linux user unit).** On an approved Linux host, preview `hoopa config set core.startup restore --dry-run` before enabling, test SSH logout and reboot, verify `hoopa service status`, `hoopa core status`, and `hoopa ring status`, and confirm that persistent `hoopa ring lockdown` and deliberate `hoopa core stop` are strictly honored across restarts.
6. **Cutover and return.** Move one terminal session first, verify `hoopa-env off`, and confirm the old setup can restart independently before retiring its scripts. To withdraw Hoopa cleanly, run `hoopa ring lockdown` (if Ring was used), then `hoopa daemon stop --with-core` (or `hoopa service stop`, `hoopa service disable`, `hoopa service uninstall` on Linux after `hoopa core stop`).

Preview `hoopa diagnostics --json` locally before sharing any evidence. Record versions, OS/architecture, isolation tier, expected versus observed behavior, and sanitized errors. Omit login links, auth keys, URLs, identities, environment dumps, raw logs, and databases. See [Recovery](RECOVERY.md) and the [v1.0 quickstart](../specs/006-hoopa-ring-cross-platform/quickstart.md).
