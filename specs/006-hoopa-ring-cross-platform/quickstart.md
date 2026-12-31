# Quickstart and Validation Guide for Hoopa Ring

[Feature 006](spec.md#measurable-outcomes) · [Implementation plan](plan.md#constitution-check) · [Evidence rules](research.md#r12-verification-tiers)

Run each tier separately. These are acceptance procedures for the implementation of 006. The design checkout predates the second module, Ring commands and local process fixtures. **Tiers 1–4 are unverified.** A missing prerequisite, skipped case or empty test selection cannot establish a pass.

For each run record the commit, Go version and tags, actual OS build and CPU, artifact sources and digests, configuration digest, isolation boundary, commands, expected and observed results, and limitations. Use UTC times and synthetic aliases. Keep secrets, raw traffic, local paths and private state out of reports and Git.

## Tier 1 — Offline Unit, Schema, Golden & Migration Checks

### Offline commands

Use Bash at the repository root, Go 1.27.4, Python 3, a native C toolchain for race detection, Bash/Zsh/Fish for shell tests, the root vendor tree and a separately populated plugin cache. Run in an isolated runner with working loopback. On Linux enter the CI network namespace before testing and run Go as the ordinary user. Keep `GOWORK=off` and the cache settings inside that environment.

In a separate dependency preparation job with approved module access, set `RING_GOMODCACHE` to an absolute, dedicated cache directory. Restore that directory and the locked module files in the offline job. Skip the download when the cache is already provisioned.

```bash
: "${RING_GOMODCACHE:?set an absolute plugin cache directory}"
(cd plugins/hoopa-ring && GOWORK=off GOTOOLCHAIN=local GOMODCACHE="$RING_GOMODCACHE" go mod download all)
git diff --exit-code -- plugins/hoopa-ring/go.mod plugins/hoopa-ring/go.sum
```

Disconnect external networking and invoke the single maintained authoritative offline gate script (`scripts/offline-gate.sh`, referenced by [plan.md](plan.md#constitution-check)) plus the SC-001 footprint comparison script (`scripts/bench-footprint.sh`). The root evidence registry must exclude every process-only case, including the Ring integration cases. Default plugin tests must be offline. A native job runs race tests before switching to zero-CGO target builds.

```bash
RING_GOMODCACHE="$RING_GOMODCACHE" scripts/offline-gate.sh
BASELINE_HOOPA=/abs/path/to/pre-006-hoopa scripts/bench-footprint.sh
```

### Offline acceptance

1. **Build isolation & SC-001 footprint.** `scripts/offline-gate.sh` verifies zero forbidden matches in root module requirements/replacements, vendor metadata, test dependencies, all four command closures and each binary's `go version -m`, confirms the plugin alone links `tailscale.com@v1.106.8` with [required features](research.md#r8-upstream-build-matrix), and checks inactive tags and non-host files via root import and call-boundary tests. `scripts/bench-footprint.sh` compares the stripped same-toolchain `hoopa` binary against the pre-006 baseline: require stripped binary growth `<= 10%`, zero-Ring idle daemon RSS delta `<= 5%` (or `<= 4 MiB`), and 30 interleaved cold `hoopa --version` invocations with p50 regression `<= 5 ms` (or `<= 10%`, whichever is larger). Cold-sample eligibility rules: on **Linux**, evict with `posix_fadvise(POSIX_FADV_DONTNEED)` and verify `mincore == 0` resident pages prior to each execution; on **macOS (Darwin)**, either evict via `purge` (when authorized on a dedicated test host) or execute 30 distinct uncached binary copies opened with `F_NOCACHE` and verify `mincore == 0` prior to `execve`. On both OSes, discard any sample with `mincore > 0` as invalid and retry (fail if `< 30` valid cold samples complete); on an unprivileged macOS host where `mincore == 0` cannot be established, explicitly **withhold Darwin cold-start p50 evidence** (`unverified_cache_residency`) while still enforcing stripped size and idle daemon RSS. Archive builds count only as compile evidence.
2. **Shared goldens.** Both suites must read the same synthetic `contracts/ring/v1/` [fixture inventory](contracts/plugin-ipc-v1.md#golden-fixture-inventory). Require byte agreement for bootstrap, hello, control-auth, policy, liveness, tunnel, inbound, relay and observation. Exercise malformed input, replay, stale generation, preempted commit, missing reverse proof, lost ACK, timer races and nil netstack callbacks. Fail on missing fixture families or skipped consumers.
3. **Public regression.** Compare prior CLI/JSON, exit, API, config, snapshot and provenance fixtures under [backward compatibility](contracts/config-schemas-v6.md#backward-compatibility). Reject invalid v2 fields, ambiguous aliases, conflicting vectors, wrong suffixes, conflicting ports, unauthorized targets and empty pinned groups. Repeat compilation byte-for-byte. Race two serialized offline edits. Check distinct subscription namespaces and cache refresh isolation. Test generic and custom profiles, offline `env` and `run`, multiple switches and exact restoration of unset, empty and populated values without affecting another shell.
4. **Migration interlock.** Replay sanitized `testdata/` for clean homes, host and userspace, zero leases with an orphan mapping, deferred cleanup in another scope, unreadable sockets, reused identity, receipt drift and unrelated host mappings. Assert [each typed blocker](contracts/config-schemas-v6.md#legacy-migration), rejection of retired options, no bypass, no writes on inspection and no activation before the final marker. Interrupt every journal, backup, replace and sync boundary. Recover from the same backup. Reject old coexistence and native snapshots across every recovery path.
5. **Telemetry and diagnostics.** Check all [15 finding rules](data-model.md#65-root-cause-rules) and [six path classes](data-model.md#61-ringpathobservation). Replay gap, alert, deduplication and redaction cases. Verify [SQLite migration](data-model.md#72-telemetryschemamigration-sqlite-scope-migration) opens an existing v0.3 schema-1 fixture DB through the guarded `initLiveDB` v1-to-v2 upgrade path (bumping `TelemetrySchemaVersion` to `2` while preserving IDs, foreign keys, indexes, triggers, sequences, frozen deliveries and historical read-only `gate` reads, and asserting zero new `gate` scope writes), strictly rejects unsupported schema versions (e.g., `0` or `3`), confirms one commit increment and safe retry, and verifies that an older v0.x schema-1 writer strictly refuses the upgraded v2 database (`unsupported telemetry schema_version 2 (want 1)`).
6. **Delivery hygiene.** Require topic branch or isolated worktree, permitted author, Conventional Commits, hooks and CI. Inspect staged files and package manifests for credentials, real subscriptions, state, prototypes or local paths. Check Markdown targets and anchors and synchronize English and Simplified Chinese entry and governance documents before release.

## Tier 2 — Isolated Local Multi-Process Integration

### Installation and baseline

Use an unprivileged disposable lab with a real daemon, official Mihomo v1.19.36, the release-tagged `hoopa-ring` and the test-only plugin-module helper `plugins/hoopa-ring/cmd/hoopa-ring-lab-control` running isolated loopback-only testcontrol, DERP and STUN (supervised by root `internal/daemon/ring_lab_harness_test.go` without adding any `tailscale.com` import to the root module, passing explicit test-only loopback `--lab-control-url` + `--lab-control-ca` → `test_control_url` + `test_control_ca_pem` over authenticated `POST /v1/up`; non-loopback `test_control_url` is strictly rejected with `invalid_request`). On **Linux**, execute inside a `lo`-only isolated network namespace with `TS_ASSUME_NETWORK_UP_FOR_TEST=1` (kernel-enforced zero external egress). On unprivileged **macOS (Darwin)** (lacking Linux network namespaces), enforce isolation via loopback-only `hoopa-ring-lab-control` advertising exclusively loopback DERP/STUN endpoints (zero public DERP servers) + loopback TCP/HTTP/DNS canaries + `libproc` socket-audit assertions confirming `0` non-loopback sockets opened by `hoopa-ring` or Mihomo to any test canary/external target, and disclose the isolation boundary as `loopback-control+socket-audit` unless run on an offline host interface. Never use production enrollment to make this tier pass. Keep controlled clock and fault injection in the lab. On a runner without isolation, disclose the limitation and withhold an isolated pass.

Run both the full OS-aware Tier 2 regression (`--mode tier2 --os "$HOST_OS"`) and the dedicated Ring multi-process Tier 2 suite (`--mode tier2-ring`) using a fresh private evidence directory and propagating each real exit code:

```bash
umask 077
EVIDENCE_DIR=$(mktemp -d)
HOST_OS=$(go env GOHOSTOS)

rc=0
go test -mod=vendor -race -count=1 -json ./... >"$EVIDENCE_DIR/tier2-full-$HOST_OS.json" || rc=$?
python3 scripts/check-test-evidence.py --mode tier2 --os "$HOST_OS" --rc "$rc" "$EVIDENCE_DIR/tier2-full-$HOST_OS.json"

rc=0
go test -mod=vendor -race -count=1 -json -run 'TestControlAPIBindAndAuth|TestUS1RingReach|TestUS2RingSecurity|TestUS3RingGateRelay|TestRingDoctorL6RealMihomo|TestUS5CrossPlatform' ./internal/daemon >"$EVIDENCE_DIR/tier2-ring.json" || rc=$?
python3 scripts/check-test-evidence.py --mode tier2-ring --rc "$rc" "$EVIDENCE_DIR/tier2-ring.json"
```

Prepare the following **test inputs** in the lab before the first command. The variable names are shell conveniences for these runs.

- Put the matching Hoopa CLI on PATH. Set `MIHOMO_ARCHIVE` and `RING_ARCHIVE` to the verified platform archives. Set `LAB` to a private fixture directory containing a synthetic local `primary.yaml` with one selectable HTTP proxy named `fixture`. Its test responder returns `PROXY` and emits numbered frames at `/stream`. Use no provider data.
- Provide a lab Tailnet `tn-example` with suffix `lab-example.ts.net`. Its Peer `db` (`n-db`) serves `PEER` on TCP 8080 at `/id`. Provide separate Gate clients `n-admin`, `n-phone` and `n-work`, an owned local TCP responder at `127.0.0.1:18080`, and controlled Grants. Enroll only the managed node as H.
- Stage `$LAB/routes.yaml` from the [route example](contracts/config-schemas-v6.md#routing-additions) using `daily` at 28080 and `private-net` at 28081. Keep `primary` selectable on daily. Retain a separate ordinary pinned route `stream` on 28083 using `primary`. Stage `$LAB/ring.yaml` per [Ring v2](contracts/config-schemas-v6.md#ring-yaml-v2) with all switches off, no windows, the lab suffix, alias `db.corp.internal → n-db`, allowed Peer `n-db`, Relay port 41000 and the Gate layers below. Add the exact outbound alias `pick.fixture.test → n-db` **outside** `ring_domains`. Only the ordinary blacklist should send this name to the selector.
- Count target TCP accepts and HTTP requests, host DNS lookups, direct connections and alternate proxy hits independently. Exercise each counter with a positive control and reset it before each negative case. Separate expected node control and STUN/DERP traffic. Capture process start identities, publication epoch, core configuration digest, reload count and receiver sequence numbers.

Run command blocks in the same Bash session. Inspect each result before continuing, including expected failures. Use fresh homes for destructive or fault cases.

```bash
umask 077
: "${LAB:?private fixture directory}" "${MIHOMO_ARCHIVE:?official local archive}" "${RING_ARCHIVE:?paired local archive}"
HOOPA_HOME=$(mktemp -d)
export HOOPA_HOME
hoopa setup --scenario managed
hoopa deps install mihomo --file "$MIHOMO_ARCHIVE"
hoopa sub add primary --file "$LAB/primary.yaml"
hoopa route add daily --type rule-routed --port 28080 --sub primary
hoopa route add stream --type pinned --port 28083 --sub primary
hoopa policy blacklist add --type domain_suffix fixture.test
hoopa apply --dry-run
hoopa ring status --offline --json
hoopa ring doctor --offline --json
: "${LAB_CONTROL_URL:?loopback URL from hoopa-ring-lab-control}" "${LAB_CONTROL_CA:?CA file from hoopa-ring-lab-control}"
hoopa daemon run --lab-control-url "$LAB_CONTROL_URL" --lab-control-ca "$LAB_CONTROL_CA" >"$HOOPA_HOME/daemon.log" 2>&1 &
daemon_pid=$!
```

Wait for `hoopa daemon status` to confirm this workspace's daemon. First test live apply with no Ring declarations.

```bash
hoopa apply
hoopa status --json
hoopa ring status --json
hoopa deps check hoopa-ring --offline --json
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28080 http://pick.fixture.test:8080/id
hoopa deps install hoopa-ring --file "$RING_ARCHIVE" --dry-run
hoopa deps install hoopa-ring --file "$RING_ARCHIVE"
hoopa deps check hoopa-ring --strict --json
hoopa deps upgrade hoopa-ring --file "$RING_ARCHIVE" --dry-run
hoopa deps prune hoopa-ring --dry-run
```

Expect `PROXY`, no bridge, no plugin process, RSS, listeners, node sessions or downloads, and unchanged ordinary config bytes. Before install the non-strict check can succeed with `ready: false`. Strict missing or corrupted dependencies exit 3. Installation alone leaves Ring stopped. Repeat with wrong digest, architecture, owner, mode, symlink and mismatched releases. Refuse launch or new grants while allowing inspection and revocation. Never execute an unchecked candidate.

Test [API transport](contracts/control-api-v6.md#transport-and-envelope) on both loopback families. Reject `0.0.0.0`, `::`, non-loopback binds and non-local Host. Require HTTP 401 for missing or incorrect bearer. Substitute a different listener and verify it gets no credentials. Confirm offline live apply exits 4 in a stopped copy while cached dry-run leaves runtime state unchanged.

### Single identity routing

With no concurrent editor, stage the two desired files in the disposable home. Their installation changes static topology. Establish the zero-reload baseline **after** publishing this topology.

```bash
install -m 600 "$LAB/ring.yaml" "$HOOPA_HOME/config/ring.yaml"
install -m 600 "$LAB/routes.yaml" "$HOOPA_HOME/config/routes.yaml"
hoopa apply --dry-run
hoopa apply
hoopa apply
hoopa policy test db.corp.internal --route daily --json
hoopa policy test pick.fixture.test --route daily --json
hoopa ring up --mode outbound-only --for 1h --json
```

Expect one persisted `hoopa-ring-default` of `type: reject`, one verified live TLS bridge and zero reloads on the second apply. A first start needing enrollment returns `needs_login` (6), effective 000. For a workspace without a binding or configured `node.tailnet_id`, run `hoopa ring login` and use the one-time URL from the isolated controller. After browser sign-in, verify the displayed candidate StableID and MagicDNS suffix against the lab fixture before confirming. Verify one managed identity and policy publication for the original 1h outbound request, with no business access before confirmation and commit. Finish within five minutes of the initial request or the shorter remaining session.

In a separate fresh workspace with the same published routes, exercise direct enrollment with `hoopa ring login --json` before any `up`. After browser sign-in, query `hoopa ring login --json` again for `needs_confirmation`, the candidate and the unchanged enrollment deadline. Verify status shows only the phase and operation ID for the login, and effective capabilities are 000. Set `LAB_TAILNET_ID` to the StableID from the isolated lab fixture and `OPERATION_ID` to the candidate’s `operation_id`. Confirm with `hoopa ring login --confirm-tailnet "$LAB_TAILNET_ID" --operation-id "$OPERATION_ID"`. Verify the committed request is outbound-only when no capabilities are enabled and the duration is bounded by `min(2h, schedule.max_session)`.

```bash
hoopa ring status --require-ready --json
curl -fsSN --noproxy '' --socks5-hostname 127.0.0.1:28083 http://stream.fixture.test:8080/stream >"$HOOPA_HOME/frames" &
stream_pid=$!
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28080 http://db.corp.internal:8080/id
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28081 http://db.lab-example.ts.net:8080/id
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28080 http://pick.fixture.test:8080/id
hoopa select daily ring
hoopa groups --json
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28080 http://pick.fixture.test:8080/id
hoopa select daily primary::fixture
curl -fsS --noproxy '' --socks5-hostname 127.0.0.1:28080 http://pick.fixture.test:8080/id
hoopa select daily ring
```

Require `PEER` for auto and pinned, then `PROXY → PEER → PROXY` for the group request. Verify selector PUT/GET and stable automatic prefix. Use a controlled unmatched destination to check normal DIRECT behavior. Test exact Peer IPv4/IPv6, short name, frozen suffix, normalization and [protected rule ordering](contracts/config-schemas-v6.md#compiler-rule-ordering-and-reject-snapshot). A suffix conveys no grant.

Repeat all three protected requests during each denial below. Include ambiguous or removed aliases, warm-cache withdrawal, self, LAN, public and subnet targets on pinned, wrong bridge pin, plugin loss and missing netstack callbacks. Require no successful receiver response and **zero** unintended DNS, direct and alternate proxy hits. An HTTP CONNECT success alone proves nothing. Across selector changes, switches, lockdown and plugin restart require unchanged core PID/start identity, epoch, runtime digest and reload count, and contiguous numbered frames. End this stream before intentionally killing the daemon.

For a separate core publication test, inject invalid targets, an empty pinned group, port conflict and failed `mihomo -t`. Preserve active state on precheck failure. Fail a post-check and require verified LKG, controller and all owned listeners (exit 7), or isolated unverified listeners and exit 8 if recovery fails. Exercise `hoopa rollback` under lockdown. Never widen authority or restore expired Gates.

### Switches and parent loss

1. Exercise all eight [capability vectors](contracts/config-schemas-v6.md#ring-yaml-v2) with a valid lab identity. Check each bit using an actual Peer request, Gate attempt and dedicated Relay UDP ownership check. On hosts lacking the [sleep guard](#sleep-and-wake), require `relay_suspend_guard_unavailable` (6), no UDP bind and no partial expansion. Record the positive Relay cases as unverified there.

```bash
hoopa ring down
hoopa ring up --mode outbound-only --for 1h
hoopa ring inbound enable --for 30m
hoopa ring relay enable --for 10m
hoopa ring outbound disable
hoopa ring inbound disable
hoopa ring relay status --json
hoopa ring outbound enable --for 10m
hoopa ring relay disable
hoopa ring mode inbound-only --for 10m
hoopa ring down
hoopa ring status --json
```

   On a supported host expect 000 → 100 → 110 → 111 → 011 → 001 → 101 → 100 → 010 → 000, with each capability tracking its independent deadline (`outbound` 1h, `inbound` 30m, `relay` 10m) and durable per-capability stopping protection on disable or independent expiry. Verify in a separate short-deadline run that when `relay` expires at 10m while `outbound` retains its 1h deadline, ONLY `relay` revokes (with [three confirmations](data-model.md#5-ringrelaystatus)) while `outbound` continues uninterrupted. For Relay verify the Grant, dedicated port and session state independently. Inject a missing confirmation and require forced exit with denial and no false success. Reject missing or conflicting ports, unknown profile encoding and old nonempty Relay preferences before node startup. All-off must leave zero plugin processes, listeners and sessions. Repeated proxy requests must leave it stopped.

2. In a fresh bidirectional session keep both an outbound stream and a [Gate](#bounded-tcp-gates) active. Disable outbound during a delayed dial. Check instant refusal at the linearization point (fence entry before ACK), cancellation of pending work, active closure of both ends of affected streams within **`<= 2 s`**, rejection of late success and continuous Gate traffic. Repeat by applying `outbound.allowed_peers: []` in the fixture's Ring file with `hoopa apply`. Reauthorize the vector if tightening cancelled an override. Even with outbound effective, every Peer must fail. Compare omitted and null (eligible visible peers) and `[n-db]` (only that Peer). Restore the original policy. Race revocation against Prepare and Commit, lose an ACK and replay a stale generation. Require [revoke-first behavior](data-model.md#32-authorization-transaction), no restored grants and no new application writes after the cutoff.
3. Run `hoopa ring lockdown --json` during activity. Require durable lock, closed Gates, cancelled streams and probes, Relay release and plugin reap before success. Attempt `hoopa ring up`, repeat apply, restart the daemon and enter another window. All stay closed. Run `hoopa ring unlock` twice. Stopping protection must remain until a valid new start. A failed lock write must still stop with `lockdown_not_durable`.
4. Use the lab clock with a weekday 09:00–21:00 outbound window and `idle_timeout: 30m`. Test each adjacent pair in [lockdown > stop or expiry > window suppression > bounded override > schedule](data-model.md#34-lifecycle-precedence). At 08:30 expect stopped. At 09:00 expect outbound. After 30 minutes of proven inactivity persist `suppressed_window_id` before exit. Restart at 10:15 and verify the same occurrence stays suppressed through wake, edits and stale overrides. A fresh authorized start or the next eligible occurrence may clear it. Exercise expiry exactly at window start, overlapping edits and DST boundaries. Run `hoopa ring up --mode outbound-only --for 1h` outside the window, advance two hours and verify denial, no active diagnostics and unchanged YAML. Active Relay traffic prevents idle. Missing baseline, stale, partial or gapped 5 s samples reset idle accrual even with passive diagnostics off.
5. Test the [bootstrap and lifetime rules](contracts/plugin-ipc-v1.md#bootstrap-and-process-identity) with a competing identity lock, same-UID sibling, wrong PID, bad hello, control replay and missing tunnel proof. Require no targets or credentials sent before verification. Inspect FD 3 bootstrap closure, FD 4 reader and FD 5 reserved/log-only. No other child may inherit the daemon's only lifecycle writer. Inspect sanitized argv, environment and logs for leaks.
6. In a **fresh disposable run**, start the daemon with the earlier background command and retain its current `$!` as `daemon_pid`. Confirm the job is still the direct child for this home by PID and start identity. With open Gates, active streams and Relay where supported, terminate only that lab process.

```bash
jobs -l
kill -9 "$daemon_pid"
wait "$daemon_pid" || test "$?" -eq 137
```

   Require immediate EOF denial, child exit within the 2 s revocation watchdog, released identity lock, all sockets gone and no further forwarded application data. Separately suspend the lab daemon with `kill -STOP "$daemon_pid"`, observe liveness expiry at 13 s plus hard-exit watchdog completing actual plugin exit, identity-lock release, and socket/UDP disappearance strictly within **`<= 15 s`** of last valid issuance (per FR-003), then resume that same verified child with `kill -CONT "$daemon_pid"`. Require a fresh generation and no Gate replay. A crashed plugin may retry verified persistent policy only at 1, 2 and 4 s. Interrupted temporary leases stay closed. Keep crash cases separate from the stable-core assertion.

### Bounded TCP Gates

Use a running lab daemon with an enrolled identity and [validated target and source layers](data-model.md#41-source-and-target-validation). Define preset `demo` on Tailnet TCP 18081 to the lab responder at `127.0.0.1:18080`. Set global peers to `[n-admin, n-phone]`, preset peers to `[n-admin, n-work]` and give only `n-admin` the verified tag `tag:ops`. Use a lab ACL allowing these clients to reach H so the layer denials are observable.

```bash
hoopa ring up --mode bidirectional --for 30m
hoopa ring open demo --ttl 1m --allow-tag tag:ops --json
hoopa ring list --json
hoopa ring audit --json
```

1. From each client run `curl --noproxy '*' --max-time 5 http://hoopa-ring.lab-example.ts.net:18081/id`. Only the administrator should reach the target. Repeat with a tag-only match within a layer, all sources omitted, one explicit empty layer, lost tag, ACL denial and timed-out WhoIs. Match device ID or verified tag within each layer and require every present layer. Check WhoIs on the remote AddrPort for each accept.
2. Keep an authorized stream open through the returned `expires_at`. Record listener, receiver and stream timestamps. Refuse new accepts and writes at deadline and finish teardown **within 2 s**. No other lease or outbound stream may drop. Repeat using the 2 h default and 12 h total cap with a controlled clock. Confirm session or identity expiry can shorten the lease.
3. Reopen the same name and port. Save the current ID from the JSON response, extend both with explicit `--lease-id` and without optional flags (when `--revision` is omitted, the CLI looks up the live `lease_revision` — preserving any supplied immutable `--lease-id` or resolving the active ID when omitted — and sends `expected_lease_revision`, failing with `lease_not_found` if replaced; explicit `--revision` is also supported), close and replace it. The following uses `jq` to extract only the synthetic ID.

```bash
lease=$(hoopa ring open demo --ttl 2m --allow-tag tag:ops --json | jq -er '.data.lease.lease_id')
hoopa ring extend demo --lease-id "$lease" --ttl 3m
hoopa ring close demo --lease-id "$lease"
hoopa ring open demo --ttl 2m --allow-tag tag:ops --json
hoopa ring close demo --lease-id "$lease"
hoopa ring extend demo --lease-id "$lease" --ttl 4m
hoopa ring extend demo --ttl 3m # exercises bare live lease_id + lease_revision lookup without optional flags
hoopa ring list --json
hoopa ring close demo
```

   Require higher revision on extension, a new ID on reopen and an unchanged replacement after stale requests. A repeated close can be idempotent. Stale extension must fail. Race expiry with an extension and verify [lease isolation](data-model.md#42-lease-transitions).
4. Run `hoopa ring open forbidden --target 127.0.0.1:28080 --port 18082 --allow-peer n-admin --ttl 1m`. Require denial before exposure. Repeat with actual Control API, bridge, Mihomo controller, proxy, DNS, external proxy, plugin transport and Relay ports across IPv4/IPv6, non-loopback, mapped and hostname targets. Change ownership during dial. Require zero bytes to the replacement. A newly reserved port must revoke a conflicting Gate before bind even if publication subsequently fails.
5. **Simultaneous four-path SC-002 check.** In `bidirectional` mode with `hoopa select daily ring` active and `demo` Gate open, hold **all four paths streaming concurrently**: (a) `rule-routed` `ring: auto` (`http://db.corp.internal:8080/stream`), (b) selector-switched `ring` (`http://pick.fixture.test:8080/stream`), (c) `pinned` `target: ring` (`http://db.lab-example.ts.net:8080/stream`), and (d) inbound Gate from `n-admin` (`http://hoopa-ring.lab-example.ts.net:18081/stream`). Verify zero dropped frames across all four concurrent streams, unchanged Mihomo PID/reload count, and that `testcontrol` reports **exactly 1** managed Hoopa Ring identity (`H`, matching its enrolled `StableID` and `NodeKey`, with `0` duplicate/extra managed H nodes) alongside the unchanged fixed lab peer set (`n-db`, `n-admin`, `n-phone`, `n-work`).

### Diagnostics and accounting

Use an eligible window and outbound authorization. In a second terminal with the same home run `hoopa ring watch --json`. Interrupt and resume with the returned cursor. Confirm [NDJSON snapshot, event, gap and resync](contracts/control-api-v6.md#watch-framing) and bounded slow-reader behavior. In the main terminal run the following, spacing same-Peer probes by at least 30 s and standalone checks by 60 s.

```bash
hoopa ring status --json
hoopa ring peers --json
hoopa ring doctor --json
hoopa ring netcheck --json
hoopa ring netcheck --standalone --json
hoopa ring ping db --method disco --samples 5 --json
sleep 31
hoopa ring doctor --peer db.corp.internal --port 8080 --route daily --json
hoopa ring history --peer db --since 1h --json
hoopa ring relay status --json
hoopa ring audit --json
```

- Require L0–L6 evidence from plugin trust to receiver response. Separate first two Disco warm-ups from samples 3–5, require two matching stable successes and disclose probe-induced changes. Compare node and standalone NAT/DERP evidence. Treat configured Relay, Home DERP, current path and local Relay sessions independently. Force direct, Peer Relay where supported, DERP, likely DERP, idle and unknown conditions. Show source, confidence, timestamps and gaps. Separate ingress, client attribution and invalid-port anti-leak checks. Report `client path unknown` when attribution is unavailable.
- Repeat passive and explicit requests with counters reset in stopped, lockdown, outside-window manual session, inbound-only, relay-only, inbound+relay and authentication transitions. Repeat with `diagnostics.active_probes: true`. Require timestamped cache or unknown, typed denial for active requests, **zero additional active probes** and no implicit launch. Cancel probes on revocation. Distinguish normal node, Gate and Relay traffic from diagnostic sends. Test budget exhaustion separately against the [permission matrix](contracts/control-api-v6.md#diagnostic-permission-matrix).
- Send measured short connections and concurrent Peer, Gate and Relay traffic. Compare cumulative Mihomo deltas with billing and separate Ring counters. Add no Ring bytes to subscription totals. Restart the core and interrupt sampling to verify segments and gaps. Simulate refresh failure and retain the last valid cache with its age. Check lower-bound shared-plan and unknown-multiplier labels.
- Suppress outages on host network loss, one target failure, cold warm-up, transient switches or missing evidence. Confirm rate-limited batched failures across all candidates before route or subscription outage. For sustained direct-to-DERP degradation require at least two fresh confirmations over 30 s, one scoped redacted incident with a doctor command, then one recovery after two fresh healthy observations. Check webhook retry and replay against the [field allowlist](contracts/config-schemas-v6.md#notification-scopes-and-redaction).

### Legacy Serve migration

Use a separate, isolated v0.3 transition workspace. Set `LEGACY_HOME` to that private lab home and `OLD_HOOPA` to the verified transition CLI paired with the old daemon. Seed a known owned TCP Gate named `demo` and a distinct unrelated host mapping. Keep the v2 daemon stopped. Never run cleanup against a shared production setup.

1. Run `hoopa --home "$LEGACY_HOME" ring migrate --dry-run --json`. Expect exit 3 and `legacy_serve_present`, `legacy_cleanup_pending` or `legacy_serve_unverified` for affected scopes. Check no writes, node launches or changes to Serve. Verify each socket, identity, process and configuration digest on both sides of the read, including Web, path, Funnel, background, orphaned and deferred mappings. Prove unrelated mappings are `externally_managed`. In a blocked copy, reads and revocation still work. Startup, first live apply and every stopped-to-enabled transition must reject unsafe activation without a force bypass.
2. In old-release maintenance, inspect known scopes, then invoke the transition-release sealing command `gate close --all --seal-migration --json` under the workspace lock: it seals new Gate opens (persisting the maintenance seal until clean shutdown or retry after resolving blockers), closes only proven owned leases, reaps deferred cleanup, independently rechecks Serve via the verified local socket, and atomically records the one-use [cleanup receipt](data-model.md#71-cleanup-and-conversion) ONLY when zero owned mappings remain open or unverified (failing cleanly without writing a receipt on any blocker so the operator can resolve it and retry). For the seeded Gate use these commands.

```bash
"$OLD_HOOPA" --home "$LEGACY_HOME" gate list
"$OLD_HOOPA" --home "$LEGACY_HOME" gate audit --json
"$OLD_HOOPA" --home "$LEGACY_HOME" gate close --all --seal-migration --json
"$OLD_HOOPA" --home "$LEGACY_HOME" gate audit --json
```

3. Verify the transition command emitted the sealed one-use `cleanup_receipt` (binding home, identity, live transition-daemon process digest, sealed marker, clean digests, and verification time), disable old autostart, then run `"$OLD_HOOPA" --home "$LEGACY_HOME" daemon stop --with-core`. During subsequent v2 inspection (`hoopa ring migrate --dry-run`/`--apply`), independently verify BOTH the sealed `cleanup_receipt` (origin, mode, clean digests, no later writes or identity reuse) AND post-exit shutdown proof (recorded legacy daemon and core processes have actually exited and old sockets are absent/unowned), plus a fresh live host Serve check. A missing receipt, empty lease list or vanished PID cannot prove closure. Re-establish old-release evidence or verify administrative retirement. Never reset shared Serve or stop system tailscaled.
4. Resolve [incompatible inputs](contracts/config-schemas-v6.md#legacy-migration) explicitly before final receipt generation, repeating maintenance after any change. Supply explicit per-route coexistence decisions via `--coexistence-route <route>=auto|off` plus `--magic-dns-suffix <tailnet>.ts.net` whenever any route converts to `auto` (persisting `ring: auto|off` in `routes.yaml` and `node.magic_dns_suffix` in `ring.yaml` so `hoopa apply` succeeds before fresh enrollment, without altering the pre-shutdown v0.3 cleanup receipt digest; omitting the suffix with `auto` exits 3 with `ring_suffix_required`), pure pinned conversion and validated TCP templates only. Back up private configuration and state. With both daemons and managed cores offline, proceed only when the second inspection returns ready.

```bash
hoopa --home "$LEGACY_HOME" ring migrate --dry-run --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
hoopa --home "$LEGACY_HOME" ring migrate --apply --coexistence-route daily=auto --magic-dns-suffix lab-example.ts.net --json
hoopa --home "$LEGACY_HOME" ring status --offline --json
hoopa --home "$LEGACY_HOME" deps check hoopa-ring --offline --json
hoopa --home "$LEGACY_HOME" apply --dry-run
```

5. Verify journaled atomic replacement and completion marker last. An interrupted copy must recover against its original backup while remaining blocked until commit. Expect stopped desired state, no old leases and no copied `tailscaled.state`. Install verified dependencies if absent, start `hoopa --home "$LEGACY_HOME" daemon run` separately, then run `hoopa --home "$LEGACY_HOME" apply`. Confirm the verified bridge before explicit restricted startup, fresh enrollment and receiver checks.
6. Exercise LKG, `hoopa rollback previous`, adoption and cold recovery against a legacy `DIRECT` coexistence snapshot, old identity and retired native outbound. Reject all. Require retired CLI exit 3, authenticated old API HTTP 410 and readable historical Gate events. For downgrade persist lockdown, prove exit and UDP release, stop the new core and isolate the new configuration. Restore only an audited disabled legacy backup with compatible telemetry. Keep Serve, old grants and expired Gates closed. Re-audit before upgrading.

Stop remaining temporary daemons with `hoopa daemon stop --with-core` in each correct home. Confirm child exit, no owned listeners, no Relay binding and no leaked credentials. Remove only the disposable lab resources after recording sanitized results.

## Tier 3 — Native Linux and macOS Dual-Architecture Host Verification

### Native host matrix

Use four separate native runs. Repeat OS-aware Tier 1 (`scripts/offline-gate.sh`, passing `--os $(go env GOHOSTOS)` into `scripts/check-test-evidence.py` so Linux retains every Linux `pidfd`/`procfs` group while Darwin verifies every common + equivalent Darwin `kqueue`/`libproc`/`APFS`/`Mach-O`/`reader_darwin` group with zero skips), `scripts/bench-footprint.sh`, full OS-aware Tier 2 regression (`--mode tier2 --os $(go env GOHOSTOS)`), and the platform-specific evidence-checked Tier 3 native suite (propagating real exit status `$rc` into `scripts/check-test-evidence.py --mode tier3-linux` on Linux with `lo`-only netns, or `--mode tier3-darwin` on macOS using loopback-only `hoopa-ring-lab-control` + `libproc` socket-audit isolation) with the actual release archives, ordinary user permissions and checksum-verified official Mihomo:

```bash
umask 077
EVIDENCE_DIR=$(mktemp -d)
tier3_mode="tier3-$(go env GOHOSTOS)"
rc=0
go test -mod=vendor -race -count=1 -json -run 'TestLinuxNative|TestDarwinNative|TestSleepWakePreSleepBarrier|TestControlAPIBindAndAuth|TestUS1RingReach|TestUS2RingSecurity|TestUS3RingGateRelay|TestUS5CrossPlatform' ./internal/platform ./internal/store ./internal/core ./internal/daemon >"$EVIDENCE_DIR/$tier3_mode.json" || rc=$?
python3 scripts/check-test-evidence.py --mode "$tier3_mode" --rc "$rc" "$EVIDENCE_DIR/$tier3_mode.json"
```

Record `uname -srm`, `go version`, `go env GOHOSTOS GOHOSTARCH GOOS GOARCH`, hardware, OS build, binary digests, release manifest, signing status and actual isolation boundary (`netns-lo-only` on Linux; `loopback-control+socket-audit` or offline host on Darwin). Clear target overrides. Cross-builds and Rosetta cannot establish native execution.

- [ ] Linux `amd64` on x86-64 hardware.
- [ ] Linux `arm64` on AArch64 hardware.
- [ ] macOS `arm64` on Apple Silicon.
- [ ] macOS `amd64` on Intel hardware.

On **each host** verify installation, upgrade, interrupted publication and uninstall. Use a competing `HOOPA_HOME` and explicit `--home` and inspect config, caches, snapshots, state and logs. Require 0700 private directories and 0600 files and sockets. Only immutable staged core inputs may tighten to 0500/0400. Check deep and multibyte home paths. Separately test absolute short UDS paths at 103 and 104 UTF-8 bytes. Accept 103 with space for NUL. Use a verified short root if available, else reject overflow with `uds_path_too_long`. Reject symlinks and truncation. No TCP fallback.

Run `hoopa daemon run` in the foreground. Verify standard streams, Ctrl-C, terminal copy selection, slow or broken readers, probe cancellation and no changes to inherited terminal flags. With the published lab route, `hoopa run daily -- /bin/sh -c 'exit 37'` must return 37. Test 126/127, verified offline route resolution, listener substitution, crash recovery and fail-closed pinned routing. Repeat Ring toggles while streaming, then test ordinary topology change and rollback separately.

### Linux hosts

- [ ] Check exact-architecture ELF assets, both digests, validated execution by FD, filtered environment and descriptor inheritance, sealed configuration, no-follow paths and atomic publication. Exercise Linux process groups, pidfd, deleted images and `SO_PEERCRED`.
- [ ] In the managed process network namespace correlate TCP and UDP v4/v6 socket inodes against its procfs FD table. Verify exact listeners and both endpoints before credentials. Record the Relay UDP inode before and after release. Test wildcard collisions, PID/FD reuse and ownership loss.
- [ ] Run the [sleep and wake checks](#sleep-and-wake) on each supported path. Record unsupported Relay explicitly even if TCP checks pass.

### macOS hosts

- [ ] Record `sw_vers`, actual CPU, Gatekeeper, signing and notarization behavior. Verify compressed and executable SHA-256 for `mihomo-darwin-arm64-v1.19.36.gz` or `mihomo-darwin-amd64-v1.19.36.gz`. Confirm thin executable Mach-O CPU and subtype before execution. Reject wrong CPU, universal, altered or substituted images. Recheck the protected path and child image before releasing credentials.
- [ ] On local APFS test FD-relative no-follow traversal, ACLs, case variants, directory swaps, system temp aliases, exclusive rename and crash durability. Replace the read-only SQLite mirror concurrently. Require a pinned inode, correct WAL classification, no sidecars and no fallback to the live DB.
- [ ] Observe the managed launcher perform both `mihomo -t` and real startup with a controlled read-only GeoData directory passed via `-d` and an inherited, synced, inode-verified, reopened read-only, unlinked config via `-f /dev/fd/4`. Record FD closure, GeoData reads, substitution refusal, log redaction and cleanup. This FD belongs to Mihomo. The plugin's own FD 4 is its death pipe. If FD loading fails, block promotion until a private temporary-file path independently passes [the native safety checks](research.md#r10-native-platform-boundaries).
- [ ] Check zero-CGO libproc ABI, start identity and `kqueue(EVFILT_PROC, NOTE_EXIT)` before and after registration. Verify UDS `LOCAL_PEERCRED` and `LOCAL_PEERPID`. Enumerate TCP and UDP through `proc_pidinfo(PROC_PIDLISTFDS)` and `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`. Match family, address, port, state, FD and unique owner. Verify both TCP four-tuples before HTTP/WS credentials or Gate bytes. Recheck PID/start and UDP release. Short results, races and insufficient permission must block sensitive operations. Never signal or adopt by PID alone.
- [ ] Verify controlled restart for ordinary topology edits and reverified LKG on failure. Same-PID Mihomo reload is deferred. Repeat Ring cases with unchanged core PID and epoch. Confirm coexistence with the system Tailscale app and no host management or automatic LaunchAgent.

### Sleep and wake

With active Relay and bidirectional TCP, initiate each supported native sleep path. Keep remote UDP challenges, TCP canaries, a pending dial and an expiring Gate across the boundary. Capture ordered timestamps for the [pre-sleep barrier](contracts/plugin-ipc-v1.md#three-way-relay-revocation-and-pre-sleep-guard).

1. Receive and hold the suspend notification, then seal admission.
2. Confirm zero allocated sessions and no listener via official `debug-peer-relay-sessions`.
3. Independently read back `RelayServerPort == nil` and cleared static endpoints.
4. Prove the original owned UDP socket disappeared and its port was released. Only now allow suspend.
5. Wake after the earliest UTC, relative or schedule deadline. Require zero first-packet forwarding and no new application writes or accepts until fresh evaluation and a higher generation. Old Gates stay closed. Compare Linux `CLOCK_BOOTTIME` or Darwin `mach_continuous_time` against UTC and monotonic clocks. Repeat with backward time, divergence over 2 s, delayed or lost notices and teardown timeout.

If pre-sleep completion or wake protection cannot be proven on that OS/CPU, require **`relay_suspend_guard_unavailable` before any Relay bind**. Withhold Relay support there. Wake-only checks and parent EOF provide no pre-sleep proof.

## Tier 4 — Opted-In Live Tailnet Verification

### Enrollment and path evidence

Run only with explicit authorization for the test Tailnet, devices, traffic, temporary ACL/Grant changes, UDP exposure, network changes, sleep and cleanup. Keep CI offline by default. Use a fresh private home and matched binaries. Set `TAILNET_ID` to the independently confirmed StableID and `PEER` to an authorized test Peer with a TCP responder on 8080. Use the real specific MagicDNS suffix and a verified matching route. Do not reuse local lab assumptions or include identity data in reports.

- [ ] With the daemon running and routes verified, run `hoopa ring up --mode bidirectional --for 1h`. For `needs_login`, run `hoopa ring login` in an unbound workspace with no configured `node.tailnet_id`. After browser sign-in, compare the displayed StableID to `TAILNET_ID` and verify the MagicDNS suffix before confirming. Verify effective 000 until the original policy is committed, one managed identity, persisted binding after normal down/up and isolation on StableID mismatch. Check expiry, cancellation, offline control recovery and absence of auth material in cache or logs.
- [ ] Verify an actual MagicDNS and exact Peer request over the proxy with receiver confirmation. Use a real allowed client and a denied device to test [Gate WhoIs and TTL](#bounded-tcp-gates) with approved stable IDs/tags. Remove authorization during an open stream. Require immediate termination without reopening.
- [ ] Run the following once per network condition, respecting probe budgets. Monitor `hoopa ring watch --json` separately. Establish direct traffic, use the authorized lab network controls to make only the direct path unavailable while retaining DERP, then restore direct. Capture real direct → DERP → direct timeline, receiver activity, RTT, region, timestamps, confidence, gaps, warm-up and possible probe-induced changes.

```bash
hoopa ring status --require-ready --json
hoopa ring netcheck --json
hoopa ring netcheck --standalone --json
hoopa ring ping "$PEER" --samples 5 --json
hoopa ring history --peer "$PEER" --since 1h --json
```

Record UDP, IPv4 and IPv6 round trips, destination-dependent NAT mapping, port mapping and DERP regional latencies. Keep unknown observations explicit. Require repeated matching evidence for NAT findings. Home DERP alone cannot establish a Peer path.

### Three-node Peer Relay

- [ ] Use independent clients A and B and H as the private Relay on a natively verified host. Approve the dedicated UDP port and relevant Relay/RelayTarget Grants including `tailscale.com/cap/relay`. Keep A–H and B–H reachable. Prevent direct A–B only inside the authorized test network. Record a Relay-off control and any DERP fallback.
- [ ] On H run `hoopa ring up --mode relay-only --for 30m` and `hoopa ring relay status --json`. Verify the declared port, authorization, preference and actual OS owner. Deny outbound proxy use and inbound Gate creation on H.
- [ ] Exchange numbered, bidirectional application challenges between A and B. Correlate both clients' `peer_relay` paths and successful responses with the same interval on H, both endpoints bound in official session evidence and increasing packet and overlay-byte counters. A configured port or two client reports alone cannot establish forwarding.
- [ ] While traffic continues, run `hoopa ring relay disable --json`. Repeat with fresh grants for Grant removal, lockdown and approved suspend. Require zero sessions, cleared preference readback and OS UDP release, no further forwarding through H, and correct classification of any client DERP fallback. Restore direct connectivity and verify recovery.
- [ ] Close test Gates, restore network and policy changes, revoke temporary credentials and retire test identities. Use `hoopa ring logout` while the test node is running, verify business revocation before logout and local exit, and independently verify remote retirement if stopped or logout is unconfirmed. Stop test daemons and confirm released ports. Record a per-class evidence disposition across the 6 path states and 15 root-cause classes: Tier 4 directly observes real-world `direct`, `peer_relay`, `derp`, `idle`, NAT, ACL, Gate, and Relay behaviors on the live Tailnet, while any synthetic or infrastructure-dependent fault class not naturally induced in the live run (such as `plugin_identity_mismatch`, `node_key_expiring`, `derp_regions_slow`, or `destination_dependent_nat`) is deterministically covered by Tier 1 fixtures (`T049`) and MUST be reported explicitly as `unverified_in_live_covered_by_tier1_fixture` rather than claimed live-verified. Keep real AI-agent runs separate.
