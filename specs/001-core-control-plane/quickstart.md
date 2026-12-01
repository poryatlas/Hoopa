# Quickstart & End-to-End Verification Guide (v0.1)

**Feature**: `001-core-control-plane` | **Platform**: Linux SSH (`v0.1` Tier-1) | **Default Mode**: 100% Offline

This guide validates every `v0.1` user story (US1–US6) and measurable outcome (SC-001–SC-009) using an isolated `--home` directory, sanitized fixtures under `testdata/`, and local mock upstream endpoints — with **zero** live subscriptions, **zero** external internet access, and **zero** interference with any pre-existing proxy setup.

---

## 1. Prerequisites & Build (Offline-Capable)

- Linux workstation with Go `1.24+` installed and an official, unmodified `mihomo` binary available (e.g., `mihomo -v`).
- After Go dependencies are vendored in `vendor/`, run authoritative uncached (`-count=1`) offline build and quality gates locally via the `&&`-chained pipeline below (propagating non-zero `gofmt` exit codes under BOTH `set -e` and plain shells; in `.github/workflows/ci.yml`, `fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out"` MUST run as the sole/final command of its own dedicated CI step):

```bash
fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out" && \
GOTOOLCHAIN=local GOPROXY=off go vet -mod=vendor ./... && \
GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa && \
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./...
```
*(Parse the `-json` output per §4 below to assert non-zero passing events and `0` unexpected skips independently for every Tier 1 and Tier 2 test group.)*

---

## 2. Isolated Home Setup (SC-008, SC-009)

Every command below uses `--home "$WORK_HOME"` on dedicated loopback ports so any existing host proxy stays untouched. Create an isolated `$WORK_HOME/config/config.yaml` with dedicated loopback daemon, controller, and local mock probe settings:

```bash
WORK_HOME=$(mktemp -d) && export WORK_HOME && \
install -d -m 0700 "$WORK_HOME/config" && \
install -m 0600 /dev/null "$WORK_HOME/config/config.yaml" && \
cat > "$WORK_HOME/config/config.yaml" <<'EOF' && alias h='./bin/hoopa --home "$WORK_HOME"'
schema_version: v1
default_route: ""
daemon:
  listen: 127.0.0.1:28090
core:
  binary: mihomo
  controller_listen: 127.0.0.1:28091
  listener_bind: 127.0.0.1
  log_level: warning
env:
  default_no_proxy: [localhost, 127.0.0.1, "::1"]
probe:
  url: http://127.0.0.1:28199/generate_204
  timeout_ms: 5000
  concurrency: 8
EOF
```

### Automated Local Mock Harness vs. Manual `$WORK_HOME` Walkthrough

All countable hit-count, streaming, fault-injection, and probe-budget assertions in Scenarios C & D run **inside self-contained automated Go Tier 2 tests** (each test creates its own isolated `t.TempDir()` home, starts ephemeral countable loopback mock servers on dynamically allocated ports, asserts exact pass events per group via `-json`, and tears everything down cleanly on exit):

```bash
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon \
  -run 'TestUS1|TestUS2|TestUS5|TestUS6CoreLifecycleAndReAdoption' && \
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/sub \
  -run '^TestUS4SubRefreshActiveStream$'
```

*(Two distinct verification paths: (1) execute the self-contained automated Go Tier 2 tests above — plus Tier 1 `go test -mod=vendor -count=1 -race -json ./internal/cli -run '^TestUS3EnvAndRun'` for Scenario A's external-route mock reachability — to verify all countable hit-count, streaming, fault-injection, and probe-budget assertions inside ephemeral `t.TempDir()` homes; or (2) exercise interactive CLI commands manually against `$WORK_HOME` in Scenarios A–D below — offline config/env/snippet steps in Scenarios A & B run standalone, while live traffic/reachability steps in Scenarios A, C, & D against `$WORK_HOME` require local loopback mock listeners launched by the operator.)*

The automated loopback test harness forces every test request explicitly through the target Mihomo listener (`u, err := url.Parse("http://" + net.JoinHostPort(routeHost, strconv.Itoa(routePort))); if err != nil { t.Fatal(err) }; tr := &http.Transport{Proxy: http.ProxyURL(u)}`, bypassing `NO_PROXY`, and verifying listener ingress via Mihomo's `GET /connections` `metadata.inboundName` — plus Hoopa's `GET /v1/connections` `route` projection in Phase 7/Scenario C — alongside direct/upstream hit counters):
- **Whitelist-over-Blacklist precedence proof (zero external DNS)**: Configure `whitelist: [{type: ip_cidr, value: 127.0.0.1/32}]` AND broader `blacklist: [{type: ip_cidr, value: 127.0.0.0/8}, {type: domain_suffix, value: blocked.test}]`!
  - Requesting `http://127.0.0.1:<direct-v4-port>/wl` **explicitly via the `rule-routed` listener** matches BOTH whitelist (`127.0.0.1/32`) and blacklist (`127.0.0.0/8`) → proves whitelist strictly overrides blacklist by hitting the countable local DIRECT v4 server (`0` mock-upstream hits, listener ingress recorded)!
  - Requesting `http://127.0.0.2:<direct-v4-port>/bl` OR `http://blocked.test/` via the `rule-routed` listener matches blacklist → traverses `hoopa-route::main` and increments the countable mock upstream HTTP proxy hit count (`0` direct hits)!
  - Requesting `http://[::1]:<direct-v6-port>/unmatched` via the `rule-routed` listener matches NEITHER whitelist nor blacklist → falls through to `MATCH,DIRECT` and increments the countable local DIRECT v6 server hit count (`0` mock-upstream hits)!
- **Countable mock upstream HTTP proxies** (`sub-a::HK-01`, `sub-a::HK-02`, `sub-b::US-01`) on loopback: receive proxied `blocked.test`, `127.0.0.2`, and `pinned` (`service.test`) requests directly over HTTP proxy without external DNS, returning their upstream node identifier and recording per-node hit counts.
- **Local probe target** (`http://127.0.0.1:<probe-port>/generate_204`) sleeping a small deterministic delay (`5ms`–`10ms`, still orders of magnitude below `timeout_ms`) before returning `204 No Content` (so Mihomo v1.19.9's integer-millisecond truncation never rounds an ultra-fast loopback reply to `0ms` → `503`), plus a mock hanging upstream for Ctrl-C probe cancellation and peak concurrency (`<= 64`) measurement.

Verify permissions and zero path leakage after initialization (Constitution v1.0.1, SC-008):
- All writable private directories under `$WORK_HOME` are `0700` and writable/secret files are `0600`; immutable read-only `$WORK_HOME/state/mihomo-home` (while Mihomo runs) and ephemeral `<tmp>` validation `-d` tighten to `0500` with `0400` staged GeoData files (`mode & 0077 == 0` globally across `$WORK_HOME`), enforced at kernel level by `_core-launch` calling `runtime.LockOSThread()` (remaining pinned to that single OS thread through `SYS_EXECVEAT`/exit!), setting `umask(0077)`, `PR_SET_NO_NEW_PRIVS`, and clearing/forbidding `CAP_DAC_OVERRIDE` before `SYS_EXECVEAT` (preventing Mihomo v1.19.9 `cachefile.Cache()` from creating `0644`/`0666` `cache.db` on `select` even under UID `0`).
- Setting both `HOOPA_HOME=/tmp/unused` and `--home "$WORK_HOME"` writes strictly inside `$WORK_HOME` (`0` files created outside, enforced via Go 1.24–compatible directory-FD `openat2`/`O_NOFOLLOW`/`unix.Renameat` containment across top-level, nested `state/logs`/`cache/subscriptions`/`state/mihomo-home`, and leaf/rotation `mihomo.log`/`mihomo.log.1` symlinks, including managed GeoData downloads and dry-run scratch).

---

## 3. Verification Scenarios by User Story

### Scenario A — Offline Configuration, External Routes & Shell 3-State Restoration (US3, SC-004, SC-005)

Runs **with the daemon stopped** to confirm offline boundaries:

1. **Declare two external routes & test invalid inputs**:
   ```bash
   h route add domestic --type external --url http://127.0.0.1:28080
   h route add domestic-b --type external --url http://127.0.0.1:28082
   # URL containing embedded userinfo or query string must fail (exit 3, code=validation_failed);
   # password-bearing userinfo redaction is additionally verified with synthetic runtime strings in unit tests:
   h route add bad-cred --type external --url http://user-only@127.0.0.1:28080
   h route add bad-query --type external --url "http://127.0.0.1:28080/?token=abc"
   # Duplicate route name must fail specifically with duplicate-name validation error (exit 3):
   h route add domestic --type external --url http://127.0.0.1:28081
   ```
2. **Verify `env` 3-state restoration per shell (`bash` and `zsh` natively; `fish` and `pwsh` when installed + golden script checks for all four — automated with isolated `t.TempDir()` homes per shell in `TestUS3EnvAndRun*`; when stepping through manually, either create a separate `$WORK_HOME` per shell OR re-run `route add domestic-b --type external --url http://127.0.0.1:28082` before testing the next shell because this walkthrough deletes `domestic-b` mid-flow)**:
   - First export the resolved absolute binary path in the parent shell (`export HOOPA_BIN="$(realpath ./bin/hoopa)"`), then run the per-shell copyable initialization one-liner (defining both `hoopa-env` and the `hoopa` wrapper pinning `"$HOOPA_BIN"` and absolute `--home` — so inside each shell, invoke `hoopa route remove domestic-b` rather than the `bash`-only `h` alias, and child shells stay immune to `cd`!):
     - **`bash`**: `eval "$("$HOOPA_BIN" --home "$WORK_HOME" env init bash)"`
     - **`zsh`** (verified safe under `zsh -f -u` `nounset`): `eval "$("$HOOPA_BIN" --home "$WORK_HOME" env init zsh)"`
     - **`fish`**: `"$HOOPA_BIN" --home "$WORK_HOME" env init fish | source`
     - **`pwsh`**: `Invoke-Expression ((& $env:HOOPA_BIN --home $env:WORK_HOME env init pwsh) -join [Environment]::NewLine)`
   - Initialize the 3-state baseline using each shell's native syntax:
     - **`bash`/`zsh`**: `unset HTTP_PROXY; export HTTPS_PROXY=""; export ALL_PROXY="http://127.0.0.1:9999"`
     - **`fish`**: `set -eg HTTP_PROXY; set -gx HTTPS_PROXY ""; set -gx ALL_PROXY "http://127.0.0.1:9999"`
     - **`pwsh` (`7.5+`)**: `Remove-Item Env:HTTP_PROXY -ErrorAction SilentlyContinue; $env:HTTPS_PROXY = ""; $env:ALL_PROXY = "http://127.0.0.1:9999"`
   - Run `hoopa-env on domestic`, verify `hoopa-env status` (`state: active`), verify forked/child-process isolation even from a different working directory (`( cd /tmp && hoopa-env status )` in `bash`/`zsh`; `fish -c 'cd /tmp; "$HOOPA_BIN" --home "$WORK_HOME" env init fish | source; hoopa-env status'` in `fish`; `pwsh -Command 'Set-Location /tmp; Invoke-Expression ((& $env:HOOPA_BIN --home $env:WORK_HOME env init pwsh) -join [Environment]::NewLine); hoopa-env status'` in `pwsh` → `state: inherited`), repeat `hoopa-env on domestic`, **successfully switch** via `hoopa-env switch domestic-b`, delete `domestic-b` via `hoopa route remove domestic-b` (using the initialized `hoopa` wrapper that pins `--home`), then run `hoopa-env off`.
   - Assert exact 3-state restoration across all 8 managed variables: `HTTP_PROXY` is **unset**, `HTTPS_PROXY` is **set and empty (`""`)**, `ALL_PROXY` is `"http://127.0.0.1:9999"`, export attributes match baseline, and `HOOPA_ROUTE` is unset.
   - Note for `pwsh`: on `pwsh 7.5+`, verify full 3-state restoration including `""`; on PowerShell `< 7.5`, verify first activation (`on` or unactivated `switch`) aborts pre-mutation with exit `1` and `0` variable changes when any managed variable starts as `""`.
   - Verify `hoopa-env on` without a route argument fails with exit `6` listing available routes when `default_route` is unset.
3. **Verify copyable target snippets (`env show`)**:
   - Run `h env show domestic --target <t>` for `bash`, `zsh`, `fish`, `pwsh`, `cursor`, `node`, `pi`, `docker` (verifying Linux `--network=host` loopback snippet by default and `--docker-host host.docker.internal` gateway rewrite when explicitly requested), `dotenv`, `ide`, `t3-acp` and verify proper escaping, absolute pinned binary/`--home` for `t3-acp`, and target-specific variables (`NODE_USE_ENV_PROXY=1`, `PI_PROXY_CURSOR`).
4. **Verify direct routed execution (`run`) & external route reachability**:
   - Confirm `h run domestic -- sh -c 'printf "%s\n" "$HTTP_PROXY"; exit 42'` prints `http://127.0.0.1:28080` and exits with exact code `42`.
   - Verify basic reachability & egress check through the named `external` route (`domestic`) against a local loopback mock proxy & target via `h run domestic -- ...` (runs automatically with self-contained loopback mocks inside Tier 1 `TestUS3EnvAndRun*` in `internal/cli/cmd_env_run_test.go`, or manually against an operator-started local loopback HTTP proxy listening on `127.0.0.1:28080`).
   - Confirm `h run unpublished-route -- /bin/true` fails with exit `6` without spawning `/bin/true`.
   - Confirm bare missing/non-executable commands return `127` / `126`.
   - Measure startup overhead (SC-005): run `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -json ./internal/cli -run '^TestRunStartupLatencySC005$'` (asserting `Action == "pass"` from `-json`, aligned with `T064`), which self-builds a release binary from the module root into `t.TempDir()` and runs 100 samples comparing `hoopa run domestic -- /bin/true` vs direct `/bin/true`, strictly enforcing `p50 <= 15ms` by default on `linux/amd64` (or whenever `HOOPA_ENFORCE_LATENCY=1`) and reporting `GOOS`/`GOARCH`, host CPU, `p50`/`p95`, and `threshold_enforced=true|false`.

### Scenario B — Multi-Subscription Layering, Dry-Run & Security Rejections (US4, US6, SC-002, SC-006)

1. **Import two disposable copies of sanitized fixture subscriptions containing colliding node names (`HK-01`)** (copying into `"$WORK_HOME/inputs/"` keeps repository fixtures clean and allows controlled failure injection/restoration in B.4 and C.3):
   ```bash
   install -d -m 0700 "$WORK_HOME/inputs"
   install -m 0600 testdata/fixtures/v1/sub-a.yaml "$WORK_HOME/inputs/sub-a.yaml"
   install -m 0600 testdata/fixtures/v1/sub-b.yaml "$WORK_HOME/inputs/sub-b.yaml"
   h sub add sub-a --file "$WORK_HOME/inputs/sub-a.yaml"
   h sub add sub-b --file "$WORK_HOME/inputs/sub-b.yaml"
   h policy whitelist add --type ip_cidr 127.0.0.1/32
   h policy blacklist add --type ip_cidr 127.0.0.0/8
   h policy blacklist add --type domain_suffix blocked.test
   h route add main --type rule-routed --port 28088 --sub sub-a
   h route add pinned-b --type pinned --port 28089 --sub sub-b --include "US"
   # Cross-type collision against existing external route must fail (exit 3):
   h route add domestic --type pinned --port 28099 --sub sub-a
   ```
2. **Verify deterministic offline dry-run & offline `apply` refusal**:
   - Run `h apply --dry-run --json` twice back-to-back while daemon is stopped → confirm **byte-identical** compiled output digest, `0` writes to `$WORK_HOME/state/`, and `planned_listeners[]` + structured `route_diff` present; verify clean namespace separation (`sub-a::HK-01` vs `sub-b::HK-01`) via `h sub show sub-a` / `h sub show sub-b` (and automated `TestUnitCompiler*`).
   - Run live `h apply` while daemon is stopped → confirm exit `4` (`daemon_offline`) and zero disk snapshot mutations.
3. **Verify concurrent offline edits (FR-014)**:
   - Run two parallel `h route add ...` invocations against the same `--home` while daemon is stopped → confirm both routes persist cleanly with zero lost updates via `.config.lock` (then remove temporary test routes).
4. **Verify subscription refresh failure preservation (FR-006)**:
   - Overwrite `"$WORK_HOME/inputs/sub-a.yaml"` with `install -m 0600 testdata/fixtures/v1/sub-empty.yaml "$WORK_HOME/inputs/sub-a.yaml"` and run `h sub update sub-a` → confirm prior valid cache remains intact and output reports both failure and cached snapshot age, then restore via `install -m 0600 testdata/fixtures/v1/sub-a.yaml "$WORK_HOME/inputs/sub-a.yaml"` so Scenario C starts with a valid `0600` `sub-a` source!
   - Attempt `h sub add bad-init --file testdata/fixtures/v1/sub-empty.yaml` → confirm rejection stating no cached fallback exists.
5. **Verify Control API security gates (SC-006)**:
   - Start `h daemon run --listen 0.0.0.0:28090`, `--listen [::]:28090`, `--listen 127.0.0.2:28090`, `--listen 127.0.0.1:0`, and `--listen 192.0.2.10:28090` → all MUST fail startup immediately with exit `3`.
   - Start `h daemon run --listen 127.0.0.1:28090` → verify unauthenticated and wrong-token HTTP requests across all 18 `/v1/*` method+path pairs return HTTP `401` (`unauthorized`).

### Scenario C — Concurrent Multi-Route Isolation, Uninterrupted Switching & Fail-Closed (US1, US5, SC-001, SC-003, SC-007)

Executed automatically with self-contained countable loopback direct targets and mock upstreams via `GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/daemon -run 'TestUS1|TestUS5' && GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./internal/sub -run TestUS4SubRefreshActiveStream` (parsing `-json` to assert non-zero passing events and `0` unexpected skips **independently for each of the three groups**: `TestUS1*`, `TestUS5*`, AND `TestUS4SubRefreshActiveStream`; CLI workflow steps below show the exact user commands exercised by the harness and reproducible manually against `$WORK_HOME` for CLI control flow):

1. **Publish & verify first-start vs. idempotent zero-reload `apply` (SC-002)**:
   - Run `h apply --json` (first publication starting core) → confirm `action: "applied"`, `starts: 1`, `reloads: 0`, and all expected endpoints verified against managed Mihomo PID.
   - Repeat `h apply --json` with unchanged healthy state → confirm `action: "noop"`, `starts: 0`, `reloads: 0`.
2. **Concurrent multi-route isolation & uninterrupted stream switching / subscription refresh (SC-001)**:
   - Start a long-lived streaming HTTP response over `pinned-b` (Route B, targeting `service.test` via mock upstream).
   - Concurrently send forced-proxy requests (`curl --noproxy '' -x http://127.0.0.1:28088`, clearing ambient `NO_PROXY` and verifying `route == "main"` in Hoopa's `GET /v1/connections` [or raw `metadata.inboundName == "hoopa-in::main"` on Mihomo's controller `GET /connections`] while an active request runs) over `main` (Route A): verify whitelisted `http://127.0.0.1:<direct-v4-port>/wl` (matching both `whitelist 127.0.0.1/32` and `blacklist 127.0.0.0/8`) and unmatched `http://[::1]:<direct-v6-port>/unmatched` traverse the `main` listener and increment local DIRECT hit counts (`0` mock-upstream hits), while `http://blocked.test/` and `http://127.0.0.2:<direct-v4-port>/bl` traverse `hoopa-route::main` and increment mock-upstream hit counts (`0` direct hits).
   - While Route B's stream is active, switch Route A's node via `h select main sub-a::HK-02` (and test single-step `h pick main`), AND refresh Route A's subscription cache via `h sub update sub-a` + `h apply --dry-run`.
   - Assert **0 disconnects, 0 reconnects, and 0 reloads** on Route B's stream and confirm subsequent Route A requests hit `sub-a::HK-02` (note: live config-reloading `h apply` triggers Mihomo v1.19.9 `PUT /configs` which closes active connections inside Mihomo, so `sub update` stays decoupled from `apply`).
3. **Manual selection persistence & fallback notice (FR-019)**:
   - Republish or `h core restart` → confirm `sub-a::HK-02` is restored automatically.
   - Remove `sub-a::HK-02` from `"$WORK_HOME/inputs/sub-a.yaml"` while keeping `sub-a::HK-01`, run `h sub update sub-a` and `h apply` → confirm `starts: 0`, `reloads: 1`, and fallback to `sub-a::HK-01` with explicit `fallback_notices` (`selection_synced: true`, `fallback_active: true`).
   - Restore `install -m 0600 testdata/fixtures/v1/sub-a.yaml "$WORK_HOME/inputs/sub-a.yaml"`, run **`h sub update sub-a`** then `h apply`, and assert `sub-a::HK-02` (original `desired_node`) is automatically restored!
4. **Fail-Closed `block` vs. `reject` verification (SC-003)**:
   - Change `pinned-b` filter to match zero nodes under default `empty_policy: block` → `h apply` exits `3` pre-activation (`0` starts, `0` reloads, `state.json` untouched).
   - Switch `pinned-b` to `empty_policy: reject` → `h apply` succeeds; requests entering `pinned-b` (including explicit CONNECT to loopback) are explicitly rejected with `0` hits on direct target and mock upstream while `main` continues forwarding normally.
   - Verify `rule-routed` (`main`) empty group under `empty_policy: reject` rejects `blocked.test` while keeping whitelisted `127.0.0.1:<direct-v4-port>` and unmatched `[::1]:<direct-v6-port>` direct.
   - Restore **both** `main` (`--clear-include`, `--empty-policy block`) and `pinned-b` (`--include "US"`, `--empty-policy block`), then run `h apply` so both routes are active and healthy before Step 5 and Scenario D.
5. **Cancelable latency probing & copy-friendly `watch` (SC-007)**:
   - Run `h delay main --url http://127.0.0.1:28199/generate_204` against a mock hanging upstream and send `SIGINT` (Ctrl-C) → confirm terminal control returns in `< 1s` with exit `130`, peak upstream concurrency stays `<= 64` (even across daemon restart), and daemon stays responsive to subsequent `h status`.
   - Verify `h conns list`, `h conns close <id>`, `h conns close-all --host service.test`, `h watch --json` (NDJSON), and `h core logs --lines 20`.

### Scenario D — Automatic Verified Rollback & Decoupled Core Re-Adoption (US2, US6, SC-003)

1. **Port hijack & existing-route port-migration rollback (SC-003)**:
   - Bind an unrelated local TCP listener on port `28095`.
   - **(a) New-route port hijack**: Add a temporary managed route `hijack-test` on port `28095` and run `h apply`. Even though Mihomo `PUT /configs?force=true` (`{"payload":...}`) returns `204`, Hoopa's `/proc/<pid>/fd` + `/proc/<pid>/net/tcp` verification detects that `28095` is NOT owned by the managed Mihomo PID, automatically rolls back to LKG via same-PID `payload` (`reloads: 2, starts: 0`), re-verifies all prior endpoints, exits `7`, and leaves the external listener on `28095` completely undisturbed. Remove temporary route `h route remove hijack-test`.
   - **(b) Existing-route port migration conflict**: Update existing active route `pinned-b` from port `28089` to occupied port `28095` (`h route update pinned-b --port 28095`) and run `h apply`. In Mihomo v1.19.9 (`listener/listener.go#L595-L618`), migrating an existing route to an occupied port closes `28089` while retaining `28089` in its internal listener config map so same-PID hot LKG reload skips re-opening `28089`; Hoopa detects `28089` is still closed and executes ONE automatic controlled new-PID LKG recovery (`newPID != oldPID`, `reloads: 2, starts: 1`) BEFORE final isolation, restoring `pinned-b` on `28089` cleanly, exiting `7`, and leaving the external listener on `28095` untouched. Restore `h route update pinned-b --port 28089` so desired config again matches the healthy LKG baseline before Step 2.
2. **Degraded-state re-verification (FR-011)**:
   - Simulate missing/dead managed listener while desired config matches LKG → repeating `h apply` MUST NOT return a healthy no-op; it re-verifies and repairs or rolls back/fails explicitly.
3. **First-time activation failure without LKG in an isolated fresh home (FR-013)**:
   - Create an independent `$FRESH_HOME` with its own dedicated daemon/controller ports (`28190`/`28191`), start `./bin/hoopa --home "$FRESH_HOME" daemon run` in the background, import `sub-a`, declare a managed route targeting an already-occupied loopback port (e.g., `28195`), and run `./bin/hoopa --home "$FRESH_HOME" apply` → confirm Hoopa stops/closes only its own unverified Mihomo listeners, leaves the external listener on `28195` untouched, and exits `8`.
   - Stop the fresh daemon cleanly (`./bin/hoopa --home "$FRESH_HOME" daemon stop`), clean up `$FRESH_HOME`, and return to `$WORK_HOME` (`h ...`) for Step 4.
4. **Decoupled daemon restart & `pidfd` core re-adoption (FR-021, Clarification Q1)**:
   - Back on `$WORK_HOME`, keep an active stream running over `pinned-b`.
   - Run `h daemon stop` (which waits via `pidfd` until the old daemon generation exits cleanly) and immediately restart `h daemon run` on the exact same address → assert **0 `EADDRINUSE`**, **0 interruption** to the stream, **0 duplicate Mihomo processes**, bounded `_log-sink` pre-disk redaction during daemon downtime, and `h core status --json` shows the original PID cleanly re-adopted as `healthy`.
   - Finally run `h core stop` (confirming clean shutdown with zero orphan Mihomo or `_log-sink` processes) followed by `h daemon stop` (releasing port `28090` cleanly so repeating the walkthrough never hits `EADDRINUSE`).

---

## 4. Required Evidence Tiers for PR & Verification Summaries

Per the Constitution, every verification report MUST separate results into three explicit tiers (parsing `go test -mod=vendor -count=1 -race -json ./...` to assert non-zero passing events and `0` unexpected skips independently for every mutually exclusive Tier 1 and Tier 2 group):

### Tier 1 — Offline Unit & Fixture Checks (13 Groups, Zero Mihomo Binary Required)

Run `fmt_out=$(gofmt -l cmd internal) && test -z "$fmt_out"` (dedicated CI step; `&&`-chained locally per §1), `GOTOOLCHAIN=local GOPROXY=off go vet -mod=vendor ./...`, `GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o ./bin/hoopa ./cmd/hoopa`, and the anchored Tier 1–only command below (runs completely without `/bin/mihomo`, selecting strictly the 13 Tier 1 groups; use the unfiltered `./...` gate in §1 on hosts provisioned with `/bin/mihomo` to verify all 20 groups together):

```bash
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./... \
  -run '^(TestUnitStore|TestUnitRoute|TestUS3EnvAndRun|TestUnitCompiler|TestUnitApplyDryRun|TestUnitSub|TestUnitPolicy|TestUnitOps|TestUnitControlAPISecurity$|TestUnitHomeRedirectionAndPermissions$|TestUnitGeodata|TestContractRegression|TestRunStartupLatencySC005$)'
```

- `TestUnitStore*` — Go 1.24 dir-FD containment, atomic-write pre-replace vs `ErrDirSyncUnconfirmed`, pairwise-disjoint XDG, 2-phase 1:1 `<config>`↔`<state>` binding (`.state-owner.json` + `config_dir`), `LOCK_SH`/`LOCK_EX` & `.config-tx.json` overlay.
- `TestUnitRoute*` — Route validation, reverse-order `(R1) apply-tx → (R2) state` name reservation, 3-attempt seqlock offline resolver.
- `TestUS3EnvAndRun*` — `env init`/`show` (`--home`/`HOOPA_HOME` pinning, raw `env on` exit-`2` help), native `bash`/`zsh -f -u` (plus conditional `fish`/`pwsh`) 3-state restoration, offline `run` (`origUmask` restore, `external` route mock reachability, exit passthrough).
- `TestUnitCompiler*` — Determinism, §6 canonical SHA-256 vector (`baf4e553bf6a0031`), ASCII-only key guard + canonicalization, outbound/file-path/WireGuard/`override.yaml` validation, pure-Go MMDB/GeoSite validator (`0` subprocess spawns).
- `TestUnitApplyDryRun*` — Pure-Go offline dry-run diff (`policy_rules`/`no_proxy`/`log_level`), symlink/XDG containment, HTTP `400` checks.
- `TestUnitSub*` / `TestUnitPolicy*` — Multi-subscription cache/GC, positive-only GFWList, explicit `direct`/`--route` fetch path.
- `TestUnitOps*` — CLI flags, 1-based ranges, non-fullscreen `pick`/`watch` NDJSON, `delay` `200` vs `504` / `499` unit checks.
- `TestUnitControlAPISecurity` — 18-endpoint `401` Bearer auth, loopback bind rejection, `> 1 MiB` body cap.
- `TestUnitHomeRedirectionAndPermissions` — `--home` > `HOOPA_HOME` containment, `0700`/`0600` (`0500`/`0400` read-only `-d`) & `umask(0077)` audit.
- `TestUnitGeodata*` — Offline GeoData lookup precedence and `LOCK_EX` atomic download switch.
- `TestContractRegression*` — Golden `v1` schemas & API payloads in `testdata/fixtures/v1/golden/` (incl. `reloads: 2, starts: 0` / `reloads: 2, starts: 1` / `starts: 2, reloads: 0` receipts and 2-node all-timeout `200`).
- `TestRunStartupLatencySC005` — Self-building 100-sample `hoopa run` latency gate (`p50 <= 15ms`, logging `threshold_enforced`).

### Tier 2 — Isolated Local Mihomo Integration Tests (7 Groups, Reported Alongside Exact `mihomo -v`)

Executed strictly against local official `/bin/mihomo` on ephemeral loopback ports (mutually exclusive from all Tier 1 prefixes, including `TestUS3EnvAndRun*`):

```bash
GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -count=1 -race -json ./... \
  -run '^(TestMihomoCompilerValidate|TestTier2ApplyDryRunMihomo|TestUS1|TestUS2|TestUS4SubRefreshActiveStream$|TestUS5|TestUS6CoreLifecycleAndReAdoption$)'
```

- `TestMihomoCompilerValidate*` — FD-pinned `_core-launch --validate` (`LockOSThread` + privilege drop, `NoNewPrivs == 1`/`CAP_DAC_OVERRIDE == 0` + `0500` `-d` `EACCES` write denial, binary-swap inode check, `CLASH_CONFIG_STRING` stripping, WireGuard, `empty_rejected` omission, valid synthetic `geosite.dat`, `0500` corrupt-GeoData spy asserting `spyHTTPHits == 0`).
- `TestTier2ApplyDryRunMihomo*` — End-to-end CLI & HTTP `apply --dry-run` against real `/bin/mihomo -t` (`0` writes under `state/`, byte-identical cold digest).
- `TestUS1*` — Concurrent `rule-routed` + `pinned` isolation, whitelist > blacklist precedence, `NoNewPrivs == 1`/`CAP_DAC_OVERRIDE == 0` (`CapEff`/`CapPrm`) + passing `0500` `-d` `EACCES` write-denial check + `0` `cache.db`, zero-disconnect Route A `select`, Fail-Closed `block`/`reject`, `metadata_only` commits, offline seqlock guard, `0` zombie children.
- `TestUS2*` — SC-003 pre-check matrix, Universal WAL-First `noop`/`metadata_only` replay (incl. `empty_rejected` Route A + uncertain Route B union, `GET /v1/routes` & `GET /v1/status` `200` `live_node: null` during paused replay & after `(W2)` failure), PID-bound `selector-taint.json`, new-route hijack (`reloads: 2, starts: 0`) AND existing-route port-migration rollback (`reloads: 2, starts: 1`, `newPID != oldPID`), late-`PUT /configs` race prevention, pre-mutation LKG `sha256sums`, GeoData A/B controlled restart & `isolated` vs `stopped` recovery, no-LKG stop-only path, `(W1)`/`(W2)`/`(W3)` & `finalizeCommittedTx()` durability tests, `LOCK_EX` `desiredInputsSHA256` 3-attempt `409 generation_conflict`, and Case 2a/2b/2c/2d crash recovery.
- `TestUS4SubRefreshActiveStream` — Zero-disconnect `sub update` + `apply --dry-run` on an active sibling stream.
- `TestUS5*` — Idle-epoch `groups`/`nodes`, ABA-safe `generation` guard, `budgetDirty`/`budgetDirtySeq` (incl. `clean → dirty → clean` returning `409 route_unavailable`), 4-connection `GET`/`DELETE /v1/connections` attribution, `delay` `5ms`–`10ms` reachable / `200` all-timeout / `504` `delayRequestDeadline` / `< 1s` Ctrl-C exit `130`, single-attempt identity-pinned `<= 64` `probe-window.json` budget across mid-flight drops, `SIGKILL`, and chained restarts.
- `TestUS6CoreLifecycleAndReAdoption` — `core start/stop/restart/status/logs`, `0` zombie children, bounded `sinkReadyPipe` & `waitLogSinkDrained(ctx)` (4-case `.log-sink-state.json`), merged Step 5b+5c startup re-adoption (mixed missing-listener + tainted-route `0` intermediate `available` publish, Step 5c failure escalating via `rollbackOrIsolate`), `controller_listen` migration, decoupled `daemon stop` (`shutdownCoord`, `sealed` probe budget, `pidfd` wait + same-address restart), 2-phase `.state-owner.json` recovery, and dir-FD `_log-sink` symlink/rotation redaction.

### Tier 3 — Explicitly Opted-In Live External Network / Real AI Agent Tests

Disabled by default (`HOOPA_LIVE_TESTS=1`); MUST be marked *unverified* unless explicitly executed against live external networks or real AI agents.
