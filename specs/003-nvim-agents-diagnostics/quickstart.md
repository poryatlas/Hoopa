# Quickstart and validation guide: Hoopa v0.3 M1

**Scope**. This branch implements the first Linux SSH milestone, US1 and US2. Tiers 1 and 2 use local client stand-ins, temporary homes and synthetic subscriptions. They require no provider account, installed agent or public endpoint.

## Existing baseline

From the repository root on Linux with Bash, Go 1.24+, vendored dependencies and a C compiler for race instrumentation, run the focused v0.2 regression subset.

```bash
export GOTOOLCHAIN=local GOPROXY=off
go test -mod=vendor -count=1 -race ./internal/{cli,envfmt,route,notify,daemon,platform} \
  -run '^(TestUnitRoute|TestUS3EnvAndRun(ShowSnippets|ManagedGuards|OverlayAndReservation)|TestV2UnitCLIFallbackCausesMatrix$|TestV2UnitNotifyPayloadGoldens|TestV2ContractRegression|TestAppVersionAndUsage$|TestV2UnitPlatformProc)'
```

On `7d1b8b6` the six selected packages passed this command. Formatting, offline vet and the zero-CGO build with an empty module cache also passed. An isolated CLI smoke test confirmed version `0.2.0`, the pre-feature unknown-command exit 2 for `doctor`, the existing ACP argument template and updated external resolution after changing a declared port. It did not connect to the proxy. The earlier CI pass was reported in the handoff. The pre-implementation check omitted the full suite because the host lacked `/bin/zsh` and `/bin/mihomo`. The M1 runs below use a separate test environment.

## M1 verification on Linux

The 2026-12-19 worktree is based on `7d1b8b6`. The tests used Go 1.26.8 on Linux/amd64 with vendored modules, `GOPROXY=off` and temporary homes. A temporary mount namespace supplied Zsh 5.9 and official unmodified Mihomo v1.19.35. The test network namespace allowed only loopback. The CLI version remains `0.2.0` until release work.

- **Tier 1** passed independently under the race detector with 401 top-level tests. The verifier found all 63 required entries, including the reducer and its 16 exact case paths. It also rejected synthetic missing, mispackaged, skipped and failed cases in both evidence modes, including a passing parent with one missing child.
- The offline smoke test and the separate reducer command passed. The v0.2 home test preserved both alert suggestions and the offline file image, with no additional subscription fetch. A real CLI process handled Ctrl+C during a stalled read and SIGTERM during each self-check run. The late-interrupt case checks a second signal with only 300 ms remaining.
- The first combined run exposed a v0.2 notification claim timeout that surfaced SQLite's interruption error. The claim loop now preserves cancellation when no claim was obtained. The existing assertion and its 80 ms timeout remain intact.
- **Tier 1 and Tier 2** passed together on the final race run. All 504 top-level tests passed with no skipped tests or subtests. The verifier found all 76 required entries. Six saved launch definitions reached the intended upstream across 48 local requests, including rollback and daemon absence. Managed TCP observation distinguished pinned proxy traffic from rule-routed direct traffic. The closed-port self-check exercised refusal and bypass with a controlled adapter.
- Formatting, offline vet, the zero-CGO build with an empty module cache, all three focused race suites and the repository documentation and whitespace checks passed.
- **Tier 3** was not run. No actual coding agent, provider account, external subscription, webhook or public echo service was tested. Neither the editor nor cross-route diff is part of this milestone.

### SC-005 startup measurements

The standalone Tier 1 run used an AMD Ryzen 9 3900X, a non-race zero-CGO binary, an external declaration and no daemon. The figures are paired elapsed-time differences against `/bin/true`, after five warmups and 100 measured pairs per command. Every median was below 15 ms.

| Operation | p50 (ms) | p95 (ms) |
| --- | ---: | ---: |
| `run --target generic` | 6.15 | 8.05 |
| `run --target cursor` | 6.17 | 7.79 |
| `run --target t3-acp` | 6.26 | 8.42 |
| `run --target pi` | 6.01 | 7.38 |
| `run --target codex` | 6.58 | 8.26 |
| `run --target claude` | 6.30 | 7.82 |
| `env resolve` | 5.01 | 5.97 |

## First independent implementation

T001 tests a pure reducer with synthetic facts and a fixed clock. Require the exact subtest names below under `TestV3DoctorReport`. Use healthy, complete managed inputs and passing ingress unless a row overrides them. Omitted actions have no vote. The first two result columns are the T001 assertions. Verify the exit column at the CLI boundary in T004–T009 for inspection and T023 for explicit actions.

| Subtest | Input | Overall | Outcome | CLI exit |
| --- | --- | --- | --- | --- |
| `empty` | Empty overview | unknown | complete | 0 |
| `unbound_refresh` | No routes, one subscription with failed refresh | warn | complete | 0 |
| `one_failed` | Overview with only one rejected route | fail | finding | 1 |
| `named_failed` | Select that same rejected route or a missing name | fail | route_unavailable | 6 |
| `offline_external` | Named declaration only, offline | unknown | complete | 0 |
| `tcp_timeout` | Inconclusive ingress, action suppressed | unknown | finding | 1 |
| `health_outage` | Listener reachable, route outage, subscription healthy | warn | complete | 0 |
| `probe_only` | Echo IP and region, client unknown | pass | complete | 0 |
| `region_missing` | Valid IP without region, client unknown | warn | complete | 0 |
| `no_telemetry` | Observation requested without live telemetry | unknown | finding | 1 |
| `unique_path` | One verified proxied path, reuse advisory | pass | complete | 0 |
| `pinned_conflict` | Correlated pinned direct conflict, verdict unknown | fail | finding | 1 |
| `baseline_failed` | No fresh baseline reply, trial omitted | unknown | finding | 1 |
| `refused` | Valid baseline and verified refusal, client unknown | pass | complete | 0 |
| `bypass` | Fresh negative-trial reply plus missing age | fail | finding | 1 |
| `deadline` | Inventory available, work unfinished | unknown | finding | 1 |

Repeat with shuffled route and subscription input. Assert identical sorted output, stable reason codes and no promotion of an unknown client. No listener, home, daemon, external client or Mihomo is required. Run this standalone check from the repository root with Bash and Python 3.

```bash
(
  set -euo pipefail
  out=$(mktemp)
  trap 'rm -f "$out"' EXIT
  GOTOOLCHAIN=local GOPROXY=off go test -mod=vendor -race -count=1 -json ./internal/doctor \
    -run '^TestV3DoctorReport$' >"$out"
  python3 - "$out" <<'PY'
import json, sys
root = "TestV3DoctorReport"
names = """empty unbound_refresh one_failed named_failed offline_external tcp_timeout
health_outage probe_only region_missing no_telemetry unique_path pinned_conflict
baseline_failed refused bypass deadline""".split()
required = {root} | {root + "/" + name for name in names}
passed = set()
with open(sys.argv[1], encoding="utf-8") as events:
    for line in events:
        event = json.loads(line)
        action = event["Action"]
        if action in {"fail", "skip", "build-fail"}:
            sys.exit("Unsuccessful test event: " + event.get("Test", action))
        if action == "pass" and event.get("Package") == "github.com/poryatlas/hoopa/internal/doctor":
            passed.add(event.get("Test", ""))
if required - passed:
    sys.exit("Missing passes: " + ", ".join(sorted(required - passed)))
PY
)
```

## Acceptance gates

Run the [formatting, vet, offline build and focused checks](plan.md#constitution-check) and both suites below. The full Tier 1 suite also requires Python 3, `/bin/bash` and `/bin/zsh`. Provision these before starting offline work. Use temporary homes and sanitized fixtures only. Retain all [v0.2 prerequisites](../002-metering-health-alerts/quickstart.md), including the separate zero-CGO build and race-enabled tests.

Run the suites in a network namespace with only loopback enabled. The socket tests must rule out other owners of both ends of a connection. An unreadable same-user process in the same namespace can make that check inconclusive. [CI](../../scripts/ci-go-test.sh) sets up the namespace and drops privileges before running Go. On Linux with unprivileged user namespaces and Bubblewrap available, start a shell from the repository root with `bwrap --unshare-net --dev-bind / / --proc /proc -- bash` and run the commands below there.

### Tier 1 — offline units, fixtures and contracts

Keep the CI selector and verifier synchronized when adding groups. Match the package and exact top-level name below even when the selector uses a prefix. Each package/group pair must record at least one top-level pass. In both evidence modes require the exact 16 `internal/doctor:TestV3DoctorReport/<case>` passes from the [standalone check](#first-independent-implementation) in addition to the parent. Verify rejection of a passing parent with a missing, skipped, failed or wrong-package subtest. Fail on any unexpected skip, missing group or failed process. Run with no Mihomo dependency.

```bash
(
  set -eu
  export GOTOOLCHAIN=local GOPROXY=off
  out=$(mktemp)
  trap 'rm -f "$out"' EXIT
  rc=0
  go test -mod=vendor -count=1 -race -json ./... \
    -run '^(TestUnitStore|TestUnitRoute|TestUS3EnvAndRun|TestUnitCompiler|TestUnitApplyDryRun|TestUnitSub|TestUnitPolicy|TestUnitOps|TestUnitControlAPISecurity$|TestUnitHomeRedirectionAndPermissions$|TestUnitGeodata|TestContractRegression|TestAppVersionAndUsage$|TestUnitPlatformPidfdAndDeletedExecutable$|TestRunStartupLatencySC005$|TestV2UnitStore|TestV2UnitCoreWS|TestV2UnitPlatformProc|TestV2UnitSub|TestV2UnitMeter|TestV2UnitHealth|TestV2UnitNotify|TestV2ContractRegression|TestV2UnitCLIFallbackCausesMatrix$|TestV3Doctor|TestV3Contract|TestV3Agent|TestV3Startup)' >"$out" || rc=$?
  python3 scripts/check-test-evidence.py --mode tier1 --rc "$rc" "$out"
)
```

| Additional required group | Packages under `internal/` |
| --- | --- |
| `TestV3DoctorReport`, `TestV3DoctorInventory`, `TestV3DoctorProbe`, `TestV3DoctorObserve`, `TestV3DoctorSelfCheck` | `doctor` |
| `TestV3DoctorSocket` | `platform` |
| `TestV3DoctorLock` | `store` |
| `TestV3DoctorRouteReader`, `TestV3DoctorRead`, `TestV3DoctorActions`, `TestV3DoctorSecurity`, `TestV3ContractDoctorEntry` | `cli` |
| `TestV3ContractControl` | `daemon` |
| `TestV3AgentAssignments` | `envfmt` |
| `TestV3AgentLaunch`, `TestV3StartupProfiles`, `TestV2UnitCLIFallbackCausesMatrix` | `cli` |

### Tier 2 — isolated local integration

Requires official unmodified `/bin/mihomo` v1.19.9+ and local fixtures. The full evidence groups include `internal/daemon:TestV3US1AgentMihomo` and `internal/daemon:TestV3US2DoctorMihomo`. If the binary is absent, record Tier 2 as unverified. The full run includes Tier 1.

```bash
(
  set -eu
  export GOTOOLCHAIN=local GOPROXY=off
  test -x /bin/mihomo
  /bin/mihomo -v
  out=$(mktemp)
  trap 'rm -f "$out"' EXIT
  rc=0
  go test -mod=vendor -count=1 -race -timeout=20m -json ./... >"$out" || rc=$?
  python3 scripts/check-test-evidence.py --mode full --rc "$rc" "$out"
)
```

## Acceptance scenarios

### A. Alert entry and degraded homes

A minimal offline smoke test after the first CLI slice uses only an isolated home. The external port below is a declaration and is never dialed.

```bash
(
  set -eu
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  export HOOPA_HOME="$work/home"
  GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go build -mod=vendor -o "$work/hoopa" ./cmd/hoopa
  "$work/hoopa" doctor
  test ! -e "$HOOPA_HOME"
  "$work/hoopa" route add local --type external --url http://127.0.0.1:28080
  "$work/hoopa" doctor --route local --offline --json >"$work/report"
  python3 - "$work/report" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["schema_version"] == "v1" and report["ok"]
data = report["data"]
assert (data["scope"], data["source"], data["overall"]) == ("route", "offline_snapshot", "unknown")
assert data["subscriptions"] == [] and len(data["routes"]) == 1
route = data["routes"][0]
assert route["name"] == "local" and route["ingress"]["status"] == "skipped"
assert route["ingress"]["reason"] == "offline" and route["port"] == 28080
assert route["client_path"]["verdict"] == "unknown" and route["snapshot"] is None
PY
  rc=0
  "$work/hoopa" doctor --route missing --offline --json >"$work/missing" || rc=$?
  test "$rc" -eq 6
  python3 - "$work/missing" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
assert report["ok"] and report["data"]["overall"] == "fail"
row, = report["data"]["routes"]
assert row["name"] == "missing" and row["availability"]["reason"] == "route_not_found"
assert row["ingress"]["status"] == "skipped" and row["ingress"]["reason"] == "offline"
PY
)
```

- **Tier 1 · Alert entry**. Replay sanitized opening, recovery and rollback events. Assert both suggested fields, dispatch literal `hoopa doctor` without evaluating event text, compare text and JSON and verify no default route requirement. Check the single-failure scope pair from T001. Include a route-less refresh warning, an unlinked same-name registration, and differing route/subscription signals. Test two homes, read-only roots, pending config intent, corrupt discovery, wrong peer/token, missing or unsafe image on offline reads (exit 1), live health without a disk image, malformed or oversized responses, daemon replacement and lock timeout. Assert no second discovery or disk fallback after a live error. Count DNS calls, dials, writes, child launches and mutations. Explicit offline mode must have zero network and writes. Bare mode adds zero external requests. Isolate v0.2 scheduling and delivery so fixture counters measure only doctor activity.
- **Tier 1 · Local validation**. Check `0700` and owner-only `0500` roots without creating a missing lock. Test unsafe permissions, wrong owners, symlinks and two homes with mismatched bindings. Verify zero writes or dials on failed local validation. Separate corrupt discovery (1), workspace/UID mismatch (3) and failed live identity (5). Assert a published-only route stays unavailable. Change a managed declaration to another managed type and then to external under the same name. Assert the declared type, exact resolver reason, no borrowed port, snapshot or health, and zero route connects.
- **Tier 1 · Upgrade**. Reopen a temporary home built from sanitized v0.2 fixtures containing a registered subscription, valid offline health image and opening/recovery records. Disable scheduled probes, refresh and delivery. Exercise daemon startup with the core stopped, existing status, health and event reads, then bare and offline doctor. Require no added external DNS or requests, no migration and unchanged stored suggestion fields. For a shared plan verify the lower-bound label and `local_delta_is_lower_bound`, toggle `incomplete_coverage` independently and preserve null estimates. Repeat old commands against the unmodified v1/v2 goldens.
- **Tier 2**. Publish pinned and rule-routed fixtures. Exercise a failed refresh with valid cache, newer unapplied payload, metadata-only same-name replacement and rollback. Compare the active age and three signals. Stop the daemon with core preserved, inspect, restart the daemon, verify re-adoption of the original core, then issue `core stop` and inspect again. Verify stopped, unpublished, tainted, empty-rejected and missing-listener reasons. A listening reject port cannot trigger an active request.

### B. Six consumers

For a local demonstration after the profile slice, use the temporary home from scenario A **inside** its subshell after creating `local`. These stand-ins read only the logical name. The automated tests described below also verify which proxy received the traffic.

```bash
for profile in generic cursor t3-acp pi codex claude; do
  "$work/hoopa" env show local --target "$profile" --launch --json
  "$work/hoopa" run local --target "$profile" -- /bin/sh -c 'test "$HOOPA_ROUTE" = local'
done
```

1. **Tier 1**. For each profile in the [matrix](contracts/cli-and-exit-codes-v3.md#agent-launch-and-export), save a launch snippet once. Decode `data.snippet` as JSON and replace the final placeholder with an argv array for a test child. Use two fake loopback proxies in succession. Assert the selected listener actually receives the fixture request. Pass literal empty strings, spaces, shell punctuation, `--json` and `--home` to the child. Preserve unrelated environment and the parent shell. Generate with `--home` and separately `HOOPA_HOME`, then replay from another directory with a competing home. For XDG verify no home argument and replay in the same environment. Test standalone ACP and ACP carrying Cursor or Pi argv without nesting. Verify duplex frames, stderr separation, cancellation, 37, 126 and 127.
2. Use the existing [startup benchmark](../../internal/cli/run_bench_test.go) approach with a non-race, zero-CGO binary. Measure all six profile invocations and `env resolve` on a daemon-independent external declaration. Use five warmups and 100 paired samples against `/bin/true`, record p50/p95 and CPU. Each paired p50 must be <15 ms. Keep the old generic benchmark unchanged.
3. **Tier 2**. Change a managed port, then the upstream fixture. Replay unchanged definitions before apply, after a successful apply and after verified rollback. Check both endpoint and receiving upstream. Require zero manual edits. Repeat with the daemon stopped and core alive. Separately switch A's selector during a sustained B stream and require zero interruption.

### C. Probe and observation

The following invocation forms assume the Tier 2 harness has set `HOOPA_HOME` to a private home and supplied a verified route, loopback echo address, expected fixture authority, one-shot request client and trusted local adapter. These variables are test inputs. Never substitute production commands in the offline suite.

```bash
hoopa doctor --route "$route" --probe "$echo_url" --json
hoopa doctor --route "$route" --target cursor --observe "$authority" --json -- "$fixture_client" "$authority"
hoopa doctor --route "$route" --target cursor --self-check --json -- "$fixture_adapter" "$authority"
```

**Tier 1**. Use dynamically allocated loopback listeners. Exercise valid IP, absent region, malformed IP, duplicate keys, trailing data, 4 KiB and one over, redirect, deadline and ambient proxy traps. Assert zero redirects or direct retries. Replace the managed peer after resolution and confirm zero probe bytes reach it. Use independent control and socket fixtures for the following observation cases.

| Observation fixture | Required result |
| --- | --- |
| One new ID repeated, rising upload, stable chain and both socket owners | One verified path even if the completed request later closes normally |
| Same executable in a second process with a distinct source | Ignore that source. Do not credit it when the child makes no request |
| Pre-launch ID, matching source with UDP or unknown network, wrong authority, zero upload, very short connection, permission denial or delegated request | Unknown, no credit from process name or exit code |
| Reused source across listeners, changed owner, duplicate or second qualifying ID, regressing counters, drift in chain or publication | Unknown, discard any provisional success |
| Joined sole `DIRECT` on pinned with non-loopback IP literal | `pinned_path_conflict`, unknown client verdict, exit 1. Hostname-only or loopback evidence remains inconclusive |
| Baseline or later sample over a local [read limit](contracts/control-api-v3.md#read-budgets-and-failure-precedence) | `ok:true`, `unknown/sample_limit`, exit 1. No launch on failed baseline. Check the exact row and byte limits and one over |
| Malformed JSON, unexpected EOF, transport failure, or HTTP 503 `core_stopped` during sampling | `ok:false`, exit 1. HTTP 503 `daemon_stopping` or `daemon_offline` gives exit 4. Preflight-confirmed stopped core on a named route gives a finding with exit 6 |
| Expired deadline during observation | `unknown/timeout`, exit 1. Never promote a prior provisional match |
| Later HTTP 401 or changed control peer | One error envelope, exit 5, no disk fallback and no remaining test child |

**Tier 2**. Send a bounded stream of local fixture chunks across several poll intervals. Use a readiness barrier between child and mock origin plus an independent stop timer. Neither waits for the final report. For pinned traffic use a `.invalid` authority handled by a local mock upstream without public DNS. For rule-routed `DIRECT` connect explicitly through the selected proxy to a loopback origin, overriding automatic loopback exclusion in the test client only. Verify receipt independently and check the expected disposition for each route. Repeat with competing processes and short requests. A separate IP probe leaves attribution unknown.

### D. Invalid-port trial

Use a trusted local [adapter](contracts/cli-and-exit-codes-v3.md#self-check-adapter). Count fresh foreground starts and requests separately. Each run makes at most one request. Use a controlled `.invalid` name and a local-only mapping for direct calls. Configure bypass in the route's effective list, since a parent-only `NO_PROXY` entry is replaced on launch.

| Controlled case | Starts | Expected result |
| --- | --- | --- |
| Rejected route or failed preflight | 0 | Exit 6 for named failure, 1 for inconclusive |
| Missing or stale baseline reply, auth failure, malformed JSON or nonzero baseline exit | 1 | Unknown, exit 1, trial `not_run` |
| Reservation fails or accepts, adapter or publication changes before trial | 1 | Unknown, exit 1, no replay |
| Fresh baseline, exact reserved host/port and terminal `ECONNREFUSED`, guards intact | 2 | Pass only Layer 3, exit 0 |
| Fresh trial reply despite invalid proxy via configured bypass, ignored settings or simulated resident reuse | 2 | Fail, exit 1, bypass guidance, no fabricated cause |
| Wrong host on same port, wrong port, provider refusal, challenge replay, duplicate key, second record or output over 1 KiB | 2 | Trial `inconclusive`, `unknown/invalid_result`, exit 1 |
| Port unverified or adapter changed after trial, for either a reply or a refusal | 2 | Trial `inconclusive`, `unknown/port_unverified` or `unknown/adapter_changed`, exit 1. No bypass claim or pass |
| Only publication changes after trial launch, fresh reply with verified port and adapter | 2 | Trial `reply`, `fail/bypass_detected`, exit 1. No path attribution |
| Only publication changes after trial launch, matching refusal | 2 | Trial `inconclusive`, `unknown/publication_changed`, exit 1. No replay |
| Timeout, cancellation or inherited pipe held open | 1 or 2 | Bound teardown, exit 130 on signal, 1 on deadline. No further launch |

Assert distinct challenges despite a preexisting variable, identical effective bypass values and changed endpoints for every owned proxy variable. Check the reservation against a competing bind and confirm release after all return paths. Reap the direct child, terminate only owned group work and leave a simulated resident running. Assert credential canaries, adapter bytes, challenges and request bodies are absent from Hoopa reports, error streams and state.

Tier 1 covers classifiers, local processes and reservation races. Tier 2 repeats normal refusal and bypass with a real local core and mock upstream. Neither tier proves real provider behavior.

### E. Cancellation and timeouts

**Tier 1**. Use a separately built non-race CLI in an isolated home under the race-enabled test harness and a fixture readiness signal to trigger cancellation at each stage. Instrument receipt and exit with an elapsed-time clock. Keep stdout drained. Exercise the [command deadline](contracts/cli-and-exit-codes-v3.md#deadline-and-cancellation) under both text and JSON. For boundary races also inject a deterministic clock.

| Scenario | Required evidence |
| --- | --- |
| Interrupt a config lock wait, authenticated read, TCP connect or echo read | No new dispatch or fallback. One interruption error, exit 130 within 1 second of signal receipt and before or at the original deadline |
| Interrupt observation, baseline or invalid-port trial with a child ignoring graceful termination or retaining pipes | Same exit and time bounds including cleanup. No surviving owned test process, leaked reservation or launch after cancellation. Expect one start for observation or baseline and two for interruption during the trial. The simulated resident stays alive |
| Interrupt with 300 ms remaining | No more than 300 ms left for cleanup and exit. A second signal cannot reset the budget |
| Deadline expires first | Exit 1 for an otherwise eligible timed-out check. Withhold health to test a fatal error before [inventory is ready](contracts/control-api-v3.md#read-budgets-and-failure-precedence). Stall a later check to test an unknown finding while retaining completed rows. No inferred exit IP or client attribution |
| Ordinary profiled `run` | Deliver the signal to the agent and preserve its exit. Do not apply the diagnostic cleanup rule |

Test Ctrl+C (SIGINT) and SIGTERM. Check the 10 s default, both inclusive endpoints of the 1–60 s range, and rejected out-of-range inputs. Verify that the 500 ms maximum cleanup reserve never extends the deadline.

### Later US4 acceptance boundary

Outside M1, apply [FR-012](spec.md#functional-requirements) and [SC-004](spec.md#measurable-outcomes) independently to catalog and streaming starts for each FR-013 transport. Exercise 29, 30 and 31 seconds in either route order. Only the first two gaps qualify. Reverse which operation falls outside the window. A missing start or excessive gap leaves both individual results visible and that pair `not comparable`, with no comparison inferred from it. Slow completion alone must not disqualify a pair. Use local fixtures only.

## Tier 3 — separately authorized live verification

**Unexecuted.** No automatic `HOOPA_LIVE_TESTS=1` coverage exists. Obtain separate authorization for the exact real client/version, home, routes, destination, account context and cost/traffic limits. Distinguish permission for an external IP probe from permission to run an actual client or repeat a request with a deliberately invalid proxy. Never turn an alert or CI job into consent.

For each approved case, record only sanitized versions, time window, route, action, observed evidence and limitations. Record untested clients and unavailable layers explicitly. A live echo result alone cannot establish a client path. Real model streaming and editor acceptance remain subsequent work.
