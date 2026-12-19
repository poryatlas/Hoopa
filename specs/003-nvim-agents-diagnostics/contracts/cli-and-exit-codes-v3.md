# Contract: Additive v0.3 M1 CLI and exit codes

The M1 commands extend [001](../../001-core-control-plane/contracts/cli-and-exit-codes.md) and [002](../../002-metering-health-alerts/contracts/cli-and-exit-codes-v2.md). The filename identifies this milestone. Wire envelopes still use `schema_version: "v1"`. The examples describe this branch before release.

## Alert entry and doctor grammar

```text
hoopa doctor
hoopa doctor [--route <name>] [--offline] [--target <profile>]
hoopa doctor --route <name> --probe <echo-url>
hoopa doctor --route <name> [--target <profile>] --observe <host:port> -- <command> [args...]
hoopa doctor --route <name> [--target <profile>] --self-check -- <adapter> [args...]
```

All forms accept `--home <dir>`, `--json` and `--timeout <duration>` before the literal `--`. Honor `--home` over `HOOPA_HOME` over XDG. Keep ordinary global flag parsing and help, including `hoopa help doctor`. Duration uses Go duration syntax, default `10s`, inclusive range `1s` to `60s` for the **whole** command. Include waits, reads, TCP checks, both trials, cleanup and reporting in [this budget](#deadline-and-cancellation). Cap local TCP connects at 250 ms each with at most eight concurrent connects. Expiry stops additional work.

- Stored `doctor_command` remains exactly `hoopa doctor`, independent of event scope. In the same home, show the union of declared and published names once each, including blocked entries, in byte order. No default-route requirement. A published-only name is visible but cannot be launched. Show the health reader's full subscription inventory separately, even with zero routes. Include the existing `hoopa health status --sub <name>` hint for adverse rows. Use `--route` for one logical route and only its proven subscription matches. A subscription alert retains its own `diagnostic_command`. Never evaluate event text as shell code.
- Inspection checks eligibility and, when safe, loopback TCP reachability. Close without sending application bytes. Skip remote or hostname-based external endpoints with `remote_not_requested` and avoid DNS. Bare inspection adds no external requests. A live health read retains [existing daemon bookkeeping](control-api-v3.md#read-set). Only `--probe` authorizes Hoopa's echo request. Only `--observe` and `--self-check` authorize test child launches.
- `--offline` performs no RPC, DNS, TCP connects or child launch. It may verify local process/listener ownership and read validated disk evidence. Mark ingress `skipped/offline` even for a blocked route. Retain the separate availability failure and its exit policy. Automatic fallback after daemon absence permits normal loopback inspection. See [control errors](control-api-v3.md#discovery-and-errors).
- Reject duplicate doctor flags, positional routes, empty or malformed names, unknown targets, mixed actions, action without route, `--offline` with an action, `--target` with probe or without a route, invalid timeout, unexpected `--`, and missing command after an action boundary with exit 2 before any diagnostic read, connect or launch. Keep the existing global home parser. A target on inspection adds profile advice only.
- Use the [route identity and preflight rules](../data-model.md#preflight-results) for conflicting types. For a managed route, distinguish `available` from `unpublished`, `core_stopped`, `listener_missing`, `identity_unverified`, `apply_in_progress`, `selector_write_unconfirmed`, `snapshot_corrupt` and `empty_rejected`. Preserve other resolver causes such as `route_type_conflict`. Report `route_not_found` for an absent name and `undeclared` for published-only inventory. A valid external declaration that clears the existing route guards has `pass/declared` eligibility, independent of reachability.
- Suppress active work on a failed or inconclusive preflight. Inconclusive TCP checks or unresolved publication drift **during preflight** yield unknown and exit 1. Skipping a remote TCP check by default permits a separately requested probe or self-check. Never retry via another route, an ambient proxy or a direct connection. A rule-routed decision may itself be `DIRECT` under its policy.

### Deadline and cancellation

Use one elapsed-time budget starting at command entry. Before starting a child, reserve up to 500 ms **inside** the deadline for termination and reaping. Do not start additional work when its budget is exhausted. Close local pipes on every exit, even if a different process holds the write end.

- When SIGINT (Ctrl+C) or SIGTERM interrupts an active diagnosis, stop dispatch immediately. Cancel pending reads, lock waits, connections and test processes. Return exit 130 by the earlier of **1 second after signal receipt** and the **original command deadline**. This covers cleanup and the single interruption error. No resident service may be signaled. Normal `run` continues to pass signals to the agent unchanged.
- Keep the first terminal cause. A cancellation received before timeout must not become an ordinary transport error or timeout during cleanup. If the deadline wins, report unfinished checks as unknown with the [normal outcome precedence](../data-model.md#reduction). Before inventory, return a single runtime error. Never print a partial success followed by an error.

## Active actions

### Probe

Resolve once for this request. For a managed listener verify the actual accepted peer after dialing and before writing any application bytes, using the core identity and `platform.VerifyTCPPeer`. On mismatch close the socket and report failed managed eligibility. Use an explicit proxy transport with no ambient bypass, redirects, cookies, credentials or direct retry. Accept HTTPS with a host or HTTP to a literal loopback fixture only. Reject userinfo, query, fragment or invalid port. No built-in service, GeoIP lookup or shared health target. Issue one bounded GET. Require HTTP 200 and at most 4 KiB of JSON with a valid string `ip` and optional `region` matching `[A-Za-z0-9_-]{1,32}`. Reject duplicate keys, invalid fields, trailing data and oversize bodies. Missing/null region gives `region_unknown` with a null region. Discard the URL, headers and raw body. No client attribution can result.

### Observe

Supply an expected destination authority (host and explicit port, brackets around IPv6 literals, no path or userinfo). The direct child makes the request. With an external route or absent telemetry return `client path unknown` without starting an unobservable command. Otherwise capture one complete, unfiltered [connection baseline](control-api-v3.md#read-set) before launch. Sample the same view serially, at least 100 ms between poll starts. Filter locally so conflicting rows on other routes remain visible. Never export the raw view.

Require the [full correlation predicate](../data-model.md#client-path-evidence), including verified ownership at **both** ends of the local socket across a sample. Wait for child exit and count distinct matching IDs over the window. One qualifying ID may appear repeatedly. A timeout, local sampling limit or ambiguous match leaves the verdict unknown. A broken response or invalid envelope aborts the report under [control error precedence](control-api-v3.md#read-budgets-and-failure-precedence). A nonzero application exit alone neither proves nor disproves the observed network path. Doctor reports path evidence and never claims the application succeeded.

For both child actions, use literal argv and a new process group per start. Require a foreground command, close stdin, discard stderr and observation stdout, and bound adapter stdout. Never stream child bytes into the report. Stop on cancellation, lost trust, deadline or output overflow. Signal only the owned diagnostic group, escalate within the reserved grace interval, close local pipes and reap the direct child. Bound waits even when another process retains a pipe. Detached work is unsupported. Never search for or terminate a resident service. Ordinary `run` retains its passthrough contract.

### Self-check adapter

The user explicitly supplies a **trusted, noninteractive, repeatable request adapter**. Help must disclose that it can execute twice, incur provider cost and send a request outside the intended route if the client bypasses the proxy. Do not infer a safe request from an arbitrary interactive command. No default real client is launched.

1. Validate preflight and resolve the adapter executable once. Fix its file identity, literal argv, working directory, selected profile, operation and destination across two fresh foreground processes. Run once with the resolved environment. Replace any inherited `HOOPA_DOCTOR_CHALLENGE` with one fresh 32-character lowercase hex value. Require a fresh response bound to this challenge. An inconclusive baseline ends the test.
2. Reserve a kernel-assigned TCP port on `127.0.0.1` by binding without listening or address reuse. Require a different endpoint from the original proxy. Keep the descriptor private, close-on-exec and held through the post-check. Verify `ECONNREFUSED` on that exact endpoint immediately before and after the trial. An unexpected accept or unverifiable reservation yields `port_unverified`. Release on all paths.
3. Check remaining time, adapter identity and route guards before the second launch and again after it. Before launch, drift suppresses the trial. After launch, finish the local guard checks within budget and use the [decision table](../data-model.md#negative-control). Repeat the baseline operation once with a distinct challenge and every profile-owned proxy URL redirected to the reservation, preserving scheme. Keep the **resolved** bypass lists, including `NO_PROXY`, `no_proxy` and Cursor's bypass setting, and all unowned overrides unchanged. No retries, interactive prompts or automatic fallback.
4. Each adapter process must exit 0 and emit exactly one UTF-8 JSON object of at most 1 KiB through EOF. Reject duplicate, missing, unknown or mistyped fields, trailing data, wrong challenges and additional records. Require one of these two shapes. The example port stands for the actual reservation.

```json
{"challenge":"00112233445566778899aabbccddeeff","result":"reply"}
```

```json
{"challenge":"ffeeddccbbaa99887766554433221100","result":"proxy_refused","host":"127.0.0.1","port":49152,"error":"ECONNREFUSED"}
```

A trusted adapter reports `reply` only for a fresh, challenge-bound application response. It reports `proxy_refused` only for a terminal connect refusal at the **injected proxy**, with no successful retry. A provider refusal, another host on the same port, cached output, an authentication error or unclassified failure cannot qualify. Exit nonzero when the cause cannot be established. Hoopa validates the record and socket guards. It cannot independently attest the adapter's account of the request.

A negative trial with a valid reservation, unchanged adapter and fresh reply gives `fail/bypass_detected`. Advise checking intended bypass rules, ambient overrides and resident services before retrying in isolation. Never infer the cause or claim a credential leak. Preserve this finding if only publication changes after the trial starts. A refusal in that case is `unknown/publication_changed`. If port or adapter verification fails, neither outcome is conclusive. Only a matching refusal with all guards intact passes. Otherwise use an explicit [unknown reason](../data-model.md#negative-control). No raw error parsing. This result applies only to the tested operation and never verifies Layer 2.

## Doctor output and exits

Text separates route rows from subscription health and labels each layer, source, check, time, unknown reason and suggested action. When `local_delta_is_lower_bound` is true, label observed local usage as a lower bound on new usage. Label `incomplete_coverage` separately. An unknown quantity stays unknown. Never turn an estimate into a provider total or assume a traffic multiplier. Render `client path unknown` literally for every unverified row. JSON emits one v1 envelope on stdout. A completed evaluation has `ok:true` even with a nonzero finding exit, following the v0.2 `reportedExit` pattern. Consumers must read both the finding and the process status. Use [data-model.md](../data-model.md) as the canonical field contract.

Example of an offline external declaration, exit 0. The only positive evidence is the declaration.

```json
{
  "schema_version": "v1",
  "ok": true,
  "data": {
    "observed_at": "2026-12-19T10:00:00Z",
    "scope": "route",
    "source": "offline_snapshot",
    "evidence_at": null,
    "published_at": null,
    "subscriptions": [],
    "mode": "inspect",
    "target": null,
    "advisories": [],
    "overall": "unknown",
    "routes": [{
      "name": "local",
      "type": "external",
      "availability": {"status":"pass","reason":"declared","hint":null},
      "ingress": {"status":"skipped","reason":"offline","hint":null},
      "port": 28080,
      "node_availability": {"status":"unknown"},
      "snapshot": null,
      "probe": {"check":{"status":"skipped","reason":"not_requested","hint":null},"ip":null,"region":null},
      "client_path": {
        "check":{"status":"unknown","reason":"no_client_observed","hint":null},
        "verdict":"unknown","disposition":null
      },
      "self_check": {
        "check":{"status":"skipped","reason":"not_requested","hint":null},
        "baseline":"not_run","trial":"not_run"
      }
    }]
  }
}
```

A bare `hoopa doctor --json` after a refresh warning can have no route rows. The human report still names the affected subscription, marks the cache as retained, shows the observation time and offers the same next command. This passive warning exits 0.

```json
{
  "schema_version": "v1",
  "ok": true,
  "data": {
    "observed_at": "2026-12-19T10:00:00Z",
    "scope": "overview",
    "source": "live_daemon",
    "evidence_at": "2026-12-19T09:59:00Z",
    "published_at": null,
    "mode": "inspect",
    "target": null,
    "advisories": [],
    "overall": "warn",
    "routes": [],
    "subscriptions": [{
      "name": "demo",
      "plan_quota": {
        "status": "unknown", "expiry_status": "unknown", "snapshot_age_seconds": null,
        "estimated_remaining_bytes": null, "expire_in_seconds": null,
        "local_delta_is_lower_bound": false, "incomplete_coverage": false
      },
      "refresh_health": {
        "status": "refresh_failed", "has_valid_cache": true, "cache_age_seconds": 3600,
        "last_valid_at": "2026-12-19T09:00:00Z", "last_attempt_at": "2026-12-19T09:59:00Z"
      },
      "node_availability": {"status":"unknown","reason":"no_probe_evidence","last_probe_at":null},
      "hint": "hoopa health status --sub demo"
    }]
  }
}
```

| Exit | Doctor meaning |
| --- | --- |
| 0 | Inspection completed, including empty inventory, advisory warnings or unknown passive signals. Requested action succeeded, including a valid probe missing only its region |
| 1 | Failed or inconclusive action, pinned conflict, bypass, unfinished work, failed overview row, unsafe discovery record or offline health image, live `core_stopped` error or runtime/transport error |
| 2 | Syntax or flag error |
| 3 | Invalid configuration, home or UID binding, or unsafe workspace input outside discovery and the offline health image |
| 4 | Live `daemon_stopping` or `daemon_offline` response. Verified absence at initial discovery permits the read fallback, with Layer 2 unknown |
| 5 | Control authentication, verified live daemon identity or peer verification failure |
| 6 | Named route missing, unavailable, rejected or confirmed to have failed local ingress preflight |
| 126 / 127 | Explicit diagnostic executable cannot be run / cannot be found |
| 130 | SIGINT or SIGTERM interrupted doctor |

For completed reports use the [ordered reduction](../data-model.md#reduction) and map `route_unavailable` to 6, `finding` to 1 and `complete` to 0. A single failed row in an overview still exits 1. Only explicit `--route` selects the targeted policy. A TCP check with an indeterminate result is unknown and exits 1. Passive health warnings do not signal an outage exit. Errors preventing safe evaluation (syntax, discovery, integrity of the offline image, auth, execution setup or interruption) abort with one `ok:false` error envelope instead. A deadline before inventory is available is a runtime error. No double printing.

```json
{"schema_version":"v1","ok":false,"error":{"code":"invalid_request","message":"Invalid doctor arguments","exit_code":2,"details":{"usage":"hoopa doctor --help"}}}
```

## Agent launch and export

```text
hoopa env resolve [route] [--json]
hoopa env show <route> --target <profile> [--launch] [--json]
hoopa run <route> [--target <profile>] -- <command> [args...]
```

`env resolve` retains the current URL or `data.{route,type,proxy_url,no_proxy,no_proxy_list}`. Preserve all existing `env show` forms, aliases and Docker options. No change to `env init/on/switch/off/status`. Only the six rows below are valid `run`, `doctor` and `--launch` profiles. `run` defaults to `generic`. No shell splitting, implicit executable selection or installation.

| Profile | Launch additions over the base | Reusable configuration |
| --- | --- | --- |
| `generic` | None | Ordinary `run` argv for any command |
| `cursor` | `NODE_USE_ENV_PROXY=1`, `GLOBAL_AGENT_HTTP_PROXY`, `GLOBAL_AGENT_HTTPS_PROXY`, `GLOBAL_AGENT_NO_PROXY` | Cursor CLI supplied as child |
| `t3-acp` | None. Preserve ACP stdio | T3 Local ACP command plus argv. For Cursor or Pi over ACP use the corresponding agent profile in a single launch |
| `pi` | `PI_PROXY_CURSOR` set to the route URL | Rotom or Pi launches the supplied executable |
| `codex` | None | User's Codex command, with unchanged arguments |
| `claude` | None | User's Claude command, with unchanged arguments |

- The base replaces all duplicates of uppercase and lowercase `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, plus `HOOPA_ROUTE` for the child only. Proxy endpoints use the one resolved URL. Bypass variables use the resolved list. Replace only owned profile extras. Preserve all other variables, including externally managed credentials, without reading them into a report.
- Static Cursor and Pi snippets retain current behavior. Add static `generic`, `codex` and `claude` using the same eight-variable dotenv form. Static output is a snapshot. Existing `--target t3-acp` without `--launch` keeps the exact generic template. Existing `node` remains a static alias.
- `--launch` returns a command/args JSON snippet for the selected profile. With `--json` this is still a **string** in `data.snippet`. First require ordinary `env show` resolution to succeed. Use `pinnedInvocation` to capture the absolute Hoopa executable and pass an explicit normalized `--home` for either a flag or `HOOPA_HOME`. Under XDG, omit `--home` and require the same XDG environment on replay, with no overriding `HOOPA_HOME`. Store the route name, never its current port. Replace the final placeholder with the user's argv elements, never a concatenated shell command. A symbolic example follows.

```json
{"command":"<absolute-hoopa>","args":["--home","<resolved-home>","run","work","--target","pi","--","<agent-cmd>"]}
```

- On each invocation resolve the route again. ACP consumers can use the same command/args form for any profile. Do not nest two `run` calls. Retain existing transaction, type, liveness and taint checks, active bypass settings, external declaration semantics and Fail-Closed listener behavior. Never bypass a reject binding. Doctor's stricter diagnostic preflight does not change legacy `run` or `env` outcomes.
- For explicit non-generic profiles emit a single pre-exec reuse advisory on stderr and include `resident_reuse_possible` on any doctor report with that target. The advisory has no vote in the overall result. Recommend a fresh session and `doctor --self-check` with a trusted adapter. No process-name diagnosis, unsolicited traffic or warning bytes on ACP stdout.
- Retain 2 for invalid syntax/profile, 3 for config validation, 6 for route resolution failure, 126/127 for launch failure. After exec preserve the child's streams, signals and exact exit status. Global `--json` covers Hoopa pre-exec errors only. Leave every token after `--` intact including empty strings and child `--home`, `--help` or `--json` flags.
