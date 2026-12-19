# Contract: Control API consumption in v0.3 M1

**No HTTP additions or changes**. Keep the 26 authenticated method/path pairs of [001](../../001-core-control-plane/contracts/control-api-v1.md) and [002](../../002-metering-health-alerts/contracts/control-api-v2.md). The [existing mux](../../../internal/daemon/server.go) remains authoritative. Version `v1` applies to discovery, envelopes and routes. `doctor --json` is the public composition interface.

## Read set

| Existing read | Consumer and fields | Limit |
| --- | --- | --- |
| `GET /v1/status` | One live inventory per attempt for `generation`, `active_snapshot_id`, `verified_at`, `core.state` and `routes[]` including `status`, `reason` and `empty_rejected` | Cross-check local publication and declaration. `subscriptions_summary` is cache metadata. It cannot establish the active payload's age |
| `GET /v1/health` | One unfiltered projection per attempt. Read `source`, `latest_observed_at`, `published_at`, subscription rows keyed by name and registration, and `routes[].node_availability` by name and type | The `route` query filters route rows and cannot establish membership of subscriptions. Do not copy arbitrary error text. Live reads can reconcile already recorded observations |
| `GET /v1/connections` | Only for explicit observation. Compare an unfiltered baseline and complete samples of `connections[]` with `id`, `route`, `network`, `source`, `destination`, `start`, `upload`, `rule` and `chains` | No PID proof or stable generation in this response. The projected route comes from a listener name or port. Require the [local joins](../data-model.md#client-path-evidence). Discard raw rows |
| `GET /v1/events/{event_id}` | Existing `events show` and later UI read `doctor_command`, `diagnostic_command`, `scope_kind` and `scope_name` | No need to fetch events for a bare diagnosis. Treat suggestions as display text |

1. Resolve one home and validate ownership first. Select the health source **once** via [openControlClientV2](../../../internal/cli/client_v2.go) unless explicitly offline. Reuse the same verified client and discovery identity across requests. Each new connection still checks the peer. Do not call the per-request fallback wrapper repeatedly. A later failure cannot switch the invocation to a different daemon or disk.
2. Under a bounded shared lock copy declarations, runtime identity, verified manifest, provenance and cache summaries once per attempt. Release the lock before control reads, connects and child execution. Cross-check live status, then project [health and membership](../data-model.md#publication-and-health). Missing rows are unknown. Reject duplicate logical keys and inconsistent sources. Never turn an unsuccessful HTTP response into a missing row.
3. Recheck the small publication guards around active work and before finalizing. Compare generation, snapshot and provenance IDs, selected endpoint, effective bypass settings, core identity, transaction and taint. For external routes compare the effective declaration. Do not rehash full snapshots or geodata on every poll. Apply the [drift rule](../data-model.md#publication-and-health) on change. Only read-only inspection can retry once, within the original deadline and source.
4. For observation, filter **after** checking the unfiltered view for ID and endpoint conflicts. A route-filtered read can hide a second socket using the same source on another listener. Never expose another route's connections. Serialize reads and close each body before polling again. Missing usable evidence in a valid response is inconclusive.
5. Doctor never calls `POST /v1/health/check`, delay, select, apply, rollback, core lifecycle, connection deletion or notification test. It never opens the Mihomo controller directly. M1 adds no control input for child argv, doctor probe URLs, challenges, provider configuration or credentials.

**Read side effects**. The [live health handler](../../../internal/daemon/handler_health.go) may settle pending observations, evaluate existing incidents and wake publishing or already configured notification delivery. Preserve this v0.2 behavior. Doctor adds no refresh, dispatch, measurement writer or external probe by default. Use `--offline` for zero RPC, zero network and zero writes by the command. Isolate existing daemon schedules and notification workers when counting requests in tests.

### Read budgets and failure precedence

- Build a bounded diagnostic reader on the existing authenticated request path. Require a single complete v1 envelope with the expected status, payload and end of input. Reject trailing data, duplicate keys and invalid required fields. Accept unrelated additive fields without copying them into diagnostics. Limit decoded input to 8 MiB per reply. An over-limit status or health response prevents evaluation.
- Cap connections at 4,096 rows per response and 32 MiB of decoded connection responses **including the baseline** across the invocation. Check at the limit and one over. For a successful connection read, stopping locally at the first excess byte or row gives `unknown/sample_limit`, `ok:true`, exit 1. Apply this to both the per-response and cumulative limits. An unexpected EOF, malformed data or a broken transport before reaching a limit gives `ok:false`, exit 1. Never mask an HTTP error as a sample limit. Stop sampling, cancel any owned diagnostic child and discard partial matches. No child starts on an unusable baseline.
- Use the [first terminal cause](cli-and-exit-codes-v3.md#deadline-and-cancellation) for interruption and timeout. Fatal validation, authentication, malformed envelope and transport errors supersede partial reports. A failed RPC needed to build inventory is an error even when local evidence suggests a bad route. A valid inventory can instead report a route-specific resolver failure. For example, an unverified daemon peer exits 5, whereas a named managed route with `identity_unverified` exits 6. An unrelated transport failure still aborts.
- Inventory is ready once validated route names, the selected health view and any required live status are available from one attempt. A timeout before that point gives `ok:false` and exit 1. After it, report [unfinished work](../data-model.md#preflight-results) with `ok:true` and apply the usual reduction. Never infer empty inventory from an interrupted read.

## Discovery and errors

Use [v0.2 read discovery](../../../internal/cli/client_v2.go) with matching config/state ownership, validated literal loopback endpoint, verified daemon identity and TCP peer before bearer transmission, no ambient proxy and no redirects. Guard both IPv4 and IPv6. Retain missing/wrong-token rejection on every existing method and reject wildcard or non-loopback binds. Use the same verified daemon identity throughout the invocation.

| Condition | Required behavior |
| --- | --- |
| Explicit `--offline` | Skip discovery/RPC and all network I/O. Check home binding, read validated disk inputs and the verified immutable offline image. Never create paths |
| No daemon record or verified dead PID at discovery | Only automatic fallback. Use `offline_snapshot` and the same loader. Client attribution lacks telemetry. A separate explicit probe or self-check may still use a valid route |
| Empty, uninitialized home | Empty inventory and observations, `overall=unknown`, exit 0 for the overview |
| Offline source selected and initialized store lacks a valid image | [Offline reader](../../../internal/meter/reader_linux.go) reports `telemetry_snapshot_unavailable` for a missing image or `telemetry_snapshot_corrupt` for unsafe or corrupt images, exit 1. Never open the writer DB. A live reader has no image prerequisite |
| Live refusal, corrupt or unsafe runtime discovery record, malformed reply or transport failure | Exit 1 with a redacted error. Never retry against another home or disk |
| Config/state or discovery path binding mismatch, discovery UID mismatch, unsafe config/state roots or other private workspace inputs | Exit 3 on local validation before any request. Preserve separate discovery and offline-image error mappings |
| HTTP 401, verified live process mismatch or failed TCP peer check | Exit 5, no fallback, stop any owned test child |
| HTTP 503 `daemon_stopping` or `daemon_offline` | Exit 4 under the [existing mapping](../../../internal/store/control_api.go). No retry or fallback |
| HTTP 503 `core_stopped` during observation | Exit 1, one error envelope. A preflight finding of `core_stopped` for a named route instead exits 6 without observation |
| SIGINT or SIGTERM | Cancel RPCs and owned test processes. Exit 130 within 1 s of receipt and within the original deadline |

`run`, `env resolve` and `env show` stay daemon-independent. None of these discovery requirements adds a launch-time RPC.

## Later editor consumers

| View or action | Existing surface | Constraint for US3 |
| --- | --- | --- |
| Routes, groups and nodes | `GET /v1/routes`, `GET /v1/groups`, `GET /v1/groups/{route}/nodes` | Preserve original indexes and refresh stale data |
| Select and test | `PUT /v1/groups/{route}/select`, `POST /v1/groups/{route}/delay` | Send observed generation, handle 409 by refreshing, never blindly replay. Inspect each node even on HTTP 200. Canceling stops dispatch and local jobs. Already-dispatched requests retain their budget until accounted for |
| Connections | `GET /v1/connections`, `DELETE /v1/connections/{id}` | Explicitly target an ID and refresh to verify disappearance |
| Usage and health | `GET /v1/usage`, `GET /v1/quota`, `GET /v1/health` | Keep source, age, gaps and unknowns. Use supported offline CLI reads when appropriate |
| Logs and events | `GET /v1/core/logs`, `GET /v1/events` and event detail | Bound history, handle NDJSON follow and cancel subscriptions on view close |
| Copy operations | `env show --json` and `doctor --json` | Use the selected home, exact snippet text and redacted report. Never copy discovery tokens or scrape terminal tables |

The editor remains optional. FR-010 governs its UI delivery decision. No Lua dependency, UI library or new editor-only endpoint is selected here.
