# Data Model: Hoopa v0.3 M1

All records below are ephemeral. Lowercase field names are the proposed wire names. Every report field is present, including nulls and empty arrays, except for the explicit missing-signal variant below. Render only validated names and enumerated reasons. Replace unrecognized signal reasons with `unknown_reason`. Never emit raw upstream text. All timestamps use UTC RFC 3339. Ages are whole nonnegative seconds. The existing expiry countdown is signed and may be negative. See the [CLI contract](contracts/cli-and-exit-codes-v3.md) for complete examples and exit policy.

## Report and checks

| Field | Constraint |
| --- | --- |
| `DoctorReport.observed_at` | Report cutoff time. Use monotonic elapsed time for deadlines |
| `DoctorReport.scope` | `overview` when `--route` is absent, `route` when supplied. Never infer from row count |
| `DoctorReport.source` | `live_daemon` or `offline_snapshot`, indicating the health reader. Offline data never asserts the daemon is running or stopped |
| `DoctorReport.evidence_at` | Nullable v0.2 `latest_observed_at`. A report created now may describe old observations |
| `DoctorReport.published_at` | Nullable v0.2 health image publication time. Distinct from runtime verification, the report cutoff and the last observation |
| `DoctorReport.subscriptions` | SubscriptionHealth rows from the selected health source, in name order. Include unbound registrations in an overview. A named report includes only proven registration matches |
| `DoctorReport.mode` | Exactly one of `inspect`, `probe`, `observe`, `self_check` |
| `DoctorReport.target` | Selected profile or null for unprofiled inspection/probe. A command action defaults to `generic` |
| `DoctorReport.advisories` | Ordered array of safe reason codes. Include `resident_reuse_possible` once for an explicitly selected agent profile |
| `DoctorReport.routes` | Array of RouteReport, unique by name and sorted by byte order. A missing requested name gets its own failed row. Empty when an overview has no route names, even if subscription rows exist |
| `DoctorReport.overall` | `fail`, `warn`, `unknown` or `pass` per the reduction below |
| `Check.status` | `pass` for a proved check, `warn` for partial or adverse evidence, `fail` for a confirmed negative finding, `unknown` for insufficient evidence, `skipped` when intentionally omitted |
| `Check.reason` | Stable lower snake case code, required even on success. Reuse existing v1 availability reasons |
| `Check.hint` | Short safe operator action or null. Required for a failed, warned or requested unknown check. No interpolation of arbitrary errors or arguments |

| Field | Constraint |
| --- | --- |
| `RouteReport.name` | Valid logical route name, never an endpoint |
| `RouteReport.type` | Declared `external`, `rule-routed` or `pinned`. Use the published type for a published-only name, null for an absent name |
| `RouteReport.availability` | Check of route eligibility. Its result is separate from a TCP connection |
| `RouteReport.ingress` | Check of listener reachability. Offline or remote-by-default checks are skipped. A declared URL is insufficient |
| `RouteReport.port` | Numeric resolved listener port 1–65535 when safely known, otherwise null. Never substitute an unapplied managed port |
| `RouteReport.node_availability` | Route-level node signal from the health reader, independent of ingress and subscription-wide results. Preserve status, reason and last probe time. Missing evidence uses the unknown variant |
| `RouteReport.snapshot` | Verified Snapshot for a matching published managed binding even when blocked, or null if absent, conflicting, corrupt, external or unstable |
| `RouteReport.probe` | One Probe including a Check, even when skipped |
| `RouteReport.client_path` | One ClientPath including a Check. Unknown by default |
| `RouteReport.self_check` | One SelfCheck including a Check, even when skipped |

### Preflight results

Build one row per logical name. Resolve from declarations and verified publication even if the [live inventory](../../internal/daemon/handler_routes.go) shows a published type over a newer declaration. A missing name gives `route_not_found`. A published-only name gives `undeclared` and is never dialed. Keep its still-published verified binding visible with the `undeclared` failure. On a type conflict keep the declared type and the [resolver's reason](../../internal/route/resolver.go), including `route_type_conflict` for a conflicting external declaration or `unpublished` for a changed managed type. Suppress both endpoints, snapshot, health links and actions for the conflicting row. Use null port and snapshot and the unknown node variant.

Determine availability first. Explicit `--offline` always sets ingress to `skipped/offline`, including when eligibility fails. Otherwise apply the relevant row below. Failures retain their reason and vote independently of skipped ingress.

| Evidence | Availability | Ingress | Requested action |
| --- | --- | --- | --- |
| Verified eligible managed binding | `pass/available` | `pass/reachable` after a successful local TCP check | May proceed |
| Eligible external declaration | `pass/declared` | `pass/reachable` for a responding literal loopback address, `skipped/remote_not_requested` for other hosts | Probe or self-check permitted. Observation returns `unknown/external_route` without a child |
| Missing, undeclared, conflicting, unpublished, stopped, tainted, rejected or unverified route | `fail` with the [specific reason](contracts/cli-and-exit-codes-v3.md#alert-entry-and-doctor-grammar) | `skipped/route_unavailable` | Suppress |
| Eligible loopback endpoint refuses the connect | Preserve eligibility | `fail/connection_refused` | Suppress |
| Inconclusive TCP check | Preserve eligibility | `unknown/timeout` or `unknown/connect_error` | Suppress |
| Publication changed and cannot be reconciled | `unknown/publication_changed` | `skipped/publication_changed` | Stop and never replay |

Use `skipped/not_requested` for omitted probe and self-check actions. For a failed preflight use `skipped/route_unavailable` on a requested probe or self-check and `unknown/route_unavailable` on a requested observation. For inconclusive preflight use the same statuses with `preflight_inconclusive`. Keep the underlying reason on the preflight check. Show the means of narrowing an overview with `hoopa doctor --route <name>`.

If the [inventory boundary](contracts/control-api-v3.md#read-budgets-and-failure-precedence) has been reached and time expires, keep completed rows. Use `unknown/timeout` for pending eligibility or reachability, `skipped/preflight_inconclusive` when eligibility left no time for ingress, and the blocked-action rule above if no action could start. After successful preflight a requested action that runs out of time gets `unknown/timeout`. Preserve `skipped/offline` for offline ingress. Never present unverified IP or client evidence.

### Reduction

T001 accepts explicit scope, mode and typed facts. It returns the overall result plus one semantic outcome. The CLI maps outcomes to numeric [exit codes](contracts/cli-and-exit-codes-v3.md#doctor-output-and-exits). It handles fatal errors and signals outside this reducer. Output ordering and results are independent of row completion order.

| First applicable rule | Overall | Outcome |
| --- | --- | --- |
| Named route has failed eligibility or failed ingress | `fail` | `route_unavailable` |
| Any other participating failure, including a failed overview row, pinned conflict or confirmed bypass | `fail` | `finding` |
| Any inconclusive preflight, requested action without sufficient evidence or work left unfinished by the deadline | `unknown` | `finding` |
| Any check warning, adverse or incomplete subscription or managed route health, unknown active age or membership | `warn` | `complete` |
| No successful reachability, probe, observation or negative control, including an empty or declaration-only overview | `unknown` | `complete` |
| All remaining cases | `pass` | `complete` |

- Eligibility and requested work always participate. A blocked action adds no second failure. Offline, remote-by-default and unrequested checks have no vote. A verified external declaration alone cannot make the network appear healthy. A missing or ineligible external node signal never votes. Apply subscription warnings even in a route-less overview.
- A static `resident_reuse_possible` advisory never changes the outcome. Preserve the warning in both renderings. A confirmed bypass remains a failure even if another check is unknown.
- Keep `client_path` at `unknown/no_client_observed` outside observe mode. A pass describes only the checks run. A one-off probe cannot create an outage or recovery. A positive self-check cannot confer client attribution.
- Treat observed `outage` as a health warning even when the listener accepts TCP. It does not by itself establish a failed listener. Keep every row and render the [acceptance matrix](quickstart.md#first-independent-implementation) identically for text and JSON.

## Publication and health

Under a bounded shared config lock read declarations and the current published identity. Use the original resolver and separately validate the matching manifest. Check the active generation, snapshot ID, provenance ID, core identity and applicable transaction/taint guards around live work. Copy only needed values and release locks before network calls or child execution.

| Field | Constraint |
| --- | --- |
| `Snapshot.id` | Verified active `snapshot_id`. No last-known-good substitution |
| `Snapshot.generation` | Matching unsigned runtime generation. An ID alone cannot detect re-publication |
| `Snapshot.verified_at` | Nullable last runtime verification timestamp. It is independent of subscription freshness |
| `Snapshot.membership` | Check, `pass/matched` for unambiguous membership or `unknown` with `missing_provenance`, `provenance_mismatch` or `unattributed_candidates` |
| `Snapshot.subscriptions` | Name-sorted unique list of attributable Subscription records. Empty when no mapping can be established. Never fill from desired configuration |
| `Subscription.name` | Logical subscription name for the active registration. Never expose URLs or node lists |
| `Subscription.active_age_seconds` | Nullable age since the last verified fetch of the exact active payload for that registration |
| `Subscription.age_reason` | `matched`, `registration_mismatch`, `payload_mismatch`, `cache_unavailable` or `clock_skew`. Only `matched` permits a non-null age |
| `Subscription.health_match` | `matched`, `not_observed` or `registration_mismatch`. Only `matched` permits a link by name to a top-level health row |
| `SubscriptionHealth.name` | Unique subscription name in the selected v0.2 health view. It may refer to a newer registration than the active snapshot |
| `SubscriptionHealth.plan_quota` | v0.2 `HealthPlanQuota` projection including `status`, `expiry_status`, `snapshot_age_seconds`, `estimated_remaining_bytes`, `expire_in_seconds`, `local_delta_is_lower_bound` and `incomplete_coverage` |
| `SubscriptionHealth.refresh_health` | v0.2 refresh `status`, `has_valid_cache`, `last_valid_at`, `last_attempt_at` and `cache_age_seconds`. Exclude free-text `last_error` |
| `SubscriptionHealth.node_availability` | v0.2 `status`, `reason` and `last_probe_at` for the subscription. A stale offline observation retains its source and time |
| `SubscriptionHealth.hint` | `hoopa health status --sub <name>` for a warning or unknown signal, otherwise null. Build it from the validated name, never from stored event text |

- Verify content-addressed provenance against the active manifest. Match each eligible namespaced candidate uniquely against subscription node membership. Do not infer a selected provider from a multi-subscription group. Retain proven members and flag incomplete membership. Missing provenance on a legacy home leaves membership unknown.
- For age, check the current registration, validated cache summary, matching `last_valid_sha256` and provenance payload digest. Compute `floor(observed_at - last_valid_at)` only on a valid match. A failed refresh can retain the matching payload. A new unapplied payload, a same-name re-registration or a future timestamp cannot supply its age. A missing registration ID or unverified digest cannot establish a match.
- Treat the [health view](contracts/control-api-v3.md#read-set) as an independent observation. Show every health subscription in the bare overview, even with zero routes, missing provenance or an empty rejected group. Suggest `hoopa health status --sub <name>` for a subscription warning. Filter a named report to the selected binding. Match a published member only by name **and** identical nonempty registration ID. An absent ID cannot prove a match. Never link a same-name replacement to the old member. No registration IDs, candidate names or payload hashes in output.
- Match route signals by exact route name and type. They describe the reader's inventory as of its observation, without asserting the same active generation. Use `{"status":"unknown"}` for missing route evidence and absent signals. Do not manufacture a health row for an unobserved subscription. Use `not_observed` for a missing row or unprovable registration. Preserve all nullable values for a valid row. Reject duplicate logical keys in a single source.
- Warnings include an unlinked active member, missing managed route signal, adverse or unknown health, incomplete quota coverage and incomplete membership. All-clear values are `ok` for quota, expiry and refresh, and `healthy` for applicable node signals. An external route's ineligible node signal is informational. Label `local_delta_is_lower_bound` separately from `incomplete_coverage`. The first qualifies the usage estimate, the second contributes a warning. Neither supplies a missing measurement. Offline values are historical, even when labeled healthy. Show their observation and publication times.
- When publication changes during collection, discard the mixed evidence. Retry read-only inspection once within budget. Never replay a requested action automatically. On unresolved drift show `publication_changed`, suppress further actions and invalidate any attribution for that generation. After the trial use the [negative-control decision table](#negative-control) for independently verified bypass evidence.

## Probe evidence

| Field | Constraint |
| --- | --- |
| `Probe.check` | `skipped` per preflight, `pass/observed`, `warn/region_unknown`, `fail/probe_failed`, `fail/invalid_response`, `unknown/timeout` or `unknown/publication_changed` |
| `Probe.ip` | Canonical IPv4/IPv6 literal only on a valid echo response. Otherwise null |
| `Probe.region` | Optional short region identifier returned by the same response. Otherwise null. No geolocation inference |

## Client path evidence

| Field | Constraint |
| --- | --- |
| `ClientPath.verdict` | `verified` only if all joins below hold. Otherwise `unknown`, displayed as `client path unknown` |
| `ClientPath.disposition` | `proxied` or `direct` only for verified observations. Otherwise null |
| `ClientPath.check` | `pass/correlated` for a verified match. Otherwise `unknown` with a reason. Conflicting pinned `DIRECT` evidence is `fail/pinned_path_conflict` with an unknown verdict |

The claim is limited to one observed TCP connection during a supervised invocation. It cannot establish that all traffic from that session used this route. The v1 connection projection omits the original inbound endpoint. Treat its route name as one piece of evidence. Do not rely on a process label or on system-wide uniqueness inferred from a partial process scan.

1. **Baseline**. With a live managed route capture the publication identity and a complete set of existing connection IDs before launch. Record a monotonic window and UTC start immediately before spawning the direct child. Pin its PID with a pidfd and verify boot ID, start time, UID and network namespace. Never follow an IPC handoff, find a child by executable name or attribute other descendants.
2. **Sample**. Immediately before and after each serial `GET /v1/connections`, verify the same established socket from the child to the managed listener and the reverse accepted socket held by the verified core. Each side must retain its own inode and owner across the read. Recheck identities, endpoint and publication. Reject shared, competing, reused or inaccessible relevant sockets. Observe only same-user processes in the same network namespace. Permission gaps on required evidence give unknown.
3. **Join**. Require `network=tcp` and a single new nonempty ID for this source endpoint, projected route and expected destination. Reject an endpoint already active in the baseline if continuity cannot be ruled out. Compare numeric TCP addresses after unmapping IPv4-mapped IPv6. Compare DNS names case-insensitively after removing one trailing dot, without DNS lookups. Require an exact port, a valid start within the window and positive uploaded bytes. Reject a source reused across listeners in the same sample. Ignore unrelated traffic with distinct source endpoints.
4. **Classify**. Accept a proxied chain only with one exact active namespaced candidate and no unrecognized hops beyond its route group. A sole `DIRECT` on a rule-routed path proves a direct disposition through that listener. On pinned routes only a fully joined `DIRECT` to a non-loopback IP literal is a conflict. A hostname, loopback exception, `REJECT`, mixed or multiple candidates or missing chain cannot prove that conflict. Return unknown. Never apply the looser metering classification.
5. **Finalize**. Count repeated samples of the same stable ID once. Check its start, endpoint, disposition and chain for drift. A second matching ID, duplicate ID within a sample, counter regression, competing owner or changed identity invalidates uniqueness. A later timeout or sampling limit prevents success. An invalid control response aborts the evaluation per the [control error contract](contracts/control-api-v3.md#read-budgets-and-failure-precedence). End observation on child exit and finalize only completed samples. An already proven sample may survive normal socket closure. An unsampled short request stays unknown. Never promote the first match early.

Use `external_route`, `no_telemetry`, `no_client_observed`, `identity_unverified`, `destination_mismatch`, `network_mismatch`, `ambiguous_match`, `unproven_chain`, `publication_changed`, `route_unavailable`, `preflight_inconclusive`, `sample_limit` or `timeout` as applicable. An observed disposition cannot establish the public exit IP, account, model or application success. Never export PIDs, inodes, IDs, destination or raw chain.

## Negative control

| Field | Constraint |
| --- | --- |
| `SelfCheck.baseline` | `not_run`, `reply` or `inconclusive`. Only a fresh reply enables the trial |
| `SelfCheck.trial` | `not_run`, `proxy_refused`, `reply` or `inconclusive`. Only a validated refusal at the reserved endpoint qualifies |
| `SelfCheck.check` | `skipped` per preflight, `pass/proxy_refused`, `fail/bypass_detected` or `unknown` with `baseline_failed`, `port_unverified`, `invalid_result`, `adapter_changed`, `timeout` or `publication_changed` |

Use two distinct challenges and the [adapter protocol](contracts/cli-and-exit-codes-v3.md#self-check-adapter). A failed preflight leaves both runs `not_run`. Once started, an unsuccessful baseline is `inconclusive`. Only a verified `reply` starts preparations for a trial. Never infer refusal from error prose, silence or a nonzero exit.

| First applicable result, after fatal errors and interruption | Trial | Check |
| --- | --- | --- |
| Baseline unsuccessful or invalid | `not_run` | `unknown/baseline_failed` for an unsuccessful request, `unknown/invalid_result` for malformed evidence, `unknown/timeout` for deadline |
| No trial started because a guard failed or the deadline elapsed | `not_run` | `unknown` with the failed guard reason or `timeout` |
| Trial started but timed out before evidence could be validated | `inconclusive` | `unknown/timeout` |
| Reservation or executable cannot be verified, even with a reply | `inconclusive` | `unknown/port_unverified` or `unknown/adapter_changed` |
| Invalid trial record, wrong endpoint, failed exit or unrelated error | `inconclusive` | `unknown/invalid_result` |
| Fresh trial reply with reservation and adapter verified, even if publication changed after launch | `reply` | `fail/bypass_detected` |
| Matching refusal but publication changed after launch | `inconclusive` | `unknown/publication_changed` |
| Matching refusal with all guards intact | `proxy_refused` | `pass/proxy_refused` |

Check the port, adapter and publication in that order when multiple guards fail. Only a validated negative-trial reply with a verified reservation and unchanged adapter demonstrates bypass risk for this trial. A publication change still invalidates route attribution. Neither outcome verifies Layer 2.

## Agent target profile

| Field | Constraint |
| --- | --- |
| `AgentProfile.target` | `generic`, `cursor`, `t3-acp`, `pi`, `codex` or `claude`. A closed set, with no executable discovery |
| `AgentProfile.assignments` | De-duplicated managed variable names and values derived from one resolution by the [profile matrix](contracts/cli-and-exit-codes-v3.md#agent-launch-and-export). No credential fields |
| `AgentProfile.reuse_advisory` | Enabled for named agent/ACP profiles. Generic execution makes no client assumption |

The test socket, proof joins and child status live only for that invocation. Later DiffReport and editor view state remain conceptual [entities](spec.md#key-entities-include-if-feature-involves-data) until their respective design reviews.
