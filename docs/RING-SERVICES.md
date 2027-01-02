# Ring services and existing T3 routes

[简体中文](RING-SERVICES.zh-CN.md) · [Overview](../README.md) · [Configuration and commands](LINUX-SSH.md#approve-a-ring-service-or-preview-a-temporary-https-gate) · [Upgrade and rollback](RECOVERY.md)

007 is in development. Use matching builds of Hoopa and its optional companion. Check `hoopa deps check hoopa-ring --offline --strict` before activation. Keep an independent management path. The examples use a synthetic service named `t3`. No live certificate or application pairing is needed to inspect the configuration offline.

## Choose protocol and lifetime independently

| Entry | TCP | HTTPS |
| --- | --- | --- |
| Temporary Gate | Existing `hoopa ring open` and presets. Pass through bytes, including application TLS. | Preview with `hoopa ring open … --protocol https --dry-run --json`, then confirm the exact FQDN on open. |
| Service | Declare `protocol: tcp` under `inbound.services`. Approve with `--confirm-long-lived`. | Declare `protocol: https`. Approve with both `--confirm-long-lived` and `--confirm-fqdn`. |

Temporary Gates default to two hours. Preparation and extensions count toward the original twelve-hour ceiling (`inbound.max_ttl <= 12h`). Zero TTL is invalid. Services use finite grants bounded by `inbound.max_ttl` and Ring authorization (`schedule.max_session` defaults to `12h` and is configurable `1m..72h`, decoupled from `<= 12h` wire slices rotated 15m early). Service consent digests use `DigestVersion: 2` (excluding `schedule.max_session`, while full config commit digests retain it and legacy v1 approvals are checked against the v1 digest so raising `max_session` requires explicit re-approval). A service declaration has no TTL field. A service always names its protocol, listening port and one literal loopback target. Keep names and listening ports distinct. Never expose a management or reserved port.

HTTPS uses the bound Ring tsnet identity and a publicly trusted certificate. **Issuance permanently discloses the full hostname in public certificate transparency logs.** Only proceed after checking the actual hostname and allowed sources. Ring uses no private CA, automatic Serve or public Funnel. Use one trusted HTTP application per listener. Ring checks SNI and HTTP authority and forwards HTTP/1.1 and WebSocket upgrades. The application must accept the external host and origin and authenticate its users. Cookies for a host can span ports. Avoid sharing the hostname between applications that do not trust one another.

## Review before opening

1. Keep existing Ring bindings, schedules and unrelated capabilities. For a new standalone host use `schema_version: v2` and `mode: inbound-only`. Check the source device's actual StableID, Tailnet permission to the destination TCP port and the `WhoIs` filters. Alternatives within each layer are combined with OR. Every configured layer must match. Omitting all layers or supplying an empty layer denies access. Outbound routing grants no inbound access.
2. Run `hoopa ring apply --dry-run --offline --json` for a local check. With the daemon running, inspect `hoopa ring apply --dry-run --json`. Check `gates_to_close`, `gates_to_shorten` and `requires_revocation`. To commit the reviewed version, pass its `desired_digest` and `committed_revision` to `hoopa ring apply --desired-digest "$DIGEST" --expected-revision "$REVISION"`. For `global_apply_required`, review `hoopa apply --dry-run` before a full apply. Editing policy may withdraw access even before commit. Restoring files cannot revive withdrawn approvals.
3. Check `hoopa ring status --json` and `hoopa ring service plan t3 --json`. Reuse an authorized session. For a new binding follow [first-time login](../README.md#first-time-ring-login): `hoopa ring login` is AuthN-only (leaves `stopped` with `template_armed=false`), and explicit non-zero overrides require `--for`. Read `template_armed`, `stop_protection`, `stop_trigger_reason`, `authorization_kind`, `session_deadline`, `hard_end`, `wire_end`, `rotate_at`, `auto_renew`, `ticket_rotation`, `limited_by`, `capability_details`, and `clock_diagnostics`. Only use bare `hoopa ring up` if you intend to activate a non-zero committed template (all-zero returns `template_empty`; outside configured windows returns `outside_window`) and release applicable stops. Neither enable nor resume starts Ring.
4. Review `source_filters`, `target`, `target_scope`, `target_proof`, `resume` and, for HTTPS, `fqdn` and `public_certificate_transparency`. If `plan_digest` is missing, resolve `reason`. A live plan is valid for at most five minutes. Follow the [approval commands](LINUX-SSH.md#declare-and-approve-a-long-lived-service) with the digest, expiry, authorization generation and service revision from one response, including a zero revision. Re-plan after changes or expiry. Keep automated retries from consenting to a different plan.

## Check operation, listener and certificate

For an accepted operation, check `hoopa ring operation status "$OPERATION_ID" --json`. Cancel unfinished work with `hoopa ring operation cancel "$OPERATION_ID"`. After completion inspect `hoopa ring service status t3 --json` or `hoopa ring list` for temporary Gates. Use `hoopa ring audit` to check recent actions.

| Observation | Action |
| --- | --- |
| `config_uncommitted` or `core_unverified` | Review the configuration digest and active core state. Once Ring configuration has been committed, uncommitted `ring.yaml` edits block `ring up`, mode changes, and service grants (`HTTP 409`, exit `6`, `config_uncommitted: true` in status) until you run `hoopa ring apply` (or `hoopa apply` for route/core changes). |
| `budget_exhausted` | The running plugin instance reached its per-instance distinct LeaseID capacity (65,536; `HTTP 429`, exit `6`). Existing listeners continue rotating and all revocations still work; stop and restart Ring (`hoopa ring down` then `hoopa ring up`) to obtain a fresh instance budget. |
| `authorization_denied`, `clock_untrusted` or `identity_unverified` | Check stops, session and window limits, clock continuity, key validity and the bound node. Recheck after wake before reconnecting. |
| `port_conflict` | Check reserved ports, existing Gates and services. Leave working routes in place. Use a different port only after separate authorization. |
| `waiting_target` or `target_reconfirm_required` | Verify the local application, account, listener and environment ID. A replacement listener requires fresh `service enable` approval, even for the same executable and port. |
| `domain_unavailable`, `cert_pending` or `cert_rate_limited` | Check node eligibility, MagicDNS name and administrator HTTPS policy. Respect `retry_at`. Avoid repeated issuance attempts. |
| `renewal_degraded` | Check `certificate_expiry` and `retry_at`. A still-valid certificate may remain usable. An expired certificate or unsafe cache blocks HTTPS. Never copy keys between identities. |
| `persistence_unconfirmed` | Keep the entry blocked and verify durable state before restarting. Preserve private state for recovery. |

`committed`, `approved` and `paused` describe different decisions. Require a fresh `observed_at`, `listener: ready` and, for HTTPS, a valid certificate. Check `grant_seq`, `deadline` and `rotate_at` for finite renewal. Verify the application separately.

## Stop and recover

- `hoopa ring service pause t3` persists a stop. `hoopa ring service disable t3` withdraws approval. `hoopa ring close --all` closes temporary Gates and pauses all services. Ring down, inbound disable and lockdown also persist stops. Unlocking or rolling back cannot clear a service pause.
- For a still-valid approval use a fresh plan and [resume with its preconditions](LINUX-SSH.md#check-progress-stop-and-recover). The default `resume: manual` requires explicit recovery. `resume: when-authorized` permits automatic re-evaluation after a Ring restart only while identity, policy, approval and the original listener still match. The target scope is `current_listener`. Ring cannot establish application environment continuity across a target restart. A valid cached certificate for the same binding can be reused after checks.
- Continuous renewal can preserve active TCP and WSS streams. After sleep, revocation or a lapse in authorization, expect to reconnect. On macOS keep `hoopa daemon run` in the foreground. Hoopa installs no LaunchAgent and changes no power settings.

## Add a T3 route only if needed

1. Retain working client routes, device authorizations and machine links. Identify the original T3 environment ID, version, launch mode, loopback HTTP listener and supported remote pairing method. Check Web UI availability for browser use. If the application only allows local desktop bootstrap, stop here. Do not start an empty replacement environment or open a LAN listener.
2. If the client supports adding a direct route, select the original environment and use the reviewed Ring HTTPS hostname with its authorized port. Where required, generate fresh one-time pairing information in that environment and enter it only in the supported T3 client. A loopback QR address points back to the phone when scanned there. Keep credentials out of Ring, logs and tickets. Skip `t3 pair --tailscale`, which manages system Serve.
3. Verify the environment ID before using the route. Check the actual Ring path, existing session, an authorized test message, refresh and WSS reconnect. Test the native client, browser on the Ring origin and hosted web client separately. Connect success alone cannot establish direct reachability. A machine link does not update a mobile client. If identity differs, stop and keep the original route.
4. Closing a Ring listener, removing a client route and revoking a T3 device are independent actions. Certificate renewal requires no pairing changes.

## Evidence boundaries

Consult the [007 evidence record](../specs/007-ring-https-services/evidence.md) for actual runs and gaps. Tier 1 covers offline checks including simulated time. Tier 2 uses isolated processes and synthetic identities and certificates. Tier 3 requires native execution on the claimed OS and CPU with Linux `netns-lo-only` or macOS `loopback-control+socket-audit`. Cross-builds and Rosetta do not qualify. Tier 4 requires separate permission for the real hostname, sources, issuance and client trials.
