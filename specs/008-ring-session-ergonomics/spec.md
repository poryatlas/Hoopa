# Feature Specification: Ring Session Ergonomics, 72h Bounded Sessions & Counterless Wake Recovery

**Feature Branch**: `feat/008-ring-session-ergonomics`

**Created**: 2027-01-02

**Status**: Implemented (Tier 1–3 Linux `amd64` offline/isolated verification; Tier 4 live Tailnet, real host sleep, and native `darwin/arm64` / `linux/arm64` / WSL2 sampling remain unexecuted)

**Input**: Feature 008 (`008-A + 008-B + 008-C`): Separate Ring authentication (`ring login`) from capability activation (`ring up`), require explicit `--for` on all non-zero manual capability overrides, surface full session/clock transparency in `hoopa ring status`, raise `schedule.max_session` default to `12h` and upper bound to `72h` with `12h` wire ticket rotation and versioned v2 service consent digests, and introduce the 250ms 3-branch fault-typed clock policy with counterless finite auto-recovery for non-Relay sessions and `"clock_policy_v2"` IPC v2 negotiation.

---

## Constitution & Scope Boundary

Feature 008 requires **zero constitution changes**; all safety invariants in [Constitution](../../.specify/memory/constitution.md) remain intact:
- Core `hoopa` retains zero `tailscale.com` imports (`GOWORK=off`, `-mod=vendor`).
- `outbound`, `inbound`, and `relay` remain default-off (`stopped`).
- Temporary Gates (`inbound.max_ttl`) remain strictly bounded to `<= 12h`.
- `hoopa-ring` autonomously fails closed on parent death, heartbeat loss, lease expiry, or untrusted clock anomalies.
- Relay strictly retains pre-sleep 3-way revocation proof and manual re-authorization.

---

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Clean AuthN/AuthZ Separation & Explicit Override Bounds (`008-A`) (Priority: P1)

An operator enrolling a workspace or toggling Ring capabilities wants `hoopa ring login` to authenticate only without silently opening traffic, bare `hoopa ring up` to activate only an intentionally committed non-zero template, and manual overrides to require an explicit duration rather than silently falling back to `2h`.

**Acceptance Scenarios**:

1. **Given** an unbound or expired workspace, **When** the operator runs `hoopa ring login` (CLI or `POST /v2/ring/login`), **Then** `login` performs authentication only (binding or refreshing the Tailnet identity), leaves Ring in phase `stopped` with zero active capabilities, and persists `template_armed=false` atomically in `binding.json` (`omitempty` backward-compatible).
2. **Given** a workspace whose committed template is all-zero (`000`), **When** the operator runs bare `hoopa ring up` (or `POST /v2/ring/up` with no vector), **Then** Hoopa rejects the request with `template_empty` (HTTP `409`, exit `6`) rather than falling back to `outbound-only`.
3. **Given** a workspace with configured `schedule.windows` currently outside any active window, **When** the operator runs bare `hoopa ring up`, **Then** Hoopa rejects the request with `outside_window` (HTTP `403`, exit `6`).
4. **Given** an unbound workspace with a non-zero committed template that returns `needs_login` on bare `ring up`, **When** the operator completes `ring login`, **Then** the pending template activation freezes the commit `Revision`, `Digest`, `BaseDigest`, and `CoreInputsDigest` plus identity, window, and service approvals across `needs_login`, catching `A -> B -> A` revision bumps; only a successful explicit template `up` sets `template_armed=true` with a monotone scope ceiling (`ReconcileArmedTemplate` shrinks on tightening and disarms on expansion).
5. **Given** any non-zero manual override (`up --mode ...`, `up --outbound/--inbound/--relay`, `mode <non-stopped>`, `outbound|inbound|relay enable`, `relay on`, or corresponding Control API `POST /up`, `PUT /mode`, `PUT /capabilities`, `POST /relay/on`), **When** `--for` / `for` is omitted, **Then** CLI, Control API, and Ring Manager reject the request with `invalid_request` (HTTP `400`, exit `2`) with no implicit `2h` fallback; zero/revocation commands (`down`, `mode stopped`, all-zero, `disable`, `relay off`) require no `--for`.
6. **Given** a running, stopped, or faulted Ring instance, **When** the operator queries `hoopa ring status --json` (or `GET /v2/ring/status`), **Then** `expires_at` preserves wire semantics while additive fields expose `template_armed`, `stop_protection`, `stop_trigger_reason` (preserving `session_expired` without overwriting it with `manual_stop`), `authorization_kind`, `session_deadline`, `hard_end`, `wire_end`, `rotate_at`, `auto_renew`, `ticket_rotation`, `limited_by`, `capability_details`, and `clock_diagnostics` (`boot_minus_mono_ms`, `utc_minus_boot_ms`, `utc_delta_ms`, `kernel_wake_counter`, `kernel_wake_known`, `clock_fault_kind`, `recovery_state`, `recovery_blocker`).

---

### User Story 2 - 72-Hour Bounded Sessions, Wire Ticket Rotation & Versioned Service Consent (`008-B`) (Priority: P1)

An operator running long-lived workflows wants `schedule.max_session` configurable up to `72h` (default `12h`) without weakening `<= 12h` wire lease slices, temporary Gate `<= 12h` limits, or explicit re-approval guarantees when widening exposure.

**Acceptance Scenarios**:

1. **Given** `config/ring.yaml`, **When** `schedule.max_session` is omitted, **Then** it defaults to `12h`; when set, it accepts `1m..72h` in whole seconds, while temporary Gate `inbound.max_ttl` remains strictly `<= 12h`.
2. **Given** a session granted for `24h`–`72h`, **When** Ring issues runtime wire leases, **Then** the durable outer `hard_end` (persisted in `limits.json` with same-boot `boot_id` + `boot_deadline_ns` suspend-aware anchor and `consumed_windows` anti-UTC-rollback memory) is decoupled from `wire_end = min(now + 12h, hard_end)`, with internal 15-minute-early ticket rotation (`auto_renew=false`, `ticket_rotation=true`) that never extends `hard_end` or temporary Gates.
3. **Given** an operator increases `schedule.max_session` (for example from `12h` to `48h`), **When** `hoopa ring apply` commits the configuration, **Then** the full config commit digest changes (capturing `schedule.max_session`), while `DigestVersion: 2` service consent digests exclude `schedule.max_session`; legacy v1 approvals are checked against the v1 digest so raising `max_session` requires explicit re-approval and never silently widens `when-authorized` manual-inbound exposure.
4. **Given** a hot `schedule.max_session` tightening where the active wire policy hash is unchanged, **When** `ring apply` commits, **Then** the tightened `hard_end` is persisted durably in `limits.json` and enforced immediately.
5. **Given** identity binding, wire ticket rotation, or identity refresh (`refreshIdentity` with 3s RPC timeout), **When** `KeyExpiryAt` is updated or `refreshIdentity` transiently fails, **Then** `KeyExpiryAt` re-clamps active deadlines immediately, transient RPC failures trigger bounded retry while immediately sealing admission while uncertain, and any definite identity mismatch aborts immediately.

---

### User Story 3 - 250ms Fault-Typed Clock Policy, Lock-Free Plugin Admission & Counterless Non-Relay Recovery (`008-C`) (Priority: P1)

An operator running non-Relay Ring on Linux or macOS hosts (including environments where a kernel wake counter is unavailable from startup, such as containers or VMs) wants harmless sub-250ms scheduling jitter not to falsely trip `clock_untrusted`, genuine sleep/clock faults to be isolated immediately with typed diagnostics, and non-Relay committed policies to recover cleanly without auto-recreating temporary sessions or Gates.

**Acceptance Scenarios**:

1. **Given** plugin `ipc` admission checks, **When** `gate` (admission, TCP/HTTPS/WSS forwarding, TLS handshake, async dial return) or `certificate` (suspend-aware 3-clock permits) evaluates a request, **Then** it consults a unified lock-free read-only `AdmissionState` / `CheckAdmissionAt` snapshot.
2. **Given** periodic clock sampling comparing `dBoot`, `dMono`, and `dUTC` (`sleep_gap = dBoot - dMono`, `utc_skew = dUTC - dBoot`), **When** `sleep_gap >= 250ms`, **Then** Ring triggers forced suspend isolation; when `sleep_gap <= -10ms`, Ring records a negative sleep-gap contradiction; when `|utc_skew| > 2s` (`ClockTolerance = 2s`, an anomaly-classification tolerance and never a deadline grace period) or `dUTC < 0` (backward UTC), Ring triggers wall-clock skew/rollback isolation; positive `sleep_gap < 250ms` (with `|utc_skew| <= 2s` and `dUTC >= 0`) does not permanently fuse the tracker while every deadline independently enforces UTC, monotonic, and boot clocks.
3. **Given** a non-Relay session where `kernel_wake_known` has been `false` since startup and the host experiences a sleep/wake event, **When** the old plugin child exit is confirmed, **Then** Ring performs 3×500ms stability samples, establishes a fresh tracker/generation, re-verifies durable constraints (`limits.json`, `consumed_windows`, `lockdown`, `stop_protection`, `services.json`), and performs bounded `1s/2s/4s` auto-recovery (`auto_recovering`) for committed non-Relay policies; temporary manual sessions and Gates NEVER auto-recreate, counter vanishing/regression after prior observation blocks with `wake_counter_contradiction`, and Relay never auto-recovers: with a trusted kernel wake counter it retains pre-sleep 3-way revocation proof and enters `recovery_state: "manual_reauth_required"` (`recovery_blocker: "relay_active"`), whereas without a trusted kernel wake counter (or when wake cannot be verified) the clock tracker enters terminal `clock_untrusted` (`clock_fault_kind: "wake_unverified"`, `recovery_state: "terminal_restart_required"`, `recovery_blocker: "relay_active"`) requiring a daemon restart to re-establish a trusted clock baseline before manually running `hoopa ring relay on --for <duration>` (or `hoopa ring up --mode relay-only --for <duration>`).
4. **Given** daemon-to-plugin IPC v2 handshake, **When** `/v2/hello` executes, **Then** `"clock_policy_v2"` is explicitly negotiated and cryptographically bound in the hello transcript; incompatible pairs are rejected before activation while `contracts/ring/v1/` remains retained.

---

## Functional Requirements

- **FR-001 (`008-A` AuthN/AuthZ Split)**: `ring login` MUST only bind/refresh identity, leave phase `stopped` with zero active capabilities, and atomically persist `template_armed=false` in `binding.json` (`omitempty`).
- **FR-002 (`008-A` Bare `ring up` Template Activation)**: Bare `ring up` MUST activate only a non-zero committed template, freezing commit `Revision`/`Digest`/`BaseDigest`/`CoreInputsDigest` plus identity/window/approvals across `needs_login` (`A -> B -> A` safe), rejecting `000` templates with `template_empty` (HTTP `409`/exit `6`) and outside-window starts with `outside_window` (HTTP `403`/exit `6`). Only successful explicit template `up` arms `template_armed=true` with monotone scope ceiling (`ReconcileArmedTemplate`).
- **FR-003 (`008-A` Mandatory `--for`)**: All non-zero manual overrides (`--mode`, `--outbound/--inbound/--relay`, `enable`, `relay on`) MUST require `--for` / `for` across CLI, Control API, and Ring Manager (`invalid_request`, HTTP `400`/exit `2`). Zero/revocation commands require no `--for`.
- **FR-004 (`008-A` Status Transparency)**: `Status` MUST preserve `expires_at` wire semantics while exposing `template_armed`, `stop_protection`, `stop_trigger_reason`, `authorization_kind`, `session_deadline`, `hard_end`, `wire_end`, `rotate_at`, `auto_renew`, `ticket_rotation`, `limited_by`, `capability_details`, and `clock_diagnostics`.
- **FR-005 (`008-B` 72h Session Bounds & Wire Rotation)**: `schedule.max_session` MUST default to `12h` and accept `1m..72h` whole seconds while `inbound.max_ttl` remains `<= 12h`. `hard_end` (anchored by `boot_id` + `boot_deadline_ns` and `consumed_windows` in `limits.json`) MUST decouple from `wire_end = min(now+12h, hard_end)` with 15m-early internal ticket rotation (`auto_renew=false`, `ticket_rotation=true`).
- **FR-006 (`008-B` Versioned Service Consent & Identity Clamping)**: Service consent digests MUST use `DigestVersion: 2` (excluding `schedule.max_session`, while full config commit digest retains it; legacy v1 approvals checked against v1 digest). Hot `max_session` tightening MUST persist even when wire policy hash is unchanged; `KeyExpiryAt` MUST re-clamp across bind/rotation/refresh; 3s `refreshIdentity` transient failures MUST seal admission immediately and retry boundedly while definite mismatches abort immediately.
- **FR-007 (`008-C` Lock-Free Admission, 250ms Clock Policy & Counterless Recovery)**: Plugin `ipc` MUST expose lock-free `AdmissionState`/`CheckAdmissionAt` wired into `gate` and `certificate`. Clock tracking MUST enforce the 250ms 3-branch sleep-gap policy (`sleep_gap = dBoot - dMono`: `>= 250ms` forced suspend isolation, `<= -10ms` negative-sleep-gap contradiction, positive `< 250ms` non-fusing) and wall-clock skew/rollback isolation (`utc_skew = dUTC - dBoot`: `|utc_skew| > 2s` via `ClockTolerance = 2s`, never a deadline grace period, plus immediate isolation on `dUTC < 0`), while every deadline independently enforces UTC, monotonic, and boot clocks. Non-Relay counterless recovery MUST require confirmed old child exit, 3×500ms stability samples, fresh tracker/generation, durable constraint re-verification, and `1s/2s/4s` bounded retry (`auto_recovering`); temporary manual sessions/Gates NEVER auto-recreate; counter loss/regression after observation MUST block with `wake_counter_contradiction`; Relay MUST NEVER auto-recover — with a trusted kernel wake counter it retains pre-sleep 3-way revocation and enters `manual_reauth_required` (`recovery_blocker: "relay_active"`), while without a trusted kernel wake counter (or when wake cannot be verified) it enters terminal `clock_untrusted` (`clock_fault_kind: "wake_unverified"`, `recovery_state: "terminal_restart_required"`, `recovery_blocker: "relay_active"`) requiring a daemon restart before manual Relay re-authorization (`hoopa ring relay on --for <duration>` or `hoopa ring up --mode relay-only --for <duration>`).
- **FR-008 (`008-C` IPC v2 Capability)**: IPC v2 `/v2/hello` MUST negotiate and transcript-bind `"clock_policy_v2"`, rejecting incompatible peers while retaining `contracts/ring/v1/`.
