# Tasks: Ring Session Ergonomics, 72h Bounded Sessions & Counterless Wake Recovery

**Input**: Design documents from `/specs/008-ring-session-ergonomics/` (`spec.md`, `plan.md`)

**Status**: Implemented (code & Tier 1–3 Linux `amd64` tests complete; documentation & spec alignment completed in this feature set; Tier 4 live Tailnet, real host sleep, and native `darwin/arm64` / `linux/arm64` / WSL2 sampling remain unexecuted)

---

## Phase 1: 008-A — AuthN/AuthZ Separation, Mandatory `--for` & Status Transparency

- [X] T001 Separate `ring login` as AuthN-only (`stopped`, zero active capabilities) and atomically persist `template_armed=false` (`omitempty`) in `binding.json`
- [X] T002 Restrict bare `ring up` to committed non-zero templates (freezing commit `Revision`/`Digest`/`BaseDigest`/`CoreInputsDigest` + identity/window/approvals across `needs_login` to catch `A -> B -> A` bumps); reject `000` templates with `template_empty` (HTTP `409`/exit `6`) and outside-window starts with `outside_window` (HTTP `403`/exit `6`)
- [X] T003 Arm `template_armed=true` only on successful explicit template `up` with monotone scope ceiling (`ReconcileArmedTemplate` shrinks on tightening, disarms on expansion)
- [X] T004 Require explicit `--for` / `for` on all non-zero manual overrides (`--mode`, `--outbound/--inbound/--relay`, `enable`, `relay on`) across CLI, Control API, and Ring Manager (`invalid_request`, HTTP `400`/exit `2`); remove implicit `2h` fallback while keeping zero/revocation commands `--for`-free
- [X] T005 Extend `Status` transparency preserving `expires_at` wire semantics while exposing `template_armed`, `stop_protection`, `stop_trigger_reason` (preserving `session_expired`), `authorization_kind`, `session_deadline`, `hard_end`, `wire_end`, `rotate_at`, `auto_renew`, `ticket_rotation`, `limited_by`, `capability_details`, and `clock_diagnostics`

## Phase 2: 008-B — 72h Bounded Sessions, Wire Ticket Rotation & Versioned Consent

- [X] T006 Raise `schedule.max_session` default to `12h` and configurable range to `1m..72h` whole seconds while keeping temporary Gate `inbound.max_ttl <= 12h`
- [X] T007 Decouple durable `hard_end` (`limits.json` with same-boot `boot_id` + `boot_deadline_ns` suspend-aware anchor and `consumed_windows` anti-UTC-rollback memory) from `wire_end = min(now+12h, hard_end)` with 15m-early internal ticket rotation (`auto_renew=false`, `ticket_rotation=true`, never extending `hard_end` or temporary Gates)
- [X] T008 Implement `DigestVersion: 2` service consent digest (excluding `schedule.max_session` while full config commit digest retains it; legacy v1 approvals checked against v1 digest so raising `max_session` requires explicit re-approval)
- [X] T009 Fix hot `max_session` tightening durability when wire policy hash is unchanged, enforce fresh `KeyExpiryAt` re-clamping across bind/rotation/refresh, and add bounded transient retry on 3s `refreshIdentity` RPC failure (sealing admission while uncertain; aborting immediately on definite mismatch)

## Phase 3: 008-C — 250ms Clock Policy, Lock-Free Admission & Counterless Non-Relay Recovery

- [X] T010 Implement unified lock-free read-only `AdmissionState` / `CheckAdmissionAt` in plugin `ipc` and wire into `gate` (admission, TCP/HTTPS/WSS forwarding, TLS handshake, async dial return) and `certificate` (suspend-aware 3-clock permits)
- [X] T011 Implement 250ms 3-branch fault-typed clock policy (`sleep_gap = dBoot - dMono`: `>= 250ms` forced suspend isolation, `<= -10ms` negative sleep gap contradiction, positive `< 250ms` non-fusing; `utc_skew = dUTC - dBoot`: `|utc_skew| > 2s` via `ClockTolerance = 2s` wall-clock skew isolation and `dUTC < 0` immediate rollback isolation, with `2s` never used as a deadline grace period; independent 3-clock deadline checks)
- [X] T012 Implement counterless finite auto-recovery for committed non-Relay sessions when `kernel_wake_known=false` from startup (confirmed old child exit + 3×500ms stability samples + fresh tracker/generation + durable constraint re-verification + `1s/2s/4s` bounded retry; temporary manual sessions & Gates never auto-recreate; counter loss/regression blocks with `wake_counter_contradiction`; Relay strictly retains pre-sleep 3-way revocation & manual re-auth)
- [X] T013 Negotiate and transcript-bind `"clock_policy_v2"` capability in IPC v2 `/v2/hello` (rejecting incompatible peers; retaining `contracts/ring/v1/`)

## Phase 4: Documentation, Specs & CI Verification

- [X] T014 Author `specs/008-ring-session-ergonomics/{spec,plan,tasks}.md` and revise `specs/007-ring-https-services/decisions.md` (§30)
- [X] T015 Verify/polish Feature 008 callout notes in `specs/006-hoopa-ring-cross-platform/contracts/{cli-and-exit-codes-v6,control-api-v6,config-schemas-v6}.md`
- [X] T016 Sync bilingual user & recovery docs (`docs/RECOVERY*.md`, `docs/RING-SERVICES*.md`, `docs/PRD*.md`, `docs/ROADMAP*.md`, `docs/RELEASE-NOTES*.md`, `README*.md`) and pass the CI Markdown link & anchor validator
