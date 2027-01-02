# Implementation Plan: Ring Session Ergonomics, 72h Bounded Sessions & Counterless Wake Recovery

**Branch** `feat/008-ring-session-ergonomics` · **Feature** [008-ring-session-ergonomics](spec.md) · **Date** 2027-01-02

**Input** [Feature 008 Specification](spec.md) · **Milestone** v1.0 (006 + 007 + 008) under [Constitution 2.1.0](../../.specify/memory/constitution.md)

## Summary

Feature 008 refines Ring session ergonomics, long-session bounds, and wake recovery across three coordinated increments (`008-A`, `008-B`, `008-C`) without modifying the Hoopa Constitution or breaking dual-module Go `1.27.4` isolation:

1. **008-A (AuthN/AuthZ Separation & Transparency)**: Make `ring login` strictly AuthN-only (`stopped`, zero capabilities, `template_armed=false`), restrict bare `ring up` to committed non-zero templates (freezing commit digests across `needs_login` and rejecting `template_empty` / `outside_window`), require explicit `--for` on all non-zero manual overrides across CLI/API/Manager, and extend `Status` with transparent session, stop, and `clock_diagnostics` fields.
2. **008-B (72h Bounded Sessions & Versioned Consent)**: Raise `schedule.max_session` default to `12h` and max to `72h` while keeping temporary Gate `inbound.max_ttl <= 12h`, decouple durable `hard_end` (`limits.json` with `boot_id` + `boot_deadline_ns` + `consumed_windows`) from `<= 12h` `wire_end` slices with 15m-early internal ticket rotation, introduce `DigestVersion: 2` service consent digests, and harden hot `max_session` tightening, `KeyExpiryAt` re-clamping, and bounded 3s `refreshIdentity` retry.
3. **008-C (250ms Clock Policy, Lock-Free Admission & Counterless Recovery)**: Wire lock-free `AdmissionState` / `CheckAdmissionAt` across `gate` and `certificate`, adopt the 250ms 3-branch fault-typed clock policy, support counterless finite auto-recovery for committed non-Relay policies (while keeping temporary sessions/Gates non-auto-recreating, blocking `wake_counter_contradiction`, and preserving strict Relay pre-sleep 3-way revocation & manual re-auth), and negotiate `"clock_policy_v2"` in IPC v2 `/v2/hello`.

## Technical Context

- **Language/Version**: Go `1.27.4` in both independent modules (`github.com/poryatlas/hoopa` with `-mod=vendor`, `github.com/poryatlas/hoopa/plugins/hoopa-ring` with `-mod=readonly` and `GOWORK=off`). Zero `tailscale.com` imports in root.
- **Public Contracts**: Builds additively on `specs/006-hoopa-ring-cross-platform/contracts/` (`cli-and-exit-codes-v6.md`, `control-api-v6.md`, `config-schemas-v6.md`) and `specs/007-ring-https-services/decisions.md` (revising §30 for 008-C counterless non-Relay finite auto-recovery while keeping Relay strict).
- **Private IPC**: IPC v2 negotiates `"clock_policy_v2"` in `/v2/hello` (transcript-bound); `contracts/ring/v1/` remains preserved.
- **Evidence Scope**: Tier 1–3 Linux `amd64` offline/isolated tests validate the implementation; Tier 4 live Tailnet, real host sleep, and native `darwin/arm64` / `linux/arm64` / WSL2 sampling remain unexecuted and explicitly disclosed as such.

## Constitution Check

**PASS** — Zero constitution changes required:
- **Principle I (Exclusive Ownership & Fail-Closed Plugin)**: `hoopa-ring` enforces lock-free `AdmissionState` / `CheckAdmissionAt` across `gate` and `certificate` and fails closed on clock/heartbeat/parent-death faults.
- **Principle II (Revocation-First & Zero Core Reload)**: All Ring toggles, 15m-early wire ticket rotations, and wake reconciliations operate behind the daemon's stable local TLS bridge with zero Mihomo reloads.
- **Principle III (Single Source of Truth & Layering)**: `binding.json`, `limits.json`, `services.json`, and `ring.yaml` remain strictly separated with monotone scope ceilings (`ReconcileArmedTemplate`) and `DigestVersion: 2` service consent.
- **Principle IV (Honest Telemetry & Diagnostics)**: `hoopa ring status` exposes `hard_end`, `wire_end`, `rotate_at`, `auto_renew`, `ticket_rotation`, `stop_trigger_reason`, and `clock_diagnostics` without misrepresenting wire slices as session expiry.

## Project Structure

### Documentation (this feature)

```text
specs/008-ring-session-ergonomics/
├── spec.md
├── plan.md
└── tasks.md
```

### Related Specifications & User Documentation

- `specs/007-ring-https-services/decisions.md` (§30 revised for 008-C counterless non-Relay finite auto-recovery & 250ms clock policy)
- `specs/006-hoopa-ring-cross-platform/contracts/{cli-and-exit-codes-v6,control-api-v6,config-schemas-v6}.md` (Feature 008 callout notes)
- `docs/RECOVERY.md` & `docs/RECOVERY.zh-CN.md`
- `docs/RING-SERVICES.md` & `docs/RING-SERVICES.zh-CN.md`
- `docs/PRD.md` & `docs/PRD.zh-CN.md`
- `docs/ROADMAP.md` & `docs/ROADMAP.zh-CN.md`
- `docs/RELEASE-NOTES.md` & `docs/RELEASE-NOTES.zh-CN.md`
- `README.md` & `README.zh-CN.md`
