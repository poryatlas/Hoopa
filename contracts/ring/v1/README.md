# Hoopa Ring Private IPC v1 Shared Golden Fixtures

This directory holds sanitized, deterministic, cross-module wire fixtures for
**Hoopa Ring Private IPC Protocol 1**. Both independent Go modules consume the
exact same JSON fixtures without sharing Go packages or a `go.work` workspace:

- Root control plane (`github.com/poryatlas/hoopa`): `internal/ring/wire/*_test.go`
- Optional companion plugin (`github.com/poryatlas/hoopa/plugins/hoopa-ring`): `plugins/hoopa-ring/internal/ipc/*_test.go`

## Hygiene & Determinism Rules

- All keys, nonces, IDs, hostnames, Tailnet IDs, and paths MUST be synthetic.
- All timestamps MUST use fixed UTC / Unix-millisecond test clocks.
- Never include real subscriptions, real Tailnet credentials, real auth keys,
  or machine-local paths.

## Mandatory Fixture Families

| Directory | Contract Scope | Populated By |
| --- | --- | --- |
| `bootstrap/` | FD 3/4/5 bootstrap records, short UDS path limits (103/104 UTF-8 bytes), symlink/mode/UID/PID/flock rejection | `T020` |
| `hello/` | Mutual HMAC-SHA256 challenge/finish transcript, HKDF-SHA256 directional key derivation, 3 s / 5 s expiry & mismatch cases | `T020` |
| `control-auth/` | Canonical request `Ring-MAC` + response `Ring-Server-MAC`/`Ring-Resp-Seq`/`Ring-Echo-*`, replay/nonce/skew/tampering | `T020` |
| `policy/` | Three-state `allowed_peers`, custom aliases, canonical `policy_hash`, 4-phase `Revoke -> Prepare -> Commit -> Publish` | `T021` |
| `liveness/` | 5 s renewal / 13 s cutoff + 2 s watchdog (`<= 15 s`), rolling 12 h slices, EOF/crash/suspend/clock-jump barriers | `T020` |
| `tunnel/` | `POST /v1/tunnel` upgrade, 101 reverse `Ring-Server-MAC`, nil netstack adapter, withdrawn routes, zero-fallback controls | `T021` |
| `inbound/` | 3-layer `source_filters[]` OR/AND matrix, reserved ports, target substitution, TTL/revision CAS, same-port reopen | `T040` |
| `relay/` | Capability gates, masked `EditPrefs` readback, debug sessions, OS UDP ownership/release, pre-sleep barrier & cold guard | `T040` |
| `observation/` | Multi-frame `<= 64 KiB` `/v1/watch`, `observation_generation`, `PrivateEvidence`, 6 path states, 15 findings, redaction | `T048` |
