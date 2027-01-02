# Hoopa Ring Private IPC v2 Shared Golden Fixtures

This directory holds sanitized, deterministic, cross-module wire fixtures for
**Hoopa Ring Private IPC Protocol 2**. Both independent Go modules consume the
exact same JSON fixtures without sharing Go packages or a `go.work` workspace:

- Root control plane (`github.com/poryatlas/hoopa`): `internal/ring/wire/*_test.go`
- Optional companion plugin (`github.com/poryatlas/hoopa/plugins/hoopa-ring`): `plugins/hoopa-ring/internal/ipc/*_test.go`

## Hygiene & Determinism Rules

- All keys, nonces, IDs, hostnames, Tailnet IDs, and paths MUST be synthetic.
- All timestamps MUST use fixed UTC / Unix-millisecond test clocks.
- Never include real subscriptions, real Tailnet credentials, real auth keys,
  or machine-local paths.

## Mandatory Fixture Families

| Directory | Contract Scope |
| --- | --- |
| `bootstrap/` | FD 3/4/5 bootstrap records, short UDS path limits (103/104 UTF-8 bytes), symlink/mode/UID/PID/flock rejection |
| `hello/` | Mutual HMAC-SHA256 challenge/finish transcript, HKDF-SHA256 directional key derivation, 3 s / 5 s expiry & mismatch cases |
| `control-auth/` | Canonical request `Ring-MAC` + response `Ring-Server-MAC`/`Ring-Resp-Seq`/`Ring-Echo-*`, replay/nonce/skew/tampering |
| `policy/` | Three-state `allowed_peers`, custom aliases, canonical `policy_hash`, 4-phase `Revoke -> Prepare -> Commit -> Publish` |
| `liveness/` | 5 s renewal / 13 s cutoff + 2 s watchdog (`<= 15 s`), rolling 12 h slices, EOF/crash/suspend/clock-jump barriers |
| `tunnel/` | `POST /v2/tunnel` upgrade, 101 reverse `Ring-Server-MAC`, nil netstack adapter, withdrawn routes, zero-fallback controls |
| `inbound/` | 3-layer `source_filters[]` OR/AND matrix, reserved ports, target substitution, TTL/revision CAS, same-port reopen |
| `relay/` | Capability gates, masked `EditPrefs` readback, debug sessions, OS UDP ownership/release, pre-sleep barrier & cold guard |
| `observation/` | Multi-frame `<= 64 KiB` `/v2/watch`, `observation_generation`, `PrivateEvidence`, 6 path states, 15 findings, redaction |
| `services/` | Explicit kind and protocol, policy hashes across grant changes, proof inspection, certificate preparation, cancellation, status and rejection cases |

## Version boundaries

Protocol 2 uses FD 3 version 2, `/v2/` private routes, `hoopa-ring/2/` proof
labels and the `hoopa-ring-tunnel/2` upgrade. The release also requires
`bounded_heartbeat`, `clock_policy_v2`, `https_gate` and `services`. A v1 peer must fail at
bootstrap or hello. The historical [v1 fixtures](../v1/README.md) remain intact.

The unpadded base64url heartbeat challenge encodes an unsigned big-endian
64-bit sequence followed by 16 fresh random bytes. A sequence must advance
within one plugin instance, including across authorization changes. An exact
retry may replay an unexpired receipt without changing the original cutoff.

Only a service may move beyond the first twelve hours. Its grant sequence
and lease revision start at one and advance together by one. The service ID,
approval revision, listener, source layers, protocol, domain and target proof
must match. A new term requires a full policy transaction before expiration.
A same-revision update may only preserve or shorten the existing deadline.
Certificate preparation grants no listener rights.
