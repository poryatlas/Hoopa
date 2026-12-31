# Feature 006 Verification Status & Deferred Environment Follow-Ups

- **Feature**: `006-hoopa-ring-cross-platform`
- **Task Progress**: `92 / 93` complete in [tasks.md](tasks.md) (`T001`–`T075`, `T077`–`T093` complete; only conditional Tier 4 `T076` intentionally unchecked / `unverified`)
- **Policy**: Strictly honest four-tier evidence separation per `AGENTS.md` and `.specify/memory/constitution.md`. Cross-compilation and loopback labs never substitute for native host execution or live Tailnet verification.

---

## 1. Verified Evidence Summary (Linux `amd64` Host)

| Tier | Scope | Status | Measured Evidence |
| --- | --- | --- | --- |
| **Tier 1 (Offline & Isolation)** | Dual Go `1.27.4` (`GOWORK=off`), zero `go.work`, zero `tailscale.com` & zero `internal/tailscale` in root, `gofmt`, `go vet`, plugin `go mod verify` + default & 14 `ts_omit_*` `-race` (9/9 pkgs), 31 Ring Tier 1 groups + all non-`zsh` root Tier 1 groups, 4-target builds (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`) + Darwin 19/19 test-binary cross-compile | **Verified** *(except 3 `zsh` CLI subtests below)* | `TestRingIsolation`, `TestUS6MigrationPreRetirement`, `TestUS6MigrationPostRetirement`, all 9 golden IPC fixture families, `plugins/hoopa-ring` 9/9 packages (default + release omit tags), and 4-target `scripts/package-release.sh` (8 archives + `SHA256SUMS` + local `hoopa deps install hoopa-ring --file` `digest_verified: true`) all passed. |
| **Tier 1 (SC-001 Footprint)** | Stripped `hoopa` vs. same-toolchain pre-006 baseline (`502eddf`), disk-backed `ext4` (`mincore == 0`) | **PASS** | Binary size `18,825,376 B -> 19,906,720 B` (`+5.744%`, gate `<= 10%`); 30 interleaved cold `hoopa --version` p50 `16.183 ms -> 17.209 ms` (`+1.026 ms` / `+6.341%`, `0` warm discards, gate `<= 5 ms` or `<= 10%`); zero-Ring idle daemon RSS `23,212 KiB -> 23,232 KiB` (`+20 KiB` / `+0.086%`, gate `<= 5%` or `<= 4 MiB`). |
| **Tier 2 (Isolated Multi-Process)** | `scripts/check-test-evidence.py --mode tier2-ring --os linux` (`netns-lo-only`, `-race`) & full `TIER2_COMMON` Mihomo `v1.19.36` regression | **PASS (Linux `amd64`)** | `--mode tier2-ring`: **6 / 6 groups PASS, 0 skips** (`TestControlAPIBindAndAuth*`, `TestUS1RingReach*`, `TestUS2RingSecurity*`, `TestUS3RingGateRelay*`, `TestRingDoctorL6RealMihomo*`, `TestUS5CrossPlatform*`). Full `TIER2_COMMON` (`internal/compiler`, `internal/cli`, `internal/sub`, `internal/daemon`) against official Mihomo `v1.19.36`: **PASS (0 failures)**. |
| **Tier 3 (Native Host)** | `scripts/check-test-evidence.py --mode tier3-linux --os linux` (`netns-lo-only`, `-race`) | **PASS (`linux/amd64` only)** | **7 / 7 groups PASS, 0 skips** (includes `TestLinuxNative*` and `TestSleepWakePreSleepBarrier*`). |

---

## 2. Deferred / Unverified Items (Pending Target Environments)

The following items are **explicitly deferred** because the required OS hosts, shell binaries, or authorized live Tailnet test environments are not currently available. None of these are claimed as verified.

### D1. Linux Tier 1 `zsh` Completion and Session Subtests (`T074`)
- **Current Status**: `unverified` in the current container (only `/usr/bin/bash` is installed; `bash` subtests all pass).
- **Affected Tests**:
  - `internal/cli:TestCompletionNative/zsh`
  - `internal/cli:TestUS3EnvAndRunNative/zsh/*`
  - `internal/cli:TestSessionProfiles/zsh`
- **Action When Environment Is Available**: Run `GO=<go1.27.4> RING_GOMODCACHE=<cache> scripts/offline-gate.sh` on a Linux host or GitHub Actions `ubuntu-latest` runner with `zsh` installed and verify exit `0`.

### D2. Native `linux/arm64` Runtime Verification (`T075`)
- **Current Status**: `unverified / compile-only` (`hoopa`, `hoopa-ring`, and release archive built and verified structurally from `linux/amd64`, not executed natively).
- **Action When Environment Is Available**: On a native `linux/arm64` host (or `ubuntu-24.04-arm` CI runner), run:
  1. `scripts/offline-gate.sh`
  2. `scripts/check-test-evidence.py --mode tier3-linux --os linux` inside `netns-lo-only`
  3. Native release archive smoke (`hoopa deps install hoopa-ring --file ...` + `deps check hoopa-ring --offline --strict`).

### D3. Native macOS `darwin/arm64` and `darwin/amd64` Verification and Official Darwin Mihomo Pins (`T075`, `T059`, `T062`)
- **Current Status**: `unverified / compile-only` (`hoopa`, `hoopa-ring`, and all 19 Go test packages cross-compile cleanly for both `darwin/arm64` and `darwin/amd64` with `CGO_ENABLED=0`, not executed on macOS).
- **Action When Mac Hardware / macOS CI Runners Are Available**:
  1. Verify official `mihomo-darwin-arm64-v1.19.36.gz` and `mihomo-darwin-amd64-v1.19.36.gz` compressed and extracted SHA-256 digests and supply them via `DARWIN_MIHOMO_{ARM64,AMD64}_{ARCHIVE,EXEC}_SHA256` when cutting macOS releases (`scripts/package-release.sh` keeps unpinned Darwin Mihomo entries fail-closed until pinned).
  2. Run `scripts/offline-gate.sh` and `scripts/bench-footprint.sh` natively on `darwin/arm64` and `darwin/amd64`.
  3. Run `scripts/check-test-evidence.py --mode tier3-darwin --os darwin` (`loopback-control+socket-audit`) verifying `TestDarwinNative*` (thin Mach-O CPU/subtype validation, `-d` read-only GeoData + `-f /dev/fd/4` config FD, `RenameatxNp(RENAME_EXCL)`, `kqueue` direct-child reap, zero-CGO `libproc` TCP/UDP ownership, `LOCAL_PEERCRED`/`LOCAL_PEERPID`), `TestSleepWakePreSleepBarrier*`, controlled Mihomo restart + LKG rollback, and zero-restart Ring toggles.
  4. Execute real macOS host sleep/wake validation before enabling macOS Peer Relay support (until a proven native pre-sleep inhibitor is implemented and natively verified, macOS Peer Relay intentionally fails closed with `relay_suspend_guard_unavailable`).

### D4. Conditional Tier 4 Opt-In Live Tailnet and 3-Node Peer Relay Verification (`T076`)
- **Current Status**: **unexecuted / `unverified`** (`T076` remains unchecked `[ ]` in [tasks.md](tasks.md)).
- **Release Gate**: Blocks promoting live Tailnet Peer Relay as GA/stable until executed with explicit authorization and clean teardown.
- **Action When Test Tailnet & Devices Are Ready**: Follow [quickstart.md](quickstart.md#enrollment-and-path-evidence) and [quickstart.md](quickstart.md#three-node-peer-relay) to verify:
  1. Real interactive/auth-key enrollment, `StableID` binding, key expiry reporting, and MagicDNS / alias Fail-Closed routing.
  2. Real inbound TCP Gate `WhoIs` 3-layer allowlists, CAS extension, and TTL teardown.
  3. Real `direct -> DERP -> direct` diagnostic timeline, `hoopa ring watch`, `hoopa ring doctor`, and 15-rule root-cause projections.
  4. Real 3-node Private Peer Relay (`tailscale.com/cap/relay` Grant, `hoopa ring relay on|status|off`, 5 s live idle accounting, and 3-way OS UDP revocation proof).
  5. Complete logout and cleanup of all temporary Tailnet test devices, keys, and ACL/Grant entries.
