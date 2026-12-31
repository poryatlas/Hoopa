# Phase 0 Research: Hoopa Ring and Cross-Platform Support

**Feature** [006](spec.md) · **Date** 2026-12-31 · **Baseline** `502eddfa2b11` · **Milestone** v1.0 · [Constitution 2.0.0](../../.specify/memory/constitution.md)

The decisions below govern the [Phase 1 data model](data-model.md). Measurements refer to the isolated Linux amd64 prototype in `REPORT.zh-CN.md` (tracks 1 and 2), with loopback-only testcontrol, DERP and STUN, official Mihomo v1.19.36 and unmodified Tailscale v1.106.8 (commit `0b1472be1ee128b85c6214f3076941d7ac5f877e`). The prototype ran tsnet in process. [R12](#r12-verification-tiers) separates that evidence from release acceptance.

---

## R1. Optional companion plugin

- **Decision** — Ship a single Go control plane, `github.com/poryatlas/hoopa`, and an independently installed, release-matched `github.com/poryatlas/hoopa/plugins/hoopa-ring`. Both modules pin Go 1.27.4 and use `GOWORK=off`. Keep `-mod=vendor` at the root. Pre-warm the plugin's separate `GOMODCACHE` from pinned dependencies, run `go mod verify` against the locked sums and build offline with `-mod=readonly`. Forbid cross-module requirements, local replacements, shared vendoring and a root workspace. Share versioned sanitized wire fixtures instead of Go types.
- **Rationale** — With the same Go 1.27.4 toolchain, stripped `CGO_ENABLED=0 -trimpath -buildvcs=false` builds measured **17.953 MiB / 245 packages** for the main baseline and **31.926 MiB / 620 packages** embedded (+13.97 MiB, +77.8%, +375 packages). Cold CLI p50 was 29.634 vs 30.550 ms (report §5.1). Preserve the small dependency boundary and measure new artifacts independently. Reject any root Tailscale or plugin dependency in module metadata, vendor, source including inactive tags, test closure or release build info. Review size growth above 10% of the same-toolchain baseline.
  - Build plugin archives first. Pin release, commit, protocol, OS/arch, upstream version, tags and archive/file SHA-256 in the main binary's trusted catalog. Explicit `hoopa deps install/check/upgrade/prune hoopa-ring` manages private versions. Verify ownership, regular single-link executable, modes, ancestors, hashes, build metadata and image before each launch. No PATH search, auto-download or hot replacement. A mismatch permits inspection and revocation only.
  - One locked identity per home suffices. Track 1 measured 5,600 ms of overlap, 113 frames each way, no checksum errors and exactly two nodes including the independent peer (report §2.1). Normal stop preserves identity. With no Ring references or enabled capabilities there is no bridge, node or plugin process.
- **Alternatives Considered** — Embedding would impose the measured cost on every user. Retaining external `tailscaled` alongside Ring would preserve an 18-file, 9,129-line orchestration surface (7,676 production and 1,453 test lines), CLI parsing and persistent Serve drift. Mihomo-native Tailscale egress cannot share Gate ownership. Retire those paths after [migration](#r11-legacy-migration). Budget separately for two release pipelines and paired upstream security updates.

---

## R2. Stable bridge and private IPC

- **Decision** — Bind `hoopa-ring-default` at runtime to one daemon-owned numeric loopback SOCKS5 CONNECT bridge. Pin a self-signed Ed25519 certificate by DER SHA-256 over TLS 1.3, require random client credentials and verify the managed Mihomo TCP owner. Reject anonymous, plaintext, BIND and UDP requests. The plugin exposes **zero host TCP proxy or management listeners**. It accepts local control and data only on separate private UDS endpoints `c` and `d`.
  - Create a random 128-bit `hr-` directory (32 lowercase hex digits after the prefix) with mode `0700` under verified XDG runtime or sticky system short root (Linux `/tmp`, Darwin `/private/tmp`). Use `0600` sockets, absolute NUL-free paths **<= 103 UTF-8 bytes** plus terminator. Verify owners, types and inode identity. Reject symlinks, unsafe roots, truncation and TCP fallback. Return `uds_path_too_long` if no safe path fits.
  - FD 3 delivers a one-use 32-byte secret, instance and parent identity after verified spawn. Close it after consumption. FD 4 reads the parent-death pipe whose sole writer is close-on-exec in the daemon. FD 5 is reserved or used for optional logging. No secrets in argv, environment, files or logs. Check UID and expected direct parent/child PID and start identity on **both** sockets in each direction.
  - Private HTTP/1.1 `POST /v1/hello` uses challenge and finish on one connection (3 s challenge, 5 s total). Require protocol 1, exact Hoopa release, catalog Tailscale version, instance and capabilities `peer_tcp`, `netstack_only`, `tcp_gate`, `peer_relay`, `ipn_watch`, `disco_ping`, `netcheck`. Prove both roles with HMAC-SHA256 over the canonical transcript including PIDs and both nonces. Derive separate directional control and tunnel keys via HKDF-SHA256 and erase bootstrap material. Handshake grants no traffic.
  - Authenticate control requests with `Ring-MAC` over method, raw path/query, instance, generation, request ID, policy hash, strictly increasing `Ring-Seq`, nonce, issue times and body digest, and authenticate every post-hello control response with `Ring-Server-MAC` using the `plugin-to-daemon` control key over status code, request binding, strictly increasing `Ring-Resp-Seq`, echoed request sequence/nonce and body digest. Each CONNECT uses a fresh authenticated data socket and one `POST /v1/tunnel` upgrade with unique stream ID, independent increasing `Ring-Tunnel-Seq`, nonce and signed destination body. Require successful peer dial and registration before 101. Check `Ring-Server-MAC` over 101, instance, generation, stream ID, sequence, request nonce and destination in constant time before forwarding. Reject replays, missing proofs and premature data.
- **Rationale** — The daemon keeps the same address, certificate, client credentials and Mihomo config across every Ring switch, denial, lock and plugin restart. Only admission behind the bridge changes. Linux and macOS therefore require **zero reloads and zero restarts**, including when a missing plugin leaves the bridge rejecting. Changing static topology or replacing a lost bridge identity requires independent verified core publication. The PoC exercised the TLS hop and selector continuity (report `3.1–3.2). The two-process UDS path needs separate tests.
- **Alternatives Considered** — Direct plugin TCP SOCKS would expose another local service, complicate peer identity and make availability depend on rebinding a disappearing endpoint. Rewriting Mihomo on every toggle risks unrelated streams, particularly with Darwin controlled restart. UDS permissions alone cannot authenticate the intended process. These checks assume trusted user memory.

---

## R3. Netstack-only peer dialing

- **Decision** — Give forwarding code only `PeerTCPDialer.DialPeerTCP(ctx, dst netip.AddrPort) (net.Conn, error)`. Confine unstable outbound access to `plugins/hoopa-ring/internal/peer/netstack.go`. After Up require non-nil `s.Sys()`, successful `s.Sys().Dialer.GetOK()`, non-nil dialer, `UseNetstackForIP != nil` and `NetstackDialTCP != nil`. Missing support returns `netstack_unavailable`. For each authorized exact IP require current netstack ownership or return `peer_denied`. Call only that dialer's `NetstackDialTCP`. Recheck generation, peer identity, IP, directory version and deadlines after dialing and register both ends under the revocation lock.
- **Rationale** — The [public dial path](https://github.com/tailscale/tailscale/blob/v1.106.8/tsnet/tsnet.go#L419-L455) delegates transport selection to [tsdial.go:645–675](https://github.com/tailscale/tailscale/blob/v1.106.8/net/tsdial/tsdial.go#L645-L675). During C2 route withdrawal with a warm policy cache, `Server.Dial` reached `DIRECT-CANARY` **+1 TCP accept / +1 HTTP request**. The [netstack callback](https://github.com/tailscale/tailscale/blob/v1.106.8/tsnet/tsnet.go#L1002-L1012) variant measured **0/0** (report §3.2, `track2-A-final/peer-withdrawal.json` and B controls). These counters cover accepted connections and requests, with no packet capture. An unknown-domain test also observed a host resolver query through [dns_lookup.go:154–225](https://github.com/tailscale/tailscale/blob/v1.106.8/tsnet/dns_lookup.go#L154-L225). Resolve only against the current trusted peer index.
- **Alternatives Considered** — A shorter cache TTL, preflight allowlist around `UserDial` or retry through a host dialer still leaves a race. Accept the unstable adapter cost with five blocking CI layers.

| Layer | Required proof |
| --- | --- |
| 1. Version | Pin Go, upstream, build tags and dependency digests. Compile-check the adapter interface. |
| 2. Static boundary | AST, types and call checks cover aliases, wrappers, method values and platforms. Ban public/general dialers, HTTP proxies and host resolution in peer forwarding. Isolate Gate loopback, UDS and upstream control. |
| 3. Offline | Exercise nil callbacks, self, ambiguous names, mapped IPs, stale views, removal, concurrent revoke, late success, TTL reuse and window races under race detection. |
| 4. Isolated processes | Real Mihomo and plugin, two peers, positive controls, warm withdrawal, wrong pin/UDS and plugin loss. Require zero unintended TCP accepts, HTTP requests, DNS queries or alternate proxy hits. Count legitimate control/STUN/DERP separately. |
| 5. Upstream upgrade | Repeat authorized direct/DERP, removal, crash, port conflict, expiry, Relay Grants/revocation and native wake checks per version and platform before promotion. |

---

## R4. Unified commands and dynamic routing

- **Decision** — Use `hoopa ring`, `config/ring.yaml` v2 and authenticated loopback Bearer `/v2/ring/*`. Keep route and routing schemas v1. Reserve logical `ring` and internal `hoopa-ring-default`. Optional `hoopa.nvim` and other thin clients consume public contracts only. The [routing model](data-model.md#2-routeconfiguration-and-runtimesnapshot) governs three paths.
  - `rule-routed` with `ring: auto` prepends no-resolve Tailnet CIDRs, unconditional `DOMAIN-SUFFIX,ts.net` (per FR-007 so alternate Tailnet suffixes cannot escape to ordinary rules), and normalized `ring_domains` ahead of ordinary rules; the plugin strictly enforces the frozen current Tailnet's specific MagicDNS suffix (`expected_magic_dns_suffix`) and authorized Peer index at admission. Exact custom aliases such as `db.corp.internal → n-db` come from `outbound.aliases` and enter `policy_hash`. A suffix steers traffic without granting destinations.
  - Append `ring` once to eligible manual selectors. Use controller PUT and GET verification for `hoopa select <route> ring`. Preserve selection through outages. Dedicated `pinned` with `target: ring` has only the TCP bridge or REJECT.
- **Rationale** — Normal split traffic remains independent. The PoC observed PEER → FIXTURE → PEER with unchanged Mihomo PID and an uninterrupted companion stream (report §3.2). Persist a deterministic reject binding and separate static topology from authorization so stopped, missing or unready Ring can only reject protected matches.
- **Alternatives Considered** — Remove host `DIRECT` coexistence from both compiler paths and recovery. Broad `*.ts.net` admission trust (without enforcing the enrolled Tailnet's frozen suffix and authorized Peer index), automatic failover groups and native extra identities defeat isolation. Default `ring: off` omits automatic protection. Explicit local Ring targets still follow normal first-match ordering.

---

## R5. Capabilities and authorization

- **Decision** — Independently default `outbound`, `inbound` and `relay` to false. Preserve omitted/null, empty and non-empty `allowed_peers` as distinct policy outcomes. For Gates require bounded TTL, valid literal loopback target outside reserved ports and a [WhoIs](https://github.com/tailscale/tailscale/blob/v1.106.8/client/local/local.go#L353) match within every present global, preset and CLI layer of `source_filters[]`. Reject missing authorization or an explicitly empty layer. Use the [four-phase transaction](data-model.md#32-authorization-transaction) **Revoke → Prepare → Commit → Publish**. A higher generation preempts preparation or commit. Revoke by instance, capability or lease and explicitly rebind proven equivalent survivors.
- **Rationale** — In report §2.2, a natural one-minute Gate expiry blocked new accepts at about 84 ms and audit confirmed closure at about 101 ms, yet established inbound streams continued. The new requirement needs a cancellable registry and active closure of both ends, including pending dials. Require expired leases torn down within 2 s. The daemon alone publishes after verifying all receipts. Uncertain revocation closes the bridge to traffic and terminates the plugin.
- **Alternatives Considered** — Closing only the [tsnet listener](https://github.com/tailscale/tailscale/blob/v1.106.8/tsnet/tsnet.go#L1387-L1397) leaves accepted connections alive. Flattening sources into a union can widen access. Restarting the whole node for every change disrupts unrelated traffic. Restoring an old grant on commit failure can undo revocation.

---

## R6. Private Peer Relay

- **Decision** — Require explicit Relay, a dedicated UDP port, fresh `tailscale.com/cap/relay` evidence and verified suspend protection. Register `import _ "tailscale.com/feature/relayserver"`. Use masked `LocalClient.EditPrefs` for both `RelayServerPort` and `RelayServerStaticEndpoints`. Read back preferences and prove OS socket ownership. Persist only copies with Relay fields cleared. Under the identity lock reject legacy non-empty preferences or unknown profile encodings **before Start**.
- **Rationale** — [Official Relay registration](https://github.com/tailscale/tailscale/blob/v1.106.8/feature/relayserver/relayserver.go#L41), [session reporting](https://github.com/tailscale/tailscale/blob/v1.106.8/client/local/local.go#L1472-L1474) and [server counters](https://github.com/tailscale/tailscale/blob/v1.106.8/net/udprelay/status/status.go#L62) distinguish requested service, authorization, UDP binding and traffic. A configured port proves none of the other three. On revocation clear both masked fields. Confirm zero sessions and no listener via `debug-peer-relay-sessions`, independent readback of `RelayServerPort == nil`, and disappearance of the owned socket with OS-level port release. Missing evidence requires forced exit and continued denial.
- **Alternatives Considered** — Gate TCP, Exit Nodes and general subnet routing serve different purposes. Upstream UDP runs outside Hoopa's TCP checks. A post-wake poll or parent EOF cannot protect the first packet. Require all three confirmations before permitting sleep, otherwise refuse Relay with `relay_suspend_guard_unavailable`. Rebuild only under fresh authorization. Relay remains unverified until the [three-node test](#r12-verification-tiers).

---

## R7. Lifecycle and sleep safety

- **Decision** — Resolve **persistent lockdown > manual stop or session expiry > same-window idle suppression > bounded manual override > persistent schedule**. Intersect the result with current safety checks. Persist `suppressed_window_id` and its end before idle shutdown. Only continuous, complete business inactivity inside a scheduled window qualifies. Traffic, probes, watch and selector changes never cold-wake Ring.
  - Transmit `ttl_ms` and `not_after_unix_ms` for each limit. Take the earliest local relative or UTC deadline. Challenge every 5 s and expire liveness at 13 s (reserving the 2 s hard-exit watchdog so end-to-end teardown and exit complete within 15 s per FR-003), independently of business deadlines. EOF revokes immediately. Compare UTC and monotonic anchors with Linux `CLOCK_BOOTTIME` or Darwin `mach_continuous_time`. Use pre-sleep hooks and deny through wake or untrusted clock changes until fresh evaluation and a higher generation.
  - Explicit initialization alone may obtain [LocalClient](https://github.com/tailscale/tailscale/blob/v1.106.8/tsnet/tsnet.go#L486-L491), which can start the node. Bound `needs_login` and `auth_login` together to min(5 min, remaining request). Confirm and pin Tailnet StableID. For explicit logout first revoke business rights, then perform bounded `auth_logout` and exit even on unknown remote result. Both transitions prohibit business traffic and active diagnostics.
- **Rationale** — Relative time alone can pause through suspension. Wall time alone can move backwards. Persisting negative decisions separately prevents same-window restart or core rollback from regranting access. Each process may shrink privileges independently. Only the daemon can expand them.
- **Alternatives Considered** — Replaying sessions or Gates after a crash, an unlimited login wait and automatic restart on next request defeat explicit stops. A timer alone cannot guard a blocked write or upstream Relay UDP. Check every bounded write and enforce [scope-specific cleanup](data-model.md#33-revocation-and-deadlines).

---

## R8. Upstream build matrix

- **Decision** — Pin official `tailscale.com@v1.106.8` in the plugin alone and freeze this release matrix. Record effective tags and dependency digests in the catalog.

| Treatment | Features or exact build tags |
| --- | --- |
| Required | `relayserver`, `netstack`, `udptransport`, `nattraversal`, `ipnbus`, `health` |
| Diagnostic dependencies | `debug`, `connreject`, `doctor`, `cliconndiag`, DERP, STUN, event and native UDP paths |
| Omit services | `ts_omit_serve ts_omit_acme ts_omit_ssh ts_omit_webclient ts_omit_drive ts_omit_taildrop` |
| Omit routing | `ts_omit_useexitnode ts_omit_advertiseexitnode ts_omit_exitnodehealth ts_omit_useroutes ts_omit_advertiseroutes` |
| Omit logging and proxy features | `ts_omit_logtail ts_omit_netlog ts_omit_useproxy` |

- **Rationale** — Keep the official single-identity peer transport, private Relay and observations while excluding out-of-scope services. Verify actual subscriptions, dialing, both TCP directions, disabled log upload, diagnostic visibility, Relay debug and revocation under release tags. Re-run the matrix on tag or upstream changes.
- **Alternatives Considered** — The PoC's `ts_omit_logtail`-only embedded build still measured 31.692 MiB / 615 packages (report §5.1). It provides no measurement for this combined plugin build. Symbol searches alone cannot prove effective behavior. Upstream patches would break the official-code boundary.

---

## R9. Diagnostics and metering

- **Decision** — Seed [WatchIPNBus](https://github.com/tailscale/tailscale/blob/v1.106.8/client/local/local.go#L1516) with the exact [v1.106.8 mask](https://github.com/tailscale/tailscale/blob/v1.106.8/ipn/backend.go#L86-L212) below. Add only `ipn.NotifyWatchEngineUpdates` for active business or monitored views (`0x4D083`). Exclude obsolete [NotifyInitialNetMap](https://github.com/tailscale/tailscale/blob/v1.106.8/ipn/backend.go#L314), rate limiting and in-process-only options.

```go
const base = ipn.NotifyInitialState | ipn.NotifyInitialStatus |
    ipn.NotifyInitialHealthState | ipn.NotifyPeerChanges |
    ipn.NotifyPeerPatches | ipn.NotifyPeerWireGuardState // 0x4D082
```

- **Rationale** — Apply ordered deltas to a versioned snapshot. Resynchronize across gaps. Subscribe separately to [HomeDERPChanged](https://github.com/tailscale/tailscale/blob/v1.106.8/wgengine/magicsock/derp.go#L223) via `s.Sys().Bus`. Read [GetLastNetcheckReport and regional minima](https://github.com/tailscale/tailscale/blob/v1.106.8/wgengine/magicsock/magicsock.go#L4609-L4645) with time and coverage. A configured Relay, local Relay sessions, peer Home DERP (`PeerStatus.Relay`) and current peer transport answer different questions.
  - Classify `direct`, `peer_relay`, `derp`, `derp_likely`, `idle` and `unknown` from fresh evidence. For authorized [PingDisco](https://github.com/tailscale/tailscale/blob/v1.106.8/client/local/local.go#L1279) record the passive baseline, two warm-up samples and three stability samples. Report possible probe-induced changes. Apply the [permission matrix](data-model.md#64-diagnostic-permissions) before probes and [15 deterministic rules](data-model.md#65-root-cause-rules) before debounced notifications.
  - Widen SQLite incident/event scopes for Ring and peer observations. Preserve historical Gate records. Keep application, interface and Relay counters separate from Mihomo cumulative subscription totals.
- **Alternatives Considered** — All-peer polling can establish paths, perturb idle observations and violate disabled outbound policy. Inferring relay from Home DERP or ACL denial from timeouts generates false alerts. A CONNECT 200 alone also occurred for rejected targets (report §5.3). Require receiver evidence and route correlation for full-path success.

---

## R10. Native platform boundaries

- **Decision** — Target Linux amd64/arm64 and Darwin arm64/amd64 behind [platform handles](data-model.md#8-processidentity-and-platform-handles). Keep Linux openat2, pidfd, procfs and verified FD execution. On Darwin use FD-relative no-follow `openat` traversal with ancestor rechecks, `RenameatxNp(RENAME_EXCL)`, private APFS staging and synced directory publication. Retain XDG/home semantics, foreground `hoopa daemon run`, standard streams, cancellation and exact child exit status. Defer LaunchAgents and same-PID Mihomo reload.
  - Verify compressed and executable hashes for official `mihomo-darwin-arm64-v1.19.36.gz` and `mihomo-darwin-amd64-v1.19.36.gz`. Require exact thin Mach-O executable CPU/subtype via `debug/macho`. Recheck protected executable path and child image. Gate both `mihomo -t` and launch on native tests of a controlled read-only `-d` GeoData directory and `-f /dev/fd/4` (synced, reopened read-only, inode verified, writer closed, unlinked). A private short-lived read-only file in a `0700` directory requires separate substitution, cleanup and confidentiality evidence before use.
  - Use `kqueue(EVFILT_PROC, NOTE_EXIT)` and a zero-CGO libproc adapter for process identity and TCP/UDP ownership via `proc_pidinfo` and `proc_pidfdinfo`. Check `LOCAL_PEERCRED` and `LOCAL_PEERPID` for UDS. Refuse unproven credential delivery, adoption or signaling. For ordinary topology changes validate a controlled restart and verified rollback. Ring switches keep the same core.
- **Rationale** — The initial cross-build audit found missing `internal/store.Root` on both Darwin targets while isolated pure-Go SQLite/VFS compiled. Linux mechanisms cannot be assumed on Darwin. Native evidence must cover file races, API/WS peer identity, socket reuse, process cleanup, sleep and first-packet denial.
- **Alternatives Considered** — A PID or executable path alone can be reused. kqueue lacks pidfd's signaling guarantee. A stat-then-rename fallback races with replacement. Rosetta, cross-compilation and unverified path-based reload cannot establish native parity.

---

## R11. Legacy migration

- **Decision** — Require read-only `hoopa ring migrate --dry-run`, a verified cleanup receipt for identified legacy scopes and locked offline `hoopa ring migrate --apply`. A provably clean installation needs no receipt. Recheck at daemon startup, first live apply and every transition from stopped to enabled. Keep `legacy_exposure` visible separately from Ring status. See the [receipt and recovery rules](data-model.md#7-legacymigrationreceipt-and-telemetry).
- **Rationale** — A zero-lease list can hide orphaned Serve mappings. The transition release must stop new opens, audit exact owners and sockets, remove only owned mappings, recheck Serve and record evidence under lock before shutdown. Verify old process exit and unchanged state. Recheck shared host mappings live. Block present, pending and unverifiable exposure without a force bypass. Back up first, journal atomic replacements and commit a completion marker. Start v2 stopped, with fresh enrollment and no carried leases.
- **Alternatives Considered** — Deleting YAML, copying `tailscaled.state`, resetting shared host Serve or trusting a vanished PID cannot establish cleanup. Reject unsupported features explicitly. Prevent rollback, undo, cold recovery and adoption from restoring legacy `DIRECT` coexistence or native outbounds. Remove legacy runtime code only after migration, interruption recovery and platform gates pass. Keep historical read compatibility and document the breaking change in both languages.

---

## R12. Verification tiers

- **Decision** — Report four independent evidence tiers per commit, OS/arch, binary and configuration digest, command, isolation boundary, result and limitation. The following are acceptance requirements. This design review executed no product tests.

| Tier | Acceptance evidence | Evidence available from the reviewed work |
| --- | --- | --- |
| A. Offline | Both Go 1.27.4 modules, `GOWORK=off GOTOOLCHAIN=local GOPROXY=off` after preparation. Check gofmt, vet, tests, native race, release tags, dependency isolation, fixtures, clock/replay races, migration faults, alert rules and redaction. Label cross-builds compile-only. | Proposed two-module implementation unverified. |
| B. Local integration | Real daemon, official Mihomo and release-tagged plugin with isolated testcontrol/DERP/STUN. Exercise one identity, bidirectional TCP, all eight vectors, blocked credentials, EOF/frozen parent, Gate expiry, Relay cleanup, DNS/host/proxy canaries and sequence-continuous unrelated streams. Require stable core PID, epoch, config digest and reload count. | Linux embedded precursor only. The separate plugin, UDS and Relay remain unverified. |
| C. Native hosts | Independently verify Linux amd64 and arm64, Apple Silicon and Intel macOS. Record OS builds, actual CPU, install and signature status, permissions, exec/TTY, cancellation, listener ownership, LKG recovery, SQLite, sleep paths, pre-sleep receipts and wake traffic. | New platform matrix unverified. Refuse unsupported capabilities and withhold stable platform claims. |
| D. Opted-in live | Authorized real enrollment, expiry, MagicDNS, ACL/Tags, Gate, NAT, direct/DERP and reconnection. For three-node Peer Relay correlate A and B peer paths and challenge traffic with both sides bound and counters increasing on H while direct A–B is unavailable. Compare Relay off, revoke Grants, verify all three shutdown proofs and classify any DERP fallback. Record cleanup. | Real Tailnet, public network and real agent runs unverified. |

- **Rationale** — The two-node lab established feasibility and a concrete fallback counterexample. It cannot measure independent plugin costs, prove native suspend safety or demonstrate a third node's actual Relay service. Keep release artifacts in preview wherever required evidence is missing.
- **Alternatives Considered** — Combining fixture, cross-build, loopback and live results into one pass hides untested safety properties. A bound UDP port, two client reports without server traffic or a configuration-only check cannot establish end-to-end Relay use.
