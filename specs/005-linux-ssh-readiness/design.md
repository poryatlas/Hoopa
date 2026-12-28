# Linux SSH readiness and migration

The compatibility baseline is the v1 envelope, all four previous CLI/API contracts, private XDG or redirected workspaces, and stock upstream forwarding engines. There is no new default network fetch, service, login, migration or failover. Optional changes are scoped to one user. Publish, observe, change the next executable, and restore a verified runtime are separate operations.

| Pack | Boundary and invariant | Acceptance evidence required |
| --- | --- | --- |
| 5 | Resolve explicit executable paths before private selections and PATH. Verify official archives before bounded extraction. Select a whole version atomically. | Linux amd64 and arm64 catalog, wrong hash/arch, interrupted and concurrent writers, offline import, distinct CLI/service PATH, preserve selected and running versions. External and Gate-only scenarios omit Mihomo. |
| 6 | Keep publication and ingress fields stable. Project readiness from the committed graph, current listener ownership and provider observations. No implied remote reachability. | Pinned userspace missing executables, login pending, mixed members and unrelated routes, stale and offline evidence, strict exit and unchanged successful publication. |
| 7 | Require explicit choices for shell, downloads and user units. Preserve existing declarations and refuse unrelated files. | Empty workspace, repeated and concurrent setup, dry runs, rejected YAML, shell content, unavailable user manager, separate SSH logout and linger checks. |
| 8 | Keep automatic LKG settlement independent from bounded successful history. Restore runtime only under normal activation checks. Cold recovery is opt-in. | Two successful ports, compare and undo by previous or ID, damaged snapshots, breakers, busy ports, explicit stop and crash simulation. |
| 9 | Persist Gate cleanup debt until settled. Surface delivery health independently of proxy health. Recover telemetry only under exclusive ownership. | Expired or interrupted mappings, cleanup retries, invalid notify config, deduplicated replay, corrupt live versus snapshot data, backup and gap, preserve breaker restrictions. |
| 10 | Keep installation, migration and failure procedures executable and bilingual. | Offline race suite and static builds, isolated official core tests, package checksums, documentation links, separate live acceptance checklist before release. |

## Evidence rules

An observed listener proves local ingress only. A locally ready route still needs a user-authorized destination test to establish real egress. A configured pool has no listening port. Runtime history excludes Gate leases and cannot revert identities or clear usage restrictions. A background Serve mapping can outlive the scheduler during a crash. No claim of a hard deadline or real Tailnet access follows from a fixture.

For migration, retain the old installation and leave its ports untouched. At each stage preserve a usable recovery path before retiring the previous one. Live subscriptions, Tailnet authentication, notification recipients and host service changes require their own authorized environment.
