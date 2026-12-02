// Package meter implements Hoopa v0.2's daemon-exclusive pure-Go SQLite
// telemetry store (<state>/telemetry.db), stepped Online Backup immutable
// snapshot publisher (<state>/telemetry-ro.db), zero-write direct verified-FD
// offline reader, directional cumulative byte reconciler, gap/segment tracker,
// bounded retention & cardinality pruner, and dual-source quota engine.
//
// Selected Go 1.24-compatible SQLite dependency pin (verified in T001; landed
// and vendored in T007):
//   - modernc.org/sqlite v1.46.1 (go 1.24.0; supports (*sqlite.Conn).NewBackup,
//     (*sqlite.Backup).Step(64), (*sqlite.Backup).Commit, modernc.org/sqlite/vfs.New
//     for direct read-only FD-backed VFS queries, and (*sqlite.Conn).Deserialize).
package meter
