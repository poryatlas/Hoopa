# Linux SSH release notes · Unreleased

English · [简体中文](RELEASE-NOTES.zh-CN.md) · [Migration](LINUX-SSH.md) · [Recovery](RECOVERY.md)

These changes are on the v0.3 roadmap. The short CLI version remains `0.2.2`. Use `hoopa version --verbose` to compare builds. The configuration schema, compiler and authenticated Control API retain their v1 identifiers.

## Changes for operators

- On Linux amd64 and arm64, inspect CLI and daemon binaries separately. Optionally install verified official Mihomo or a paired Tailscale release into the workspace. Local archives and managed version selection work offline. Existing executable paths keep priority.
- Preview first use with `hoopa setup --interactive --dry-run`. Choose downloads, shell integration and the systemd user unit separately. Use `config set` for supported scalar settings. Unit installation leaves startup, enablement and linger unchanged.
- Check per-route prerequisites after publication. A listener can be available while userspace outbound still requires login. Mixed groups may be partially usable. `tailscale login`, `status`, `logout` and `logs` mirror the Gate commands.
- Compare verified runtime versions with `rollback list` and `rollback diff previous`. Use `rollback previous` or `rollback --to ID` to restore a retained version. The next apply still reads disk declarations.
- Audit Serve mappings and retry overdue removal. Check delivery health in status and doctor. Preview eligible incident replay with `notify replay --dry-run`. Distinguish live telemetry damage from a broken read-only copy and review `telemetry restore --dry-run` with the daemon stopped.

## Upgrade and compatibility

1. Keep the previous binary, private configuration, state and a working SSH session. Review open Gates and plan independent revocation before downtime. Background Serve can outlast the TTL during an outage.
2. Compare `deps check --json` in the intended workspace. Managed selection affects the next launch. An existing process may still use its old version. Use `apply --dry-run` and review the complete change set.
3. Existing scripts retain the default publication semantics. With `--require-ready`, a committed apply can print `ok=true` and exit 6. Inspect status before retrying. Local readiness cannot prove remote access. Existing doctor findings and execution errors retain their own codes.
4. Historical undo is available only for prior verified publications retained by this build. Bare `rollback` still repairs the last known good version. Cold restoration is opt-in with `config set core.startup restore`. A deliberate core stop suppresses it.
5. Before returning to an older daemon, use the new CLI to run `hoopa config set core.startup manual`, which removes the optional key. Provide older builds with explicit executable paths or PATH. Older writers may drop the history index. Preserve backups and use a separate trial workspace when testing a downgrade.

## Acceptance still required before release

Use the [acceptance checklist](LINUX-SSH.md) on authorized hosts. Check native arm64 execution, the real user manager and SSH logout, reboot, production-like subscriptions, client traffic, Tailnet policy and expiry from another device, and notification delivery to a test recipient. Local fixtures, cross-compilation and official binaries on isolated loopback do not establish those results. No tag or release is implied.
