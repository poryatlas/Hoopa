# Linux dependency contract

Hoopa runs official, unmodified executables. Dependency management is optional,
local to one Hoopa workspace, and separate from the Hoopa distribution. There is
no package download on startup, completion, inspection, apply or login.

## CLI and local Control API

```text
hoopa deps check [--scenario auto|external|managed|gate|outbound|host] [--offline] [--strict]
hoopa deps list
hoopa deps install <mihomo|tailscale> [--release V] [--file ARCHIVE] [--no-select] [--dry-run]
hoopa deps update  <mihomo|tailscale> [--release V] [--file ARCHIVE] [--no-select] [--dry-run]
hoopa deps use <mihomo|tailscale> --release <V|path> [--dry-run]
hoopa deps rollback <mihomo|tailscale> [--dry-run]
hoopa deps prune <mihomo|tailscale> [--release V] [--dry-run]
```

Global `--home` and `--json` work on each command. The authenticated read-only
`GET /v1/deps/check?scenario=auto` returns the daemon's report in the v1 envelope.
The only accepted query key is a single optional `scenario`. Unknown, repeated
or invalid parameters return `invalid_request`. There is no remote installer.

| Scenario | Required executable files |
| --- | --- |
| `external` | None |
| `managed` | Mihomo |
| `gate` | Userspace Tailscale pair |
| `outbound` | Mihomo and userspace Tailscale pair |
| `host` | Tailscale CLI only. The system daemon is operator-managed. |
| `auto` (default) | Union of non-external declared routes (Mihomo) and configured Tailscale mode (userspace pair or host CLI) |

`check` uses no external network. It compares the CLI's environment with the
local daemon when available. `--offline` skips the API. JSON data contains
`cli`, nullable `daemon`, `daemon_state` (`online`, `offline`, `skipped`, `unknown`)
and `ready`. Each report contains `scenario`, `arch`, `ready` and `binaries`.
Each binary reports a name, requirement flag, source (`configured`, `managed`,
`path`), inspection status and runtime state. Where known, it includes
`path_id` (a truncated path hash for comparison), mode, architecture, numeric
version, `pinned`, `running_version` and `running_matches` (same executable inode).
No filename, child output or environment values are returned.

Checks inspect files without running programs found on PATH. A pinned file hash
identifies an exact upstream executable. Unpinned Go builds can report a numeric
module version when the program matches. Unsupported builds may report
`version_unknown`. A mismatched required pair reports `version_mismatch`.
Running versions require a verified Hoopa process identity. The Tailscale CLI
runs on demand. These checks do not prove authentication, socket ownership,
reachability, user-manager availability or route readiness. Use
`hoopa core geodata check` for rule data.

`--strict` returns 3 after printing the successful inspection envelope when
required binaries fail checks on either inspected side or the live daemon
report is unknown. An absent daemon or `--offline` leaves the CLI as the sole
source. Without `--strict`, a completed inspection exits 0 regardless of readiness.
Malformed CLI options exit 2. Validation failures exit 3.

## Pins and installation

| Tool | Preferred | Also supported | Upstream digest source |
| --- | --- | --- | --- |
| Mihomo | 1.19.36 | 1.19.35 | GitHub release asset `digest` for [v1.19.36](https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.36) and [v1.19.35](https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.35) |
| Tailscale | 1.106.6 | 1.104.7 | [Official stable packages](https://pkgs.tailscale.com/stable/) and each archive's adjacent `.tgz.sha256` file |

The [compiled catalog](../../../internal/deps/binselect/catalog.go) pins Linux
amd64 and arm64 separately. Use the exact `mihomo-linux-ARCH-vV.gz` or
`tailscale_V_ARCH.tgz` asset. Release arguments omit the leading `v`. Maintainers
must check the upstream SHA-256 of each archive before recording the hashes of
the extracted binaries. Pins provide content integrity, without independent
signature or build provenance verification.

`list` reports catalog releases as `available`, `installed` or `invalid`, with
selection and previous-selection flags. `install` and `update` converge on the
preferred pin unless a release is requested. They reuse verified installations.
Only an explicit install, update or setup with `--install-deps` can download.
Downloads use direct HTTPS with restricted redirects and no proxy inheritance.
Use `--file` for a regular local archive, subject to the same pins.
`--dry-run` neither downloads nor writes. It checks a supplied archive's digest
and reports the planned source, target, selection and digest where applicable.
It cannot guarantee disk space, execution permission or snapshot compatibility.

Under `state/deps/TOOL/`, a nonblocking writer lock serializes mutations.
Archives are limited to 80 MiB. Only the expected regular binaries are extracted
(up to 128 MiB each, at most 32 tar entries inspected). The Tailscale CLI and
daemon come from one archive. A private stage with 0700 executables and a 0600
installation receipt is synced and renamed without replacing existing versions.
A hard crash may leave an unselected stage or complete version. No stage is
resolved as an installed version.

## Selection, rollback and cleanup

An explicit path or custom command name takes precedence over the workspace
selection. Default tool names resolve through that selection, then PATH when
there is no selection. A broken selection never silently falls through. Both fields must be present exactly once as strings. Only an explicit empty string selects PATH in an existing record. Each Tailscale check or launch resolves the managed pair from a single read.
`--no-select` stops after installation. Selecting another managed Mihomo checks
the active snapshot, if present, with that binary and the existing validator.
The normal publication checks still apply to future changes.

`selected.json` stores the current and previous choice in one atomic update.
`use --release path` restores PATH resolution. `rollback` exchanges the two
choices, including PATH before the first install. Selection changes do not
rewrite configuration, restart processes, change Tailnet identities or undo
route publication. Recheck `deps check` after an explicit restart.

Actual pruning requires the workspace daemon lock. It retains the selected
release, configuration and runtime references, active executables, and the
previous selection unless explicitly targeted by `--release`. Only catalog
directories with a matching receipt and exact verified contents are eligible.
Pruning never removes system binaries, credentials, configuration, GeoData,
leases, accounting or process state. Hoopa never requests sudo or changes
system services.
