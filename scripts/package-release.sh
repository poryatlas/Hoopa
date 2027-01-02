#!/usr/bin/env bash
# Four-target v1.0 release packager for Hoopa (linux/amd64, linux/arm64,
# darwin/arm64, darwin/amd64). Builds the optional hoopa-ring companion module
# FIRST under locked release omit tags (excluding test-only lab helpers),
# injects verified archive + executable SHA-256 digests into the main hoopa
# catalog via -ldflags, verifies zero tailscale.com deps in hoopa, and writes
# deterministic tar.gz archives plus a verified SHA256SUMS manifest.
set -euo pipefail
umask 022
export LC_ALL=C
export GOTOOLCHAIN=local GOENV=off GOPROXY=off GOSUMDB=off GOWORK=off GOFLAGS='' CGO_ENABLED=0
export GOAMD64=v1 GOARM64=v8.0

working_tree=0
if [[ "${1:-}" == "--working-tree" ]]; then
    working_tree=1
    shift
fi

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"

GO_BIN="${GO:-go}"
go_ver=$("$GO_BIN" version)
case "$go_ver" in
    *" go1.27.4 "*) ;;
    *)
        echo "ERROR: expected go1.27.4, got: $go_ver" >&2
        exit 1
        ;;
esac

if [[ -n $(find . -name .git -prune -o \( -name go.work -o -name go.work.sum \) -print) ]]; then
    echo "ERROR: forbidden Go workspace file in repository" >&2
    exit 1
fi
if grep -Eq 'tailscale\.com|plugins/hoopa-ring' go.mod vendor/modules.txt; then
    echo "ERROR: forbidden tailscale.com or plugin reference in root go.mod/vendor" >&2
    exit 1
fi

RING_GOMODCACHE="${RING_GOMODCACHE:-$("$GO_BIN" env GOMODCACHE)}"
if [[ -z "$RING_GOMODCACHE" || ! -d "$RING_GOMODCACHE" ]]; then
    echo "ERROR: set RING_GOMODCACHE to an existing pre-warmed plugin module cache directory" >&2
    exit 1
fi
case "$RING_GOMODCACHE" in
    /*) ;;
    *)
        echo "ERROR: RING_GOMODCACHE must be an absolute path: $RING_GOMODCACHE" >&2
        exit 1
        ;;
esac

revision=$(git rev-parse HEAD)
revision_kind=commit
epoch=$(git log -1 --format=%ct "$revision")
out=$(python3 -c 'import os,sys; print(os.path.abspath(sys.argv[1]))' "${1:-dist}")
tag=${2:-}
host_os=$("$GO_BIN" env GOHOSTOS)
host_arch=$("$GO_BIN" env GOHOSTARCH)

if [[ "$host_os" == darwin ]]; then
    cores=$(sysctl -n hw.ncpu 2>/dev/null) || cores=2
else
    cores=$(nproc 2>/dev/null) || cores=2
fi
if [[ "$cores" == 0 ]]; then
    cores=1
elif [[ ! "$cores" =~ ^[1-9][0-9]*$ ]]; then
    cores=2
fi
default_parallel=$((cores < 4 ? cores : 4))
BUILD_PARALLEL=${HOOPA_BUILD_PARALLEL:-$default_parallel}
if [[ ! "$BUILD_PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
    echo "ERROR: HOOPA_BUILD_PARALLEL must be a positive integer" >&2
    exit 1
fi
# There are only four build targets.
if [[ "$BUILD_PARALLEL" != [1-4] ]]; then
    BUILD_PARALLEL=4
fi

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

check_sha256sums() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum --check --strict SHA256SUMS
    else
        shasum -a 256 -c SHA256SUMS
    fi
}

tar_deterministic() {
    local stage_dir=$1
    local out_tar=$2
    shift 2
    if tar --version 2>/dev/null | grep -qi 'GNU tar'; then
        tar -C "$stage_dir" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
            -cf - "$@" | gzip -n > "$out_tar"
    else
        # BSD tar lacks --mtime, so set the archive timestamps on the staged entries.
        python3 - "$stage_dir" "$epoch" <<'PY'
import os
import sys

timestamps = (int(sys.argv[2]),) * 2
for directory, _, filenames in os.walk(sys.argv[1], topdown=False):
    for filename in filenames:
        os.utime(os.path.join(directory, filename), timestamps)
    os.utime(directory, timestamps)
PY
        COPYFILE_DISABLE=1 tar --uid 0 --gid 0 --numeric-owner -C "$stage_dir" -cf - "$@" | gzip -n > "$out_tar"
    fi
}

tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src" "$tmp/output"

if [[ "$working_tree" -eq 1 ]]; then
    tar --exclude='./.git' --exclude='./dist' --exclude='./tmp' --exclude='./bin' \
        -cf - LICENSE go.mod go.sum cmd internal vendor plugins/hoopa-ring scripts/package-ring.py | tar -xC "$tmp/src"
else
    git archive "$revision" LICENSE go.mod go.sum cmd internal vendor plugins/hoopa-ring scripts/package-ring.py | tar -xC "$tmp/src"
fi

# Never ship test-only lab helper in release source staging.
rm -rf "$tmp/src/plugins/hoopa-ring/cmd/hoopa-ring-lab-control"

# A working-tree preview must not identify either program as a release
# built from HEAD. Hash exactly the staged build inputs in a disposable
# index and object store, without writing to the contributor's repository.
if [[ "$working_tree" -eq 1 ]]; then
    if [[ -n "$tag" ]]; then
        echo "ERROR: a working-tree preview cannot carry a release tag" >&2
        exit 1
    fi
    revision_kind=source_tree
    repo=$(git rev-parse --absolute-git-dir)
    mkdir "$tmp/objects"
    revision=$(
        cd "$tmp/src"
        export GIT_DIR="$repo" GIT_WORK_TREE="$tmp/src"
        export GIT_INDEX_FILE="$tmp/preview.index" GIT_OBJECT_DIRECTORY="$tmp/objects"
        git add --force -- .
        git write-tree
    )
    echo "Working-tree preview source tree: $revision"
fi

cd "$tmp/src"

# Read compatibility metadata from the same snapshot as both build inputs.
RING_RELEASE_TAGS=$(python3 scripts/package-ring.py --tags)
version=$(sed -n 's/^[[:space:]]*const Version = "\([^"]*\)"/\1/p' internal/buildinfo/version.go)
if [[ -z "$version" ]]; then
    echo "ERROR: could not read buildinfo.Version" >&2
    exit 1
fi
if [[ -n "$tag" && "$tag" != "v$version" ]]; then
    echo "ERROR: Tag $tag does not match CLI version v$version." >&2
    exit 1
fi

go_license=$("$GO_BIN" env GOROOT)/LICENSE
if [[ ! -f "$go_license" ]]; then
    go_license=$tmp/src/vendor/modernc.org/memory/LICENSE-GO
fi

# Verify plugin module lockfile offline before building.
(
    cd "$tmp/src/plugins/hoopa-ring"
    GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" mod verify
)

targets=(linux/amd64 linux/arm64 darwin/arm64 darwin/amd64)

run_build_stage() {
    local worker=$1
    local target first pid status=0
    local pids
    for ((first=0; first<${#targets[@]}; first+=BUILD_PARALLEL)); do
        pids=()
        for target in "${targets[@]:first:BUILD_PARALLEL}"; do
            "$worker" "$target" >"$tmp/$worker-${target//\//-}.log" 2>&1 &
            pids+=("$!")
        done
        for pid in "${pids[@]}"; do
            wait "$pid" || status=$?
        done
    done
    for target in "${targets[@]}"; do
        cat "$tmp/$worker-${target//\//-}.log"
    done
    if ((status != 0)); then
        echo "ERROR: release build stage $worker failed" >&2
    fi
    return "$status"
}

# Stage 1: Build and package all four hoopa-ring companion binaries FIRST.
build_ring() {
    local target=$1
    local os="${target%/*}" arch="${target#*/}"
    local stage="$tmp/ring-$os-$arch"
    local metadata bin_info exec_sha archive arch_sha
    echo "==> Packaging hoopa-ring for $target"
    mkdir -p "$stage/licenses"
    cp "$tmp/src/LICENSE" "$stage/"
    cp "$go_license" "$stage/licenses/Go-LICENSE"

    (
        cd "$tmp/src/plugins/hoopa-ring"
        GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$RING_GOMODCACHE" \
            "$GO_BIN" build -mod=readonly -trimpath -buildvcs=false \
            -tags "$RING_RELEASE_TAGS" \
            -ldflags="-s -w -X main.Version=$version -X main.Revision=$revision -X main.BuildTags=$RING_RELEASE_TAGS" \
            -o "$stage/hoopa-ring" ./cmd/hoopa-ring
    )

    metadata=$("$GO_BIN" version -m "$stage/hoopa-ring")
    if ! grep -Eq "^[[:space:]]*build[[:space:]]+-tags=$RING_RELEASE_TAGS$" <<<"$metadata" || ! grep -Eq 'tailscale\.com[[:space:]]+v1\.106\.8' <<<"$metadata"; then
        echo "ERROR: hoopa-ring ($target) missing tailscale.com v1.106.8 metadata" >&2
        exit 1
    fi
    if grep -q 'hoopa-ring-lab-control' <<<"$metadata"; then
        echo "ERROR: hoopa-ring ($target) unexpectedly references lab helper" >&2
        exit 1
    fi
    if command -v file >/dev/null 2>&1; then
        bin_info=$(file -b "$stage/hoopa-ring")
        case "$target" in
            linux/amd64)  echo "$bin_info" | grep -F 'x86-64' | grep -q 'statically linked' ;;
            linux/arm64)  echo "$bin_info" | grep -F 'ARM aarch64' | grep -q 'statically linked' ;;
            darwin/arm64) echo "$bin_info" | grep -q 'Mach-O 64-bit arm64' ;;
            darwin/amd64) echo "$bin_info" | grep -q 'Mach-O 64-bit x86_64' ;;
        esac
    fi

    if [[ "$os" == "$host_os" && "$arch" == "$host_arch" ]]; then
        python3 scripts/package-ring.py "$stage/hoopa-ring" "$target" "$revision"
        "$stage/hoopa-ring" --version
    fi

    exec_sha=$(sha256_file "$stage/hoopa-ring")
    chmod 0755 "$stage/hoopa-ring"
    archive="$tmp/output/hoopa-ring-$os-$arch.tar.gz"
    # internal/deps/install.go requires a single-entry archive containing only
    # the regular executable `hoopa-ring` (uid=0, gid=0, mode 0500..0755).
    tar_deterministic "$stage" "$archive" hoopa-ring
    arch_sha=$(sha256_file "$archive")

    printf '%s:%s\n' "$arch_sha" "$exec_sha" >"$stage/pin"
}

run_build_stage build_ring
for target in "${targets[@]}"; do
    pin=$(cat "$tmp/ring-${target//\//-}/pin")
    case "$target" in
        linux/amd64)  ring_pin_linux_amd64=$pin ;;
        linux/arm64)  ring_pin_linux_arm64=$pin ;;
        darwin/arm64) ring_pin_darwin_arm64=$pin ;;
        darwin/amd64) ring_pin_darwin_amd64=$pin ;;
    esac
done

# Stage 2: Build and package all four main hoopa binaries with verified
# hoopa-ring digest pins injected via -ldflags.
hoopa_ldflags="-s -w"
hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/buildinfo.Revision=$revision"
hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.ringLinuxAMD64=$ring_pin_linux_amd64"
hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.ringLinuxARM64=$ring_pin_linux_arm64"
hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.ringDarwinARM64=$ring_pin_darwin_arm64"
hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.ringDarwinAMD64=$ring_pin_darwin_amd64"

if [[ -n "${DARWIN_MIHOMO_ARM64_ARCHIVE_SHA256:-}" && -n "${DARWIN_MIHOMO_ARM64_EXEC_SHA256:-}" ]]; then
    hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.DarwinArm64ArchiveSHA256=$DARWIN_MIHOMO_ARM64_ARCHIVE_SHA256"
    hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.DarwinArm64ExecutableSHA256=$DARWIN_MIHOMO_ARM64_EXEC_SHA256"
fi
if [[ -n "${DARWIN_MIHOMO_AMD64_ARCHIVE_SHA256:-}" && -n "${DARWIN_MIHOMO_AMD64_EXEC_SHA256:-}" ]]; then
    hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.DarwinAmd64ArchiveSHA256=$DARWIN_MIHOMO_AMD64_ARCHIVE_SHA256"
    hoopa_ldflags+=" -X github.com/poryatlas/hoopa/internal/deps/binselect.DarwinAmd64ExecutableSHA256=$DARWIN_MIHOMO_AMD64_EXEC_SHA256"
fi

build_hoopa() {
    local target=$1
    local os="${target%/*}" arch="${target#*/}"
    local stage="$tmp/hoopa-$os-$arch"
    local empty_cache="$tmp/empty-modcache/$target"
    local metadata bin_info archive
    echo "==> Packaging hoopa for $target"
    mkdir -p "$stage/licenses" "$empty_cache"
    cp "$tmp/src/LICENSE" "$stage/"
    find "$tmp/src/vendor" -type f \( -name 'LICENSE*' -o -name 'NOTICE*' -o -name PATENTS \) \
        -exec sh -c '
            src_root=$1; dst_root=$2; shift 2
            for f in "$@"; do
                rel=${f#"$src_root/"}
                mkdir -p "$dst_root/$(dirname "$rel")"
                cp "$f" "$dst_root/$rel"
            done
        ' _ "$tmp/src" "$stage/licenses" {} +
    cp "$go_license" "$stage/licenses/Go-LICENSE"

    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$empty_cache" \
        "$GO_BIN" build -mod=vendor -trimpath -buildvcs=false \
        -ldflags="$hoopa_ldflags" \
        -o "$stage/hoopa" ./cmd/hoopa

    metadata=$("$GO_BIN" version -m "$stage/hoopa")
    if grep -Eq 'tailscale\.com|plugins/hoopa-ring' <<<"$metadata"; then
        echo "ERROR: hoopa ($target) unexpectedly linked tailscale.com or plugins/hoopa-ring" >&2
        exit 1
    fi
    if command -v file >/dev/null 2>&1; then
        bin_info=$(file -b "$stage/hoopa")
        case "$target" in
            linux/amd64)  echo "$bin_info" | grep -F 'x86-64' | grep -q 'statically linked' ;;
            linux/arm64)  echo "$bin_info" | grep -F 'ARM aarch64' | grep -q 'statically linked' ;;
            darwin/arm64) echo "$bin_info" | grep -q 'Mach-O 64-bit arm64' ;;
            darwin/amd64) echo "$bin_info" | grep -q 'Mach-O 64-bit x86_64' ;;
        esac
    fi

    printf 'component=hoopa\nversion=%s\n%s=%s\ntoolchain=%s\nplatform=%s/%s\n' \
        "$version" "$revision_kind" "$revision" "$("$GO_BIN" env GOVERSION)" "$os" "$arch" > "$stage/BUILD-INFO"
    archive="$tmp/output/hoopa-$os-$arch.tar.gz"
    tar_deterministic "$stage" "$archive" hoopa BUILD-INFO LICENSE licenses
}

run_build_stage build_hoopa

# Stage 3: Verify the final manifest and exercise the host binaries.

(
    cd "$tmp/output"
    : > SHA256SUMS
    for f in \
        hoopa-linux-amd64.tar.gz \
        hoopa-linux-arm64.tar.gz \
        hoopa-darwin-arm64.tar.gz \
        hoopa-darwin-amd64.tar.gz \
        hoopa-ring-linux-amd64.tar.gz \
        hoopa-ring-linux-arm64.tar.gz \
        hoopa-ring-darwin-arm64.tar.gz \
        hoopa-ring-darwin-amd64.tar.gz; do
        printf '%s  %s\n' "$(sha256_file "$f")" "$f" >> SHA256SUMS
    done
    check_sha256sums
)

stage="$tmp/hoopa-$host_os-$host_arch"
if [[ -d "$stage" ]]; then
    "$stage/hoopa" --version --json | python3 -c '
import json, sys
want_v = sys.argv[1]
d = json.load(sys.stdin)["data"]
if d["version"] != want_v: raise SystemExit("CLI version mismatch")
' "$version"
    "$stage/hoopa" --version

    # Verify end-to-end checksum-pinned local archive install of the matching hoopa-ring release.
    verify_home="$tmp/verify-home"
    mkdir -p -m 0700 "$verify_home" "$verify_home/runtime"
    XDG_RUNTIME_DIR="$verify_home/runtime" "$stage/hoopa" --home "$verify_home" deps install hoopa-ring \
        --file "$tmp/output/hoopa-ring-$host_os-$host_arch.tar.gz" --json
    XDG_RUNTIME_DIR="$verify_home/runtime" "$stage/hoopa" --home "$verify_home" deps check hoopa-ring --offline --strict --json
fi

mkdir -p "$out"
cp "$tmp/output/"* "$out/"
echo "Release packaging complete: 8 archives + SHA256SUMS written to $out (host verified: $host_os/$host_arch)."
