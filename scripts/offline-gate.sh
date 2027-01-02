#!/usr/bin/env bash
set -euo pipefail

# Authoritative Tier 1 offline gate for dual-module Hoopa (v1.0 / Feature 007).
# Enforces Go 1.27.4, GOWORK=off, zero Tailscale deps in root module, release
# omit tags on hoopa-ring, OS-aware Tier 1 evidence checks, and 4-target builds.

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
tier1_json_out=${HOOPA_TIER1_JSON_OUT:-}
if [[ -n "$tier1_json_out" && "$tier1_json_out" != /* ]]; then
  tier1_json_out="$PWD/$tier1_json_out"
fi
cd "$ROOT_DIR"

export GOWORK=off
export GOTOOLCHAIN=local
export GOPROXY=off
export GOSUMDB=off
GO_BIN="${GO:-go}"
HOST_OS=$("$GO_BIN" env GOHOSTOS)
HOST_ARCH=$("$GO_BIN" env GOHOSTARCH)
RING_RELEASE_TAGS=$(python3 "$ROOT_DIR/scripts/package-ring.py" --tags)

if [[ -n $(find . -name .git -prune -o \( -name go.work -o -name go.work.sum \) -print) ]]; then
  echo "ERROR: forbidden Go workspace file in repository" >&2
  exit 1
fi

go_ver=$("$GO_BIN" version)
case "$go_ver" in
  *" go1.27.4 "*) ;;
  *)
    echo "ERROR: expected go1.27.4, got: $go_ver" >&2
    exit 1
    ;;
esac

grep -Eq '^go 1\.27\.4$' go.mod || { echo "ERROR: root go.mod must pin go 1.27.4" >&2; exit 1; }
grep -Eq '^go 1\.27\.4$' plugins/hoopa-ring/go.mod || { echo "ERROR: plugins/hoopa-ring/go.mod must pin go 1.27.4" >&2; exit 1; }
grep -Eq 'tailscale\.com v1\.106\.8' plugins/hoopa-ring/go.mod || { echo "ERROR: plugins/hoopa-ring/go.mod must pin tailscale.com v1.106.8" >&2; exit 1; }

: "${RING_GOMODCACHE:?set RING_GOMODCACHE to an absolute pre-warmed plugin module cache directory}"
case "$RING_GOMODCACHE" in
  /*) ;;
  *)
    echo "ERROR: RING_GOMODCACHE must be an absolute path: $RING_GOMODCACHE" >&2
    exit 1
    ;;
esac

if [[ "$HOST_OS" == darwin ]]; then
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
TEST_PARALLEL=${HOOPA_TEST_PARALLEL:-$default_parallel}
BUILD_PARALLEL=${HOOPA_BUILD_PARALLEL:-$default_parallel}
if [[ ! "$TEST_PARALLEL" =~ ^[1-9][0-9]*$ || ! "$BUILD_PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: HOOPA_TEST_PARALLEL and HOOPA_BUILD_PARALLEL must be positive integers" >&2
  exit 1
fi
# There are only four build targets.
if [[ "$BUILD_PARALLEL" != [1-4] ]]; then
  BUILD_PARALLEL=4
fi

echo "==> Checking git diff hygiene"
git diff --check

echo "==> Checking gofmt across both modules"
fmt_root=$(gofmt -l cmd internal)
if [ -n "$fmt_root" ]; then
  echo "ERROR: unformatted Go files in root module:" >&2
  echo "$fmt_root" >&2
  exit 1
fi
if [ -d plugins/hoopa-ring/cmd ] || [ -d plugins/hoopa-ring/internal ]; then
  fmt_plugin=$(cd plugins/hoopa-ring && gofmt -l cmd internal 2>/dev/null || true)
  if [ -n "$fmt_plugin" ]; then
    echo "ERROR: unformatted Go files in plugins/hoopa-ring:" >&2
    echo "$fmt_plugin" >&2
    exit 1
  fi
fi

echo "==> Checking root dependency isolation & vet"
if grep -Eq 'tailscale\.com|plugins/hoopa-ring' go.mod vendor/modules.txt; then
  echo "ERROR: forbidden tailscale.com or plugin reference in root go.mod/vendor" >&2
  exit 1
fi
imports=$("$GO_BIN" list -mod=vendor -deps -test ./...)
if grep -Eq '^(tailscale\.com|github\.com/poryatlas/hoopa/plugins/hoopa-ring)(/|$)' <<<"$imports"; then
  echo "ERROR: root tests or packages import the companion module or Tailscale" >&2
  exit 1
fi
"$GO_BIN" vet -mod=vendor ./...

echo "==> Running root Tier 1 (-race, --os $HOST_OS)"
if [ "$HOST_OS" = "darwin" ]; then
  # Use a short canonical directory under /private/tmp so macOS /var -> /private/var
  # never triggers O_NOFOLLOW ELOOP AND Unix socket paths stay well below Darwin's
  # 104-byte sun_path limit.
  WORK_DIR=$(umask 077 && mktemp -d /private/tmp/h.XXXXXX)
  trap 'rm -rf "$WORK_DIR"' EXIT
  mkdir -p "$WORK_DIR/t"
  chmod 0700 "$WORK_DIR/t"
  export TMPDIR="$WORK_DIR/t"
else
  WORK_DIR=$(umask 077 && mktemp -d)
  trap 'rm -rf "$WORK_DIR"' EXIT
fi

tier2_pattern=$(python3 scripts/check-test-evidence.py --tier2-pattern --os "$HOST_OS")
rc=0
"$GO_BIN" test -mod=vendor -p="$TEST_PARALLEL" -count=1 -race -timeout=20m -json ./... -skip "$tier2_pattern" >"$WORK_DIR/tier1-$HOST_OS.json" || rc=$?
python3 scripts/check-test-evidence.py --mode tier1 --os "$HOST_OS" --rc "$rc" "$WORK_DIR/tier1-$HOST_OS.json"

if [[ -n "$tier1_json_out" ]]; then
  (
    parent=$(dirname "$tier1_json_out")
    mkdir -p "$parent"
    if [[ -d "$tier1_json_out" ]]; then
      echo "ERROR: HOOPA_TIER1_JSON_OUT must name a file" >&2
      exit 1
    fi
    json_tmp=$(mktemp "$parent/.hoopa-tier1.XXXXXX")
    trap 'rm -f "$json_tmp"' EXIT
    cp "$WORK_DIR/tier1-$HOST_OS.json" "$json_tmp"
    mv -f "$json_tmp" "$tier1_json_out"
  )
fi

echo "==> Verifying plugin module offline"
(
  cd plugins/hoopa-ring
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" mod verify
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" vet -mod=readonly ./...
)

wait_for_jobs() {
  local pid status=0
  for pid in "$@"; do
    wait "$pid" || status=$?
  done
  return "$status"
}

run_plugin_step() {
  local step=$1
  case "$step" in
    default)
      echo "==> Running plugin race tests (default tags)"
      (
        cd plugins/hoopa-ring
        GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" test -mod=readonly -p="$TEST_PARALLEL" -race -count=1 ./...
      )
      ;;
    release)
      echo "==> Running plugin race tests (release omit tags)"
      (
        cd plugins/hoopa-ring
        GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" test -mod=readonly -p="$TEST_PARALLEL" -race -count=1 -tags "$RING_RELEASE_TAGS" ./...
      )
      ;;
    uds)
      echo "==> Exercising authenticated cross-module UDS and stalled-backend exit"
      (
        cd plugins/hoopa-ring
        GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" test -mod=readonly -race -c -tags "$RING_RELEASE_TAGS" -o "$WORK_DIR/child.test" ./internal/ipc
      )
      HOOPA_RING_IPC_TEST_BINARY="$WORK_DIR/child.test" "$GO_BIN" test -mod=vendor -race -count=1 -run '^TestGoldenCrossModuleUDS$' ./internal/ring/wire
      ;;
    *)
      echo "ERROR: unknown plugin step: $step" >&2
      return 1
      ;;
  esac
}

plugin_steps=(default release uds)
if ((TEST_PARALLEL == 1)); then
  for step in "${plugin_steps[@]}"; do
    run_plugin_step "$step"
  done
else
  plugin_status=0
  for ((first=0; first<${#plugin_steps[@]}; first+=TEST_PARALLEL)); do
    plugin_pids=()
    for step in "${plugin_steps[@]:first:TEST_PARALLEL}"; do
      run_plugin_step "$step" >"$WORK_DIR/plugin-$step.log" 2>&1 &
      plugin_pids+=("$!")
    done
    wait_for_jobs "${plugin_pids[@]}" || plugin_status=$?
  done
  for step in "${plugin_steps[@]}"; do
    cat "$WORK_DIR/plugin-$step.log"
  done
  if ((plugin_status != 0)); then
    exit "$plugin_status"
  fi
fi

build_target() {
  local target=$1
  local os="${target%/*}" arch="${target#*/}"
  local root_out ring_out metadata
  local EMPTY_CACHE="$WORK_DIR/empty-modcache/$target"
  echo "==> Checking builds for $target"
  mkdir -p "$EMPTY_CACHE"
  root_out="$WORK_DIR/hoopa-$os-$arch"
  ring_out="$WORK_DIR/hoopa-ring-$os-$arch"

  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$EMPTY_CACHE" \
    "$GO_BIN" build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o "$root_out" ./cmd/hoopa
  metadata=$("$GO_BIN" version -m "$root_out")
  if grep -Eq 'tailscale\.com|plugins/hoopa-ring' <<<"$metadata"; then
    echo "ERROR: root binary for $target linked forbidden Tailscale/plugin dependency" >&2
    exit 1
  fi

  (
    cd plugins/hoopa-ring
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$RING_GOMODCACHE" \
      "$GO_BIN" build -mod=readonly -trimpath -buildvcs=false -tags "$RING_RELEASE_TAGS" -ldflags="-s -w -X main.BuildTags=$RING_RELEASE_TAGS" -o "$ring_out" ./cmd/hoopa-ring
  )
  metadata=$("$GO_BIN" version -m "$ring_out")
  if ! grep -Eq "^[[:space:]]*build[[:space:]]+-tags=$RING_RELEASE_TAGS$" <<<"$metadata" || ! grep -Eq 'tailscale\.com[[:space:]]+v1\.106\.8' <<<"$metadata"; then
    echo "ERROR: plugin binary for $target missing tailscale.com v1.106.8 metadata" >&2
    exit 1
  fi
  if [[ "$target" == "$HOST_OS/$HOST_ARCH" ]]; then
    python3 scripts/package-ring.py "$ring_out" "$target"
  fi
}

echo "==> Cross-building 4 targets (CGO_ENABLED=0) & checking binary metadata"
targets=(linux/amd64 linux/arm64 darwin/arm64 darwin/amd64)
build_status=0
for ((first=0; first<${#targets[@]}; first+=BUILD_PARALLEL)); do
  build_pids=()
  for target in "${targets[@]:first:BUILD_PARALLEL}"; do
    build_target "$target" >"$WORK_DIR/build-${target//\//-}.log" 2>&1 &
    build_pids+=("$!")
  done
  wait_for_jobs "${build_pids[@]}" || build_status=$?
done
for target in "${targets[@]}"; do
  cat "$WORK_DIR/build-${target//\//-}.log"
done
if ((build_status != 0)); then
  exit "$build_status"
fi

echo "Tier 1 Offline Gate PASSED (host=$HOST_OS, 4 targets compiled; Tiers 2-4 unexecuted here)."
