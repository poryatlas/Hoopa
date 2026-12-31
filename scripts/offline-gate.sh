#!/usr/bin/env bash
set -euo pipefail

# Authoritative Tier 1 offline gate for dual-module Hoopa (v1.0 / Feature 006).
# Enforces Go 1.27.4, GOWORK=off, zero Tailscale deps in root module, release
# omit tags on hoopa-ring, OS-aware Tier 1 evidence checks, and 4-target builds.

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT_DIR"

GO_BIN="${GO:-go}"
HOST_OS=$("$GO_BIN" env GOHOSTOS)
RING_RELEASE_TAGS="ts_omit_serve,ts_omit_acme,ts_omit_ssh,ts_omit_webclient,ts_omit_drive,ts_omit_taildrop,ts_omit_useexitnode,ts_omit_advertiseexitnode,ts_omit_exitnodehealth,ts_omit_useroutes,ts_omit_advertiseroutes,ts_omit_logtail,ts_omit_netlog,ts_omit_useproxy"

export GOWORK=off
export GOTOOLCHAIN=local
export GOPROXY=off
export GOSUMDB=off

if [ -e go.work ] || [ -e go.work.sum ]; then
  echo "ERROR: forbidden go.work file present at repository root" >&2
  exit 1
fi

go_ver=$("$GO_BIN" version)
case "$go_ver" in
  *"go1.27.4"*) ;;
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
"$GO_BIN" test -mod=vendor -p=1 -count=1 -race -timeout=20m -json ./... -skip "$tier2_pattern" >"$WORK_DIR/tier1-$HOST_OS.json" || rc=$?
python3 scripts/check-test-evidence.py --mode tier1 --os "$HOST_OS" --rc "$rc" "$WORK_DIR/tier1-$HOST_OS.json"

echo "==> Verifying plugin module offline (default & release omit tags)"
(
  cd plugins/hoopa-ring
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" mod verify
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" vet -mod=readonly ./...
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" test -mod=readonly -race -count=1 ./...
  GOMODCACHE="$RING_GOMODCACHE" "$GO_BIN" test -mod=readonly -race -count=1 -tags "$RING_RELEASE_TAGS" ./...
)

echo "==> Cross-building 4 targets (CGO_ENABLED=0) & checking binary metadata"
EMPTY_CACHE="$WORK_DIR/empty-modcache"
mkdir -p "$EMPTY_CACHE"
for target in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
  os="${target%/*}"
  arch="${target#*/}"
  root_out="$WORK_DIR/hoopa-$os-$arch"
  ring_out="$WORK_DIR/hoopa-ring-$os-$arch"

  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$EMPTY_CACHE" \
    "$GO_BIN" build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o "$root_out" ./cmd/hoopa
  if "$GO_BIN" version -m "$root_out" | grep -Eq 'tailscale\.com|plugins/hoopa-ring'; then
    echo "ERROR: root binary for $target linked forbidden Tailscale/plugin dependency" >&2
    exit 1
  fi

  (
    cd plugins/hoopa-ring
    GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 GOMODCACHE="$RING_GOMODCACHE" \
      "$GO_BIN" build -mod=readonly -trimpath -buildvcs=false -tags "$RING_RELEASE_TAGS" -ldflags="-s -w" -o "$ring_out" ./cmd/hoopa-ring
  )
  if ! "$GO_BIN" version -m "$ring_out" | grep -Eq 'tailscale\.com[[:space:]]+v1\.106\.8'; then
    echo "ERROR: plugin binary for $target missing tailscale.com v1.106.8 metadata" >&2
    exit 1
  fi
done

echo "Tier 1 Offline Gate PASSED (host=$HOST_OS, 4 targets compiled; Tiers 2-4 unexecuted here)."
