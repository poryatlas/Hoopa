#!/usr/bin/env bash
# Build only committed inputs. Even untracked Go and embed files stay out.
set -euo pipefail
umask 022
export LC_ALL=C
export GOTOOLCHAIN=local GOENV=off GOPROXY=off GOWORK=off GOFLAGS='' CGO_ENABLED=0
export GOOS=linux GOAMD64=v1 GOARM64=v8.0

cd "$(git rev-parse --show-toplevel)"
revision=$(git rev-parse HEAD)
epoch=$(git log -1 --format=%ct "$revision")
out=$(realpath -m "${1:-dist}")
tag=${2:-}
host=$(go env GOHOSTARCH)
if [[ "$(go env GOHOSTOS)" != linux || ( "$host" != amd64 && "$host" != arm64 ) ]]; then
    echo 'Run on Linux amd64 or arm64 to verify the native CLI.' >&2
    exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
stage=$tmp/package
mkdir -p "$tmp/src" "$stage/licenses" "$tmp/output"
git archive "$revision" LICENSE go.mod go.sum cmd internal vendor | tar -xC "$tmp/src"
cd "$tmp/src"
cp LICENSE "$stage/"
find vendor -type f \( -name 'LICENSE*' -o -name 'NOTICE*' -o -name PATENTS \) \
    -exec cp --parents -t "$stage/licenses" {} +
# Some Linux distributions omit GOROOT/LICENSE. The vendored Go notice
# covers the standard library on those installations too.
go_license=$(go env GOROOT)/LICENSE
if [[ ! -f "$go_license" ]]; then
    go_license=vendor/modernc.org/memory/LICENSE-GO
fi
cp "$go_license" "$stage/licenses/Go-LICENSE"

for arch in amd64 arm64; do
    GOARCH=$arch go build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w -X github.com/poryatlas/hoopa/internal/buildinfo.Revision=$revision" \
        -o "$stage/hoopa" ./cmd/hoopa
    case "$arch" in
        amd64) machine='x86-64' ;;
        arm64) machine='ARM aarch64' ;;
    esac
    file -b "$stage/hoopa" | grep -F "$machine" | grep 'statically linked'
    if [[ "$arch" == "$host" ]]; then
        version=$("$stage/hoopa" --version --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["version"])')
        if [[ -n "$tag" && "$tag" != "v$version" ]]; then
            echo "Tag $tag does not match CLI version $version." >&2
            exit 1
        fi
        "$stage/hoopa" --version
    fi
    printf 'commit=%s\ntoolchain=%s\nplatform=linux/%s\n' \
        "$revision" "$(go env GOVERSION)" "$arch" > "$stage/BUILD-INFO"
    tar -C "$stage" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
        -cf - hoopa BUILD-INFO LICENSE licenses | gzip -n > "$tmp/output/hoopa-linux-$arch.tar.gz"
done

(
    cd "$tmp/output"
    sha256sum hoopa-linux-{amd64,arm64}.tar.gz > SHA256SUMS
    sha256sum --check SHA256SUMS
)
mkdir -p "$out"
cp "$tmp/output/"* "$out/"
