#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${OUT_DIR:-"$root/dist/transition"}
if [[ $# == 2 && $1 == --out && -n $2 ]]; then
  out=$2
elif [[ $# != 0 ]]; then
  echo "usage: $0 [--out DIR]" >&2
  exit 2
fi
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)
stage=$(mktemp -d "$out/.transition.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
export GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
cd "$root"
"${GO:-go}" build -mod=vendor -trimpath -buildvcs=false -ldflags="-s -w" -o "$stage/hoopa" ./cmd/hoopa
cd "$stage"
./hoopa --version | grep -E '^hoopa [^ ]+'
./hoopa gate close --help | grep -F -- '--seal-migration'
if command -v sha256sum >/dev/null; then
  sha=(sha256sum)
else
  sha=(shasum -a 256)
fi
"${sha[@]}" hoopa > SHA256SUMS
"${sha[@]}" -c SHA256SUMS
mv hoopa SHA256SUMS "$out/"
cd "$out"
"${sha[@]}" -c SHA256SUMS
printf 'OLD_HOOPA=%q\n' "$out/hoopa"
