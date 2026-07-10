#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/arm64 windows/amd64; do
  GOOS=${target%/*}
  GOARCH=${target#*/}
  "$ROOT/scripts/package-target.sh" "$GOOS" "$GOARCH"
done
