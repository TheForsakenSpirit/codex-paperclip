#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=${VERSION:-dev}
COMMIT=${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)}
GOOS=$(go env GOOS)
GOARCH=$(go env GOARCH)
OUT="$ROOT/plugins/paperclip/bin/paperclip"

mkdir -p "$(dirname "$OUT")"
CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath \
  -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
  -o "$OUT" "$ROOT/cmd/paperclip"
chmod 0755 "$OUT"
echo "built $OUT ($GOOS/$GOARCH)"
