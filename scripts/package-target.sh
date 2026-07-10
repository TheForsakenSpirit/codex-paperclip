#!/usr/bin/env sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <goos> <goarch>" >&2
  exit 2
fi

GOOS=$1
GOARCH=$2
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=${VERSION:-dev}
COMMIT=${COMMIT:-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)}
TARGET="$GOOS-$GOARCH"
DIST=${DIST_DIR:-"$ROOT/dist"}
WORK=$(mktemp -d)
STAGE="$WORK/codex-paperclip"
trap 'rm -rf "$WORK"' EXIT INT TERM

mkdir -p "$STAGE/.agents/plugins" "$STAGE/plugins/paperclip/bin" "$DIST"
cp "$ROOT/.agents/plugins/marketplace.json" "$STAGE/.agents/plugins/marketplace.json"
cp -R "$ROOT/plugins/paperclip/.codex-plugin" "$STAGE/plugins/paperclip/"
cp -R "$ROOT/plugins/paperclip/hooks" "$STAGE/plugins/paperclip/"
cp -R "$ROOT/plugins/paperclip/skills" "$STAGE/plugins/paperclip/"
PLUGIN_VERSION=${VERSION#v}
perl -0pi -e 's/"version": "[^"]+"/"version": "'"$PLUGIN_VERSION"'"/' "$STAGE/plugins/paperclip/.codex-plugin/plugin.json"

EXE=paperclip
if [ "$GOOS" = windows ]; then
  EXE=paperclip.exe
  cp "$ROOT/scripts/mcp-windows.json" "$STAGE/plugins/paperclip/.mcp.json"
else
  cp "$ROOT/scripts/mcp-unix.json" "$STAGE/plugins/paperclip/.mcp.json"
fi
perl -0pi -e 's/\@VERSION\@/'"$PLUGIN_VERSION"'/g' "$STAGE/plugins/paperclip/.mcp.json"

CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath \
  -ldflags "-s -w -X main.version=$VERSION -X main.commit=$COMMIT" \
  -o "$STAGE/plugins/paperclip/bin/$EXE" "$ROOT/cmd/paperclip"

ARCHIVE="$DIST/codex-paperclip_${VERSION}_${TARGET}.zip"
(cd "$WORK" && zip -qr "$ARCHIVE" codex-paperclip)
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$DIST" && sha256sum "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")
else
  (cd "$DIST" && shasum -a 256 "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256")
fi
echo "$ARCHIVE"
