#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PLUGIN_CREATOR=${PLUGIN_CREATOR:-/Users/rkokhan/.codex/skills/.system/plugin-creator}
SKILL_CREATOR=${SKILL_CREATOR:-/Users/rkokhan/.codex/skills/.system/skill-creator}
PYTHON=${PYTHON:-python3}

if [ -x "$ROOT/.venv/bin/python" ]; then
  PYTHON="$ROOT/.venv/bin/python"
fi

"$PYTHON" "$ROOT/scripts/validate-repo.py"

if [ -f "$PLUGIN_CREATOR/scripts/validate_plugin.py" ] && [ -f "$SKILL_CREATOR/scripts/quick_validate.py" ]; then
  "$PYTHON" "$PLUGIN_CREATOR/scripts/validate_plugin.py" "$ROOT/plugins/paperclip"
  for skill in "$ROOT"/plugins/paperclip/skills/*; do
    "$PYTHON" "$SKILL_CREATOR/scripts/quick_validate.py" "$skill"
  done
fi
