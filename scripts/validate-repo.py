#!/usr/bin/env python3
"""Validate the repository's plugin layout without external tooling."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "paperclip"


def load_json(path):
    with path.open(encoding="utf-8") as file:
        return json.load(file)


manifest = load_json(PLUGIN / ".codex-plugin" / "plugin.json")
marketplace = load_json(ROOT / ".agents" / "plugins" / "marketplace.json")
hooks = load_json(PLUGIN / "hooks" / "hooks.json")
load_json(ROOT / "scripts" / "mcp-unix.json")
load_json(ROOT / "scripts" / "mcp-windows.json")

assert manifest["name"] == "paperclip"
assert manifest["version"]
assert manifest["skills"] == "./skills/"
assert manifest["mcpServers"] == "./.mcp.json"
assert any(plugin["name"] == "paperclip" for plugin in marketplace["plugins"])
assert "SessionStart" in hooks["hooks"] and "PostToolUse" in hooks["hooks"]

skills = sorted((PLUGIN / "skills").glob("*/SKILL.md"))
assert skills, "no plugin skills found"
for skill in skills:
    parts = skill.read_text(encoding="utf-8").split("---", 2)
    assert len(parts) == 3 and not parts[0].strip(), f"invalid frontmatter: {skill}"
    assert f"name: {skill.parent.name}" in parts[1], f"invalid skill name: {skill}"
    assert "description:" in parts[1], f"missing skill description: {skill}"

print("Repository plugin validation passed")
