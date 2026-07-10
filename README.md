# Codex Paperclip

Paperclip is a local-first Codex plugin that captures recurring development friction without storing prompts or complete tool output. A single CGO-free Go executable provides the MCP server, lifecycle hooks, persistence, and diagnostic CLI.

## Build and install locally

```sh
./scripts/build-local.sh
codex plugin marketplace add /absolute/path/to/codex-paperclip
codex plugin add paperclip@codex-paperclip
```

Open `/hooks`, review the bundled `SessionStart` and `PostToolUse` definitions, and trust them. Start a new thread so Codex loads the installed skills, MCP server, and hooks.

The repository marketplace lives at `.agents/plugins/marketplace.json`; the plugin lives at `plugins/paperclip`.

## CLI

```sh
paperclip record --workspace /repo --category tool --problem-key missing-rg \
  --summary "ripgrep missing" --expected "rg is available" --actual "command not found"
paperclip current --workspace /repo
paperclip today --workspace /repo
paperclip resolve --note "installed ripgrep" inc_0123456789abcdef
paperclip version
```

`paperclip mcp`, `paperclip hook session-start`, and `paperclip hook post-tool-use` are normally started by Codex.

## Storage and privacy

- macOS: `~/Library/Application Support/codex-paperclip/paperclip.db`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/codex-paperclip/paperclip.db`
- Windows: `%LOCALAPPDATA%\codex-paperclip\paperclip.db`
- Override: `PAPERCLIP_DATA_DIR`

Paperclip strips ANSI escapes, redacts common credentials and secret assignments, caps retained snippets, and never reads conversation prompts. Semantic incidents are retained until explicitly resolved and remain available afterward for recurrence tracking. Unpromoted raw hook signals expire after 30 days.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
./scripts/validate.sh
VERSION=v0.1.0 ./scripts/build-all.sh
```

Release archives are unsigned and unnotarized in v1. Each archive contains a complete platform-specific marketplace with the correct binary and MCP command path.
