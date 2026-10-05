# Codex Paperclip

Paperclip is a local-first Codex plugin that captures recurring development friction without storing complete tool output. A single CGO-free Go executable provides the MCP server, lifecycle hooks, persistence, and diagnostic CLI.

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

## Domain access

Paperclip exposes three additional MCP tools:

- `paperclip_request_domain_access`: provide `host`, `protocol`, `workspace`, and a brief `reason`; optionally include a failed-tool `raw_signal_id`. The user approval form selects repository or global scope and requires explicit acknowledgement of host-wide access.
- `paperclip_list_domain_grants`: list Paperclip's global grants; include `workspace` to also list grants for that Git worktree.
- `paperclip_revoke_domain_access`: remove one saved `host`/`protocol` rule after user confirmation. Specify `scope` (`global` or `repository`) and, for repository scope, `workspace`.

For example, request access to `registry.npmjs.org` with `protocol: "https"` and the absolute repository path. Supported transports are `http`, `https`, `socks5_tcp`, and `socks5_udp`. Hosts must be exact ASCII or punycode DNS names, without a scheme, port, path, credentials, IP address, or wildcard. Subdomains need separate grants.

Global rules are stored in `${CODEX_HOME:-~/.codex}/rules/paperclip-network.rules`; repository rules are stored in `<worktree-root>/.codex/rules/paperclip-network.rules`. Repository grants cover that checkout and its subdirectories, load only from trusted project layers, and do not cover other worktrees or clones. Generated repository files are left uncommitted and can be shared if the user chooses to commit them. Paperclip does not rewrite `config.toml` or `default.rules`.

**Saved rules do not grant current-conversation access.** Use Codex's native network approval for that conversation; saved grants apply when Codex next loads its rules. Removing a rule likewise does not cancel existing session approvals or grants from other sources.

**The stored protocol is not a transport restriction.** Codex 0.160.0 converts persisted protocol-specific network rules into host-wide proxy allowances. Approval therefore explicitly authorizes access to the exact host across transports; returned grants report `effective_access: "host"`. Paperclip never claims HTTPS-only enforcement.

This integrates with Codex's experimental command network proxy (`features.network_proxy` and managed `experimental_network` policies). It does not enable networking, change proxy activation, bypass proxy denies or `managed_allowed_domains_only`, fix upstream corporate proxy blocks, or authorize web search, browser, or connector traffic. Unknown/computed existing network rules require manual review; literal saved deny rules are not overridden.

The request and revoke tools require a client with form elicitation. Clients without it get an `approval_unavailable` result and no rule changes. Paperclip checks generated rule syntax with the installed `codex execpolicy check` before writing; unsupported or missing Codex installations fail without saving. Explicit proxy allowlist failures produce access-request guidance; HTTP 403 alone does not. Saving a grant does not resolve its linked incident until access is verified, and Paperclip never replays failed commands automatically.

Changes use bounded file reads, directory-confined atomic writes, and cross-process locking. Symlink destinations and unrecognized edits to Paperclip's rules file are refused. Lock files ending in `.rules.lock` are kept beside the rules file and are not loaded as Codex rules.

## Storage and privacy

- macOS: `~/Library/Application Support/codex-paperclip/paperclip.db`
- Linux: `${XDG_DATA_HOME:-~/.local/share}/codex-paperclip/paperclip.db`
- Windows: `%LOCALAPPDATA%\codex-paperclip\paperclip.db`
- Override: `PAPERCLIP_DATA_DIR`

Paperclip strips ANSI escapes, redacts common credentials and secret assignments, and caps retained snippets. Failed-tool snippets can contain portions of tool inputs, including user-provided text. Semantic incidents are retained until explicitly resolved and remain available afterward for recurrence tracking. Unpromoted raw hook signals expire after 30 days.

## Development

```sh
go test ./...
go test -race ./...
go vet ./...
./scripts/validate.sh
VERSION=v0.1.0 ./scripts/build-all.sh
```

Release archives are unsigned and unnotarized in v1. Each archive contains a complete platform-specific marketplace with the correct binary and MCP command path.
