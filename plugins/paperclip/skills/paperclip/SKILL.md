---
name: paperclip
description: Capture and resolve recurring Codex development friction and request domain access through Paperclip. Use for missing tooling or permissions, explicit Codex proxy blocks, failed-tool signals, verified incident fixes, or reviewing and removing Paperclip domain grants.
---

# Paperclip

Record semantic incidents, not every failed command.

1. Decide whether the failure represents missing expected capability or unexpectedly broken behavior. Ignore typos, speculative probes, user cancellations, and failures already explained by the current task.
2. Call `paperclip_record` with the exact workspace path, a short category, and a stable semantic `problem_key`. Describe expected and actual behavior without prompts, credentials, or complete outputs.
3. If the PostToolUse hook supplied a `sig_...` ID, pass it as `raw_signal_id` so Paperclip marks that sanitized signal triaged.
4. Reuse the same category and problem key for recurrences. Paperclip deduplicates them and reopens a resolved incident automatically.
5. After verifying the underlying problem is fixed, call `paperclip_resolve` with the incident ID and a concise note.

Keep evidence short and sanitized. Never store prompts, full tool responses, tokens, cookies, environment dumps, or credential-bearing command lines.

## Domain access

For an explicit Codex command-proxy allowlist denial, call `paperclip_request_domain_access` with the exact DNS hostname, blocked protocol (`http`, `https`, `socks5_tcp`, or `socks5_udp`), absolute workspace path, and a brief sanitized reason. Include the hook's `raw_signal_id` when available. A generic HTTP 403 or CONNECT failure alone is insufficient evidence of a Codex proxy denial.

The client approval form selects repository or global scope and requires an explicit acknowledgement of host-wide access. Codex can turn saved protocol-specific rules into host-wide proxy allowances; the recorded blocked protocol is not a transport restriction. Cancellation, missing form support, or invalid approval must leave rules unchanged. Saving a rule does not grant current-session access, so use native Codex network approval for the active conversation. Saving alone does not resolve an incident. Do not override explicit denies or automatically replay commands, especially requests that could have already performed a write.

Use `paperclip_list_domain_grants` to review Paperclip-owned global grants and grants for the selected worktree. Use `paperclip_revoke_domain_access` to request removal of a saved grant. Removal does not cancel existing session approval or grants from other sources. Repository grants apply to the selected checkout and trusted project layers; leave generated rules uncommitted unless the user requests committing them.
