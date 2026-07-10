---
name: paperclip
description: Capture and resolve recurring Codex development friction through Paperclip. Use when an expected tool, package, script, configuration, permission, or repository behavior is missing or unexpectedly broken, when a failed-tool hook returns a Paperclip signal ID, or when a previously recorded incident has been verified fixed.
---

# Paperclip

Record semantic incidents, not every failed command.

1. Decide whether the failure represents missing expected capability or unexpectedly broken behavior. Ignore typos, speculative probes, user cancellations, and failures already explained by the current task.
2. Call `paperclip_record` with the exact workspace path, a short category, and a stable semantic `problem_key`. Describe expected and actual behavior without prompts, credentials, or complete outputs.
3. If the PostToolUse hook supplied a `sig_...` ID, pass it as `raw_signal_id` so Paperclip marks that sanitized signal triaged.
4. Reuse the same category and problem key for recurrences. Paperclip deduplicates them and reopens a resolved incident automatically.
5. After verifying the underlying problem is fixed, call `paperclip_resolve` with the incident ID and a concise note.

Keep evidence short and sanitized. Never store prompts, full tool responses, tokens, cookies, environment dumps, or credential-bearing command lines.
