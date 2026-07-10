---
name: paperclip-today
description: Summarize the local calendar day's Paperclip activity. Use only when the user explicitly invokes $paperclip-today or asks for today's Paperclip incidents and untriaged failed-tool signals, optionally scoped to an exact workspace.
---

# Paperclip Today

Call `paperclip_list_today`.

- Use the exact active workspace path when the request is repository-specific; omit it for the global daily view.
- Separate semantic incident occurrences from untriaged raw signals.
- Group raw signals by workspace and tool, showing occurrence counts and signal IDs that can be promoted.
- Point out repeated unresolved patterns concisely. Do not promote or resolve anything without semantic evidence.
