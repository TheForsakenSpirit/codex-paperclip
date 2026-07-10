---
name: paperclip-current
description: Show unresolved Paperclip incidents. Use only when the user explicitly invokes $paperclip-current or asks for the current unresolved Paperclip incident list, optionally scoped to the active repository or another exact workspace.
---

# Paperclip Current

Call `paperclip_list_current`.

- When the user asks about the active repository, pass its exact workspace path.
- When the user asks for the global view, omit the workspace filter.
- Group the response by workspace and summarize category, problem, occurrence count, and last-seen time.
- Do not resolve or mutate incidents unless the user separately asks for that action.
