---
name: guardrails
description: Preview, enable or remove optional Skylos hooks for Claude Code or Codex when the user asks for automatic checks while coding.
---

# Configure Skylos hooks

Identify the client and scope before changing anything. The Skylos CLI
supports Claude Code and Codex hooks. For Antigravity use on-demand scans
and verification. Do not write another client's settings for it.

Use a stable Skylos installation. Preview the requested configuration first.
Choose only the command that matches the client.

```sh
skylos agent install-hooks --claude --project --dry-run
skylos agent install-hooks --codex --project --dry-run
```

Project hooks can affect other contributors and Claude Code's `/steward`.
Use `--user` in place of `--project` for a personal installation. Include
`--uninstall` for removal. Explain which files would change without exposing
unrelated settings or secrets.

Only apply an explicitly requested change for the chosen client and scope.
Remove just `--dry-run` from the preview command. Check the resulting diff
or run `skylos doctor`. Distinguish installed hooks from hooks the client
has approved and loaded. Codex may need trust approval in `/hooks`.
