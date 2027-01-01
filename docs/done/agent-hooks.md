# Check an agent before it stops

[Done gate](../done-gate.md) / [Agent hooks](../agent-hooks.md)

## Set up the hooks

Run `skylos setup` and commit the [Done settings](settings.md) before
starting the agent. Setup installs Claude Code and Codex hooks. When it
finds pytest, Vitest or Jest, it writes `[tool.skylos.done]` using pytest
defaults or a JS command that writes JUnit XML.

Only a committed Done table enables test runs in hooks. If the base
configuration cannot be read or parsed, Stop reports an unfinished check
and leaves tests unrun. To install hooks manually or update older hooks,
run the command for your client.

```bash
skylos agent install-hooks --claude --project
skylos agent install-hooks --codex --project
skylos agent install-hooks --cursor --project
```

Reinstall older hooks to capture the starting checkout at the first prompt
and allow time for [base reruns](base-failures.md).

## What happens during a session?

1. **First prompt.** `skylos hook session-start` snapshots staged, unstaged
   and nonignored untracked files. Your existing edits become the baseline.
   Claude Code gets a one-time list of blocking checks, PR gate rules and
   the command to run before finishing. Codex and Cursor get no prompt text.
2. **While editing.** Post-edit hooks report findings as the agent works.
   Later prompts and commits keep the original baseline.
3. **Stop.** Done compares the entire checkout with that baseline, including
   committed and shell edits. It checks for tampering, secrets and unresolved
   post-edit findings before starting the tests. It runs the full test
   command within its budget. Allow time for reruns on the starting commit
   with `preexisting_timeout_seconds`.
4. **Result.** A failed or incomplete run gives up to ten reasons and a
   recheck command. Test failures are grouped by origin. On success Claude
   Code shows the test count and receipt path. Codex and Cursor stay quiet.

## Recheck a session

- `skylos done --session ID` runs the [Done checks](../done-gate.md#checks).
- `skylos hook recheck --session` revisits recorded edits. Stop reports
  unresolved security and opted-in standards findings under `agent_edits`
  on the [receipt](receipts.md). Blocking findings postpone the tests.
- Keep [Done in CI](ci.md) and your static analysis job required. An agent
  with filesystem access can modify the local state.

## Why did the hook stop retrying?

After `max_stop_blocks` on an unchanged checkout and policy, the hook
allows the agent to stop with a warning. The receipt stays failed or
incomplete. An edit grants a new retry budget. Cursor separately allows
ten automatic follow-ups per conversation. At that limit continue manually
or start a new conversation.

A second Stop reuses a pass only for the same session, tree, policy and
Skylos version, with the passing receipt still in `.skylos/receipts/latest.json`.
Look for `done_reused: true` in `.skylos/hook.log`. Done writes no new
receipt. The recorded-edit recheck still runs. An edit, commit, policy
change, open recorded finding or Skylos upgrade triggers fresh checks.

An internal hook error lets the agent stop with a warning. Done replaces
or invalidates the latest receipt when safe and keeps named receipts.
The manual command exits `2` on verification or publication errors.

## Why is the baseline incomplete?

A first pre-read or pre-bash event can capture the baseline. A first
post-edit or Stop is too late. A missing or corrupt baseline needs a new
session. Capture leaves HEAD, refs, the index and working files unchanged.
Local Git objects can contain uncommitted contents and may be pruned by
garbage collection. Session state uses schema version 2 in
`.skylos/agent-session.json`.

| Snapshot limit | Maximum |
|---|---|
| Files and bytes read | 50,000 files, 256 MiB |
| Unchanged files | 32 MiB each, or 128 MiB for the tracked [protected path manifest](fixtures.md#protect-a-large-list-of-files) |
| Changes | 1,000 files, 32 MiB total, 2 MiB per file, including manifest edits |

Snapshots read the actual bytes. Files changing mid-run, unreadable or
nonregular files, symlink parents and exceeded limits prevent verification.
Submodule contents are unsupported.

Git hooks, custom filters, ident and encoding transforms don't run. Such
checkouts can appear dirty. Repository text and EOL attributes or local
`core.autocrlf` can explain CRLF changes, though raw differences still count
towards limits. Global Git settings are disabled.
