# Agent hooks

<a name="agent-loop-hooks-claude-code-codex-cursor"></a>

Skylos checks edits, file reads and shell commands while your agent works.
It can block an unsafe action, ask for approval or tell the agent what to fix.

## Install

<a name="claude-code-pr-watches"></a>**Using Claude Code `/steward`?** [Set up PR watches first](hooks/install.md#claude-code-pr-watches).
A project shell hook can prevent a watch from starting.

Install with `pip install skylos`. Run the command for your agent from the project root.

| Agent | Command | Next step |
|---|---|---|
| Claude Code | `skylos agent install-hooks` | Start a new session and open `/hooks`. |
| Codex | `skylos agent install-hooks --codex` | Open `/hooks` and trust the Skylos entries. |
| Cursor | `skylos agent install-hooks --cursor` | Cursor reloads the file automatically. |

<a name="check-the-hooks"></a>Run `skylos doctor` and look for **Agent hooks**.
[Check the installation](hooks/install.md#check-the-hooks) if a hook is missing.

[Team setup](hooks/install.md#sharing-settings-with-a-team) ·
<a name="move-all-skylos-hooks-to-your-claude-code-user-settings"></a>[Claude user settings](hooks/install.md#move-all-skylos-hooks-to-your-claude-code-user-settings) ·
<a name="keep-the-other-checks-in-the-project"></a>[Split user and project hooks](hooks/install.md#keep-the-other-checks-in-the-project) ·
<a name="turn-one-hook-off"></a>[Disable a hook](hooks/install.md#turn-one-hook-off) ·
<a name="uninstall"></a>[Uninstall](hooks/install.md#uninstall)

## What each hook does

| Hook | When it runs | What it does |
|---|---|---|
| `session-start` | Each prompt | <a name="at-each-prompt-session-start"></a>[Starting checkout and config warnings](hooks/config.md#session-start) |
| `pre-read` | Before a file read | <a name="pre-read"></a>[Secrets in the requested lines](hooks/shell.md#file-reads) |
| `pre-bash` | Before a shell command | <a name="pre-bash"></a>[Secret output and Git hooks](hooks/shell.md) or [package installs](hooks/packages.md) |
| `pre-edit` | Before an edit | <a name="mcp-servers-and-agent-configs"></a>[MCP servers and agent settings](hooks/config.md) |
| `post-edit` | After an edit | <a name="post-edit"></a>[Checks changed lines](hooks/edits.md) |
| `post-bash` | After a shell command | Records which files changed. |
| `post-failure` | After a failed tool call | Records partial changes. |
| `stop` | When the agent wants to finish | <a name="stop"></a>[Rechecks issues and runs Done if configured](hooks/edits.md#when-the-agent-stops) |

<a name="hook-contract-used"></a>[Compare events and JSON responses by agent](hooks/protocol.md).
Codex reads files through the shell. Cursor reports edit findings at `stop`.

## Troubleshooting

- <a name="what-blocks-and-what-is-only-a-note"></a>**Edit blocked?** [See what blocks](hooks/edits.md#what-blocks) and run `skylos hook recheck --session` after fixing it.
- <a name="supply-chain-checks"></a>**Install blocked?** Check [package sources](hooks/packages.md) or [release age, malware and lockfiles](hooks/supply-chain.md).
- <a name="harden-the-agents-own-settings"></a>**Need tighter permissions?** [Review native agent settings](hooks/config.md#harden-agent-settings).
- <a name="failure-behaviour-and-logs"></a>**Nothing happened?** [Read the hook log](hooks/troubleshooting.md) or run `skylos agent recap`.
- <a name="latency"></a>**Slow first edit?** [Warm the project cache](hooks/troubleshooting.md#speed-up-the-first-edit).

The installer allows 9,060 s (`stop`) for [Done checks and tests](hooks/edits.md#when-tests-run).
Cursor's `loop_limit` caps automatic follow-ups per conversation. By
default, the installer sets it to 10.

## What it doesn't do

Hooks don't undo edits or isolate the agent. If Skylos can't run, the
action can proceed unchecked. Shell checks cover [recognized commands](hooks/shell.md).
Keep [CI checks](first-gated-pr.md) in place.

Checks run locally without an account, API key or Docker. Package checks
can contact registries and OSV for installs, MCP servers and new imports.
