# Install and check agent hooks

[Agent hooks](../agent-hooks.md) / [Troubleshooting](troubleshooting.md)

[Install](#install) · [Check the hooks](#check-the-hooks) · [Claude Code PR watches](#claude-code-pr-watches) · [Disable](#turn-one-hook-off) · [Uninstall](#uninstall)

## Install

**Using Claude Code’s `/steward`?** [Start with user settings](#claude-code-pr-watches).
A project shell hook can prevent a watch from starting.

Run `skylos setup` for shared Claude Code and Codex hooks. Add `--no-codex`
to skip Codex. To install hooks for one agent, choose one `install-hooks`
command below.

```bash
pip install skylos
cd your-project

skylos agent install-hooks           # Claude Code, this project
skylos agent install-hooks --user    # Claude Code, all projects
skylos agent install-hooks --codex   # Codex
skylos agent install-hooks --cursor  # Cursor
```

| Agent | Project settings | How to activate |
|---|---|---|
| Claude Code | `.claude/settings.json` | Start a new session and review `/hooks`. |
| Codex | `.codex/hooks.json` | Open `/hooks` and trust the Skylos entries. |
| Cursor | `.cursor/hooks.json` | Cursor reloads the file automatically. |

Add `--user` to write the same path under `~`. Preview changes with
`--dry-run`. The installer preserves other settings and hooks, avoids
duplicates and leaves invalid JSON untouched.

### Sharing settings with a team

`skylos setup` uses each machine’s `PATH`. By default, `install-hooks`
records the absolute path to the current Skylos executable or
`<python> -m skylos.entry`. That path may work only on your machine.

- For shared settings, add `--skylos-bin skylos` to use each teammate’s
  `PATH`, or have each teammate run the installer.
- To select a specific executable, use `--skylos-bin PATH`. Relative paths
  become absolute. The installer checks `hook help` before writing.
  `--no-check` skips this check.
- In a Git project, the installer adds local state to `.gitignore` or
  creates `.skylos/.gitignore` if needed. This covers `.skylos/cache/`,
  `.skylos/agent-session.*`, `.skylos/hook.log*`, `.skylos/receipts/` and
  `.skylos/agent-traces/`. You can still commit config and AI contracts.

## Check the hooks

**A missing or broken executable silently skips checks.** The installer
wraps commands like `skylos hook post-edit --client claude || exit 0`.
Stop falls back to `{}` and Cursor permission hooks return
`{"permission":"allow"}`. Run Doctor after installing, moving a virtual
environment or pulling shared settings.

```bash
skylos doctor                 # "Agent hooks" section
skylos doctor --format json   # checks.agent_hooks
```

Doctor checks each agent’s project and user settings separately. It lists
missing hooks and executables, and flags project hooks that could prevent
a Claude Code watch.

```
  Agent hooks
  OK  Claude Code: 9 of 9 hooks in .claude/settings.json (project) → /home/me/proj/.venv/bin/skylos
      Self-test (passed): pre-bash allowed `ls` (0.2 s) and blocked `cat .env` of a file with a token (0.2 s)
  FAIL Codex: ~/.codex/hooks.json (user): points at a missing Skylos executable /old/venv/bin/skylos; these hooks do nothing (they fall back to allow)
      Reinstall: skylos agent install-hooks --codex --user
  --  Cursor: not installed (optional: skylos agent install-hooks --cursor)
```

- **Degraded** means an unreadable config, missing executable, incorrect
  answer or self-test timeout over 10 seconds. Follow the reinstall command.
  Uninstalled hooks and watch warnings are informational.
- **Self-test** sends the `pre-bash` hook descriptions of `ls` and
  `cat .env` using a temporary file with a generated token. The hook
  should allow the first and block the second. Neither command runs.
- **Skipped or unchecked** can mean a custom command, a project executable
  tracked in Git or `pre-bash` disabled via `SKYLOS_HOOKS_DISABLE`.
  Doctor only runs the installer’s exact hook command, directly without a
  shell. It can’t tell whether the agent loaded or trusted the hooks.

## Claude Code PR watches

Claude Code can [refuse to start a `/steward` watch](https://code.claude.com/docs/en/ship-command-troubleshooting#a-tool-rule-or-hook-blocks-a-watch)
if `.claude/settings.json` contains a `PreToolUse` or `PermissionRequest`
shell hook. A commit pulled during a watch could change that file.
Both `skylos setup` and the default Claude install add a `Bash|PowerShell`
matcher. `SKYLOS_HOOKS_DISABLE=pre-bash` leaves it in place.

Start **outside any checkout**. This example uses
[uv](https://docs.astral.sh/uv/guides/tools/#installing-tools) with a pinned
version. Choose a release you trust.

```bash
uv tool install 'skylos==5.12.2'
skylos_bin="$(uv tool dir --bin)/skylos"
"$skylos_bin" agent install-hooks --claude --user --skylos-bin "$skylos_bin" --dry-run
```

Review the preview. Keep the executable and its environment outside the
checkout. Avoid a project `.venv`, a wrapper running `uv run` inside the
project or a bare `skylos` that the project’s `PATH` could redirect.

Choose **one** option below. Agree with your team before removing shared
hooks. Each teammate needs their own user copy of any hook you move.

### Move all Skylos hooks to your Claude Code user settings

```bash
"$skylos_bin" agent install-hooks --claude --user --skylos-bin "$skylos_bin"
```

This adds hooks to `~/.claude/settings.json` across projects. Existing
project hooks remain. In the same shell, go to the project root, review
the removal preview and then remove Skylos project hooks.

```bash
"$skylos_bin" agent install-hooks --claude --project --uninstall --dry-run
"$skylos_bin" agent install-hooks --claude --project --uninstall
git diff -- .claude/settings.json
```

### Keep the other checks in the project

Use the initial user preview. Copy only the `PreToolUse` group matching
`Bash|PowerShell` that runs `skylos hook pre-bash` into your user settings.
Preserve existing entries. Remove only that handler from project settings
and remove its group if empty. Doctor lists hooks in the other file as
missing when settings are split.

For either option, review `/hooks`. If the watch still fails, check for
other matching shell hooks. Running `skylos setup` or reinstalling project
hooks restores the project shell hook.

## Turn one hook off

Set `SKYLOS_HOOKS_DISABLE` in the agent’s environment. Choose one example.

```bash
export SKYLOS_HOOKS_DISABLE=pre-read          # keep the others
export SKYLOS_HOOKS_DISABLE=pre-bash,stop
export SKYLOS_HOOKS_DISABLE=all
```

To remove a single hook permanently, delete its `skylos hook <name>`
entry from the settings file.

## Uninstall

```bash
skylos agent install-hooks --uninstall            # add --user / --codex / --cursor to match the install
```

The installer removes only Skylos entries. Other hooks and settings stay.
