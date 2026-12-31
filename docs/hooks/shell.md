# File reads and shell commands

[Agent hooks](../agent-hooks.md) / [Troubleshooting](troubleshooting.md)

For a blocked install, see [package checks](packages.md). For changes to
an MCP server or a startup command, see [agent settings](config.md).

## File reads

`pre-read` scans the requested file for secrets, including test files.
Claude Code uses `Read` and Cursor uses `beforeReadFile`. Codex reads
through the shell, so its checks run in [`pre-bash`](#shell-output).

If a read is blocked, the message identifies the file, line numbers and
secret type without showing the value. If you only need part of the file,
Claude Code can use `offset` and `limit` to request lines without the secret.
Skylos skips binary files and files larger than 2 MB.

The [edit check](edits.md#what-blocks) allows keys in a Git-ignored `.env*`
file. Reading those keys into a conversation can still be blocked.

## Shell output

`pre-bash` checks what a recognized command would print from files or
environment variables. It scans up to 2 MB per command, prioritizing
`.env` files. A block identifies the file and lines or the variable name.

| Input | What Skylos follows |
|---|---|
| Files | `cat`, `less`, `nl`, `head`, `tail`, `grep`, `rg`, `ag`, `sed`, `awk`, `cut`, `base64`, `xxd`, `sort` and `diff` |
| Directory searches | `grep -r` and `rg` or `ag` with `--hidden` for `.env*` files. The latter two still respect Git ignores. |
| Variables | `env`, `printenv`, `export -p`, `declare -p`, `set`, `echo` and `printf`, including values loaded earlier in the command |
| Shell syntax | Input redirection, here strings, globs, braces, directory changes, command substitution, loops, `bash -c` and `eval` |

Skylos applies supported output filters before scanning. For example,
`sed -n '1,200p' app.py` selects the first 200 lines. `grep -c` counts
matches and `cut -d= -f1 .env` selects names. Loading an environment file
without printing its contents doesn't by itself trigger a block.

### Limits

Shell analysis covers common commands and simple filters. Skylos can't
predict arbitrary program output or follow every pipe. It can miss
indirect file reads, commands in scripts, copies, Git objects and generated
configuration. Both read checks are limited to files the secrets scanner
supports. Use [native permissions](config.md#harden-agent-settings) to
restrict access to credential files.

## Git hooks

With [`block_hook_bypass = true`](packages.md#configure-approval), the
default, Skylos blocks commands that would skip an installed, executable
Git hook. The message names the affected hooks. Fix the issue they reported
or tell the user why the hook failed.

To find the active directory, run `git rev-parse --git-path hooks`.
Skylos follows `core.hooksPath`, including Husky's `.husky/_`. Husky
also needs the corresponding `.husky/<hook>` script.

| Check | What can trigger a block |
|---|---|
| Git flags | `--no-verify` and abbreviations such as `--no-veri` on commit, merge, pull, push, rebase and am. Short `-n` also counts on commit and am, including option groups. |
| Hook directory | Pointing `core.hooksPath` at a directory without hooks via `-c`, `--config-env`, `GIT_CONFIG_COUNT` with `GIT_CONFIG_KEY_<n>`, or `GIT_CONFIG_PARAMETERS` |
| Persistent changes | Setting an empty hook path, `git config --unset core.hooksPath` for an active override, or defining an alias that skips verification |
| Hook files | Removing an active hook or its execute permission |

### Hook managers

Skylos checks environment switches on Git commands when the corresponding
manager is in use. It looks for repository settings, the active directory
or an installed hook script naming the manager. This applies to a command
prefix and to an export earlier in the same command.

| Manager | Settings | Switches |
|---|---|---|
| Husky | `.husky/` | `HUSKY`, `HUSKY_SKIP_HOOKS` |
| pre-commit | `.pre-commit-config.yaml` | `SKIP`, `PRE_COMMIT_ALLOW_NO_CONFIG` |
| Overcommit | `.overcommit.yml` | `SKIP`, `OVERCOMMIT_DISABLE` |
| Lefthook | `lefthook.yml` and related names | `LEFTHOOK`, `LEFTHOOK_EXCLUDE` |
| simple-git-hooks | `.simple-git-hooks.json` or `package.json` | `SKIP_SIMPLE_GIT_HOOKS` |

The check applies only when a hook would actually be skipped. For example,
a CI step that skips hook installation during `npm ci` doesn't skip a
Git check on a commit.
