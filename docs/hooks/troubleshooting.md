# Troubleshoot agent hooks

[Agent hooks](../agent-hooks.md) / [Check the installation](install.md#check-the-hooks)

| Symptom | First check |
|---|---|
| Nothing happens | Run `skylos doctor`. Check which executable each hook calls and whether your client has loaded the hooks. |
| An edit still blocks | Run [`skylos hook recheck --session`](edits.md). Check the reported files and standards policy. |
| A command needs approval | Review [package sources](packages.md) and [agent settings](config.md). |
| A check was skipped | [Read the log](#read-the-log) and look for [runtime errors](#when-skylos-cant-check-an-action). |
| The first edit is slow | [Warm the project cache](#speed-up-the-first-edit). |

## Read the log

Run `skylos agent recap` for a summary. In a Git project, each call appends
a JSON line to `.skylos/hook.log`. It includes the time, event, client,
outcome, counts and duration. It excludes file contents, secrets and shell
commands. The log rotates at 512 KB.

`pre-bash` outcomes are `skip`, `pass`, `ask`, `note` (allowed by policy),
`block` and `block-bypass`. Counts include `packages`, `findings`, `direct`,
`unverified` and `bypasses`.

Outside a Git repository, `--user` hooks store the log, session state and
analyzer caches in `$XDG_CACHE_HOME/skylos/projects/<hash>/`.
`XDG_CACHE_HOME` defaults to `~/.cache`.

## When Skylos can't check an action

A runtime error can let an action proceed unchecked. Examples include
malformed input, an analyzer crash or a busy lock. The warning names the
exception type and omits its message.

```
Skylos could not check this edit: internal error (RuntimeError). It was allowed without a check.
```

- **Claude Code** shows `systemMessage`. The agent also gets
  `additionalContext` for `pre-read`, `pre-bash` and `post-edit`.
  The usual permission prompt still applies.
- **Codex** shows `systemMessage`.
- **Cursor** sends the warning to stderr in the Hooks output channel.

Skylos records these actions in `.skylos/cache/hook-fail-open.json`.
At `stop` it shows a nonblocking summary once.

```
3 actions were not checked by Skylos because it errored. They were allowed without a check:
- edit: internal error (RuntimeError) (2 times)
- command: internal error (OSError)
```

Some failures are silent. Check [`SKYLOS_HOOKS_DISABLE`](install.md#turn-one-hook-off),
the hook name and the executable path. The installer wraps commands so
a missing or broken executable lets work continue without a check.

An invalid [standards policy](../agent-standards.md) gives Claude Code
and Codex a repair message after an edit. All three agents report it at
`stop`. The manual recheck exits `2`.

## Timeouts

All three clients treat a timeout as nonblocking.

| Event | Timeout |
|---|---|
| `pre-read` | 15 s |
| `session-start`, `pre-edit`, `pre-bash`, `post-bash`, `post-failure` | 30 s |
| `post-edit` | 120 s |
| `stop` | 9,060 s |

The stop budget allows 3,600 seconds for tests, 1,800 each for mutation
checks, base reruns and type checking, and 60 to save the receipt.
Without committed [Done settings](../done-gate.md#settings), `stop`
only rechecks recorded findings.

## Speed up the first edit

`post-edit` checks the edited file against the project's modules. Build
the index before a session in a large repository.

```bash
skylos agent warm-cache
```

Skylos caches module details in `.skylos/cache/module-facts.json`.
It reuses an entry while the file size, mtime, ctime, inode, module name
and resolved imports match. Changing Skylos or Python rebuilds the index.
The edited file itself still gets a full analysis.

Installed package metadata stays in memory for the analysis session.
It depends on interpreter and environment directory metadata. Changes
invalidate it. Repository cache files can't supply installed package mappings.

After upgrading, reinstall with `pip install -U skylos` or `pip install -e .`
for a source checkout. The hook entry point can then start without loading
the rest of the CLI.

## Latency

These are historical measurements on an Apple Silicon laptop with Python
3.14. Each row summarizes ten `skylos hook` subprocess runs. The p50 column
is the median and p95 is the 95th percentile.

| Hook | Target | p50 | p95 |
|:---|:---|---:|---:|
| `post-edit` | 13-line Python file in a small project (fails: injection) | 0.54 s | 0.68 s |
| `post-edit` | 25-line file inside the Skylos repo (~1,300 Python files), warm index | 1.14 s | 1.21 s |
| `post-edit` | 330-line file inside the Skylos repo, warm index | 1.30 s | 1.49 s |
| `post-edit` | 60-line file with 14 security findings (blocking policy applied) | 0.61 s | 0.71 s |
| `post-edit` | same file, first run with no index (one-time) | 5.7 s | 6.5 s |
| `pre-read` | small file containing secrets (blocked) | 0.11 s | 0.11 s |
| `pre-bash` | unrelated command (`ls -la`) | 0.08 s | 0.08 s |
| `pre-bash` | `pip install requests fastapi` (registry answers cached) | 0.29 s | 0.40 s |
| `stop` | one edited file, unchanged since post-edit | 0.09 s | 0.14 s |

### Install hook comparison

On 13 October 2026, warm-cache runs alternated between install hook v2 and
the previous release. Load averaged 10–30, so use these measurements to
compare versions on that machine.

| `pre-bash` command | new p50 / p95 | previous p50 / p95 |
|:---|---:|---:|
| `ls -la` (unrelated) | 0.30 s / 0.39 s | 0.32 s / 0.39 s |
| `pip install requests fastapi` | 0.95 s / 2.59 s | 0.88 s / 2.40 s |
| `npx -y cowsay hi` (newly checked) | 0.84 s / 1.64 s | 0.40 s / 0.49 s (not checked) |
| `uvx ruff check .` (newly checked) | 0.78 s / 1.64 s | 0.41 s / 0.51 s (not checked) |
| `npx tsc --noEmit` (local binary) | 0.48 s / 0.68 s | 0.54 s / 0.72 s |
| `pip install -r requirements.txt` | 0.49 s / 0.74 s | 1.70 s / 2.17 s |
| `npm install github:cline/cline#b181e0` (asks) | 0.38 s / 0.43 s | 1.14 s / 1.22 s (not checked) |
| `git commit --no-verify -m x` (blocked) | 0.39 s / 0.54 s | 0.43 s / 0.55 s (not checked) |

Local binaries, manifests, Git sources and Git hook checks skip the registry
checker when they need no registry lookup.
