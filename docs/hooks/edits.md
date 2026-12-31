# Fix a blocked edit

[Agent hooks](../agent-hooks.md) / [Troubleshooting](troubleshooting.md)

`post-edit` checks lines the agent just wrote. The edit is already on disk.
Fix the reported issue and run the command in the message.

```bash
skylos hook recheck app.py
skylos hook recheck app.py --range 6:12
skylos hook recheck --session
```

Use the session command to check all files with open issues. The hint lists
up to five files, then switches to `--session`. It names the exact Skylos
executable when your PATH points to a different one.

| Exit | Meaning |
|---|---|
| `0` | No blocking findings remain in the checked scope. |
| `1` | A blocking finding remains. |
| `2` | Check the arguments, file paths and [standards policy](../agent-standards.md). |

`skylos verify` reports a broader set of findings and may still say
“needs review” after the hook passes.

## What blocks

Claude Code and Codex get up to ten items when an edit blocks. Cursor
records the result and reports it [when the agent stops](#when-the-agent-stops).
A clean edit produces no output.

```
Skylos found 2 issue(s) in the lines you just changed. Fix them before moving on:
- app.py:6 SKY-D212 Possible command injection (os.system): tainted input. -> Remove the unsafe sink or validate, escape, or parameterize the untrusted input.
- app.py:9 SKY-S101 Potential AWS secret access key detected -> Remove the hard-coded credential, load it from the environment or a secret manager, and rotate it if it was ever committed or shared.
Check again with: skylos hook recheck app.py
```

- **Secrets** (`SKY-S*`). Writing a key into a tracked file, including
  `.env.example`, blocks. A Git-ignored `.env*` file is exempt from this
  edit check. [Reading secrets](shell.md#file-reads) is checked separately.
- **Untrusted input reaching a dangerous operation** (SKY-D211, SKY-D212,
  SKY-D215, SKY-D216, SKY-D217, SKY-D230 and related rules). For example,
  a request parameter reaching a shell command can block.
- **Dangerous operations** include unsafe deserialization (SKY-D204, SKY-D205,
  SKY-D233), Trojan Source (SKY-D344), disabling TLS checks (SKY-D210,
  SKY-G210) or JWT verification (SKY-D232, SKY-D246). Nonconstant arguments
  to `eval`, `exec`, `os.system`, `shell=True` or `yaml.load` can also block.
- **Missing packages, versions, APIs or references** (SKY-D222, SKY-D224,
  SKY-D225, SKY-L012, SKY-L023) and [AI contract](../ai-hallucination-contracts.md)
  violations (SKY-A105).
- **Quality rules you require** with `skylos agent install-standards --enforce RULE_ID`.
  For the same rules across the project in CI, run `skylos agent check-standards .`.

Other findings are notes. Claude Code gets them as `additionalContext`.
Notes don't block `stop`.

### Why a helper may get a note

A generic `load(path)` helper that calls `open(path)` can trigger a finding
in `verify`. The hook looks for evidence of outside input before blocking
that path. In Python it checks the enclosing function for web routes, CLI
commands, MCP tools, `request.*`, `Request` parameters, `input()`,
`sys.argv`, `os.environ`, `os.getenv`, `sys.stdin` and `parse_args()`.
It follows simple assignments. Other languages use `security_evidence.source`.

## Which lines count?

| Agent | How Skylos identifies new lines |
|---|---|
| Claude Code | `structuredPatch` or the location of `new_string` |
| Codex | Added lines in `apply_patch` |
| Cursor | `edits[].new_string` |

Edit checks stay inside the project root. A file created with `Write`
counts in full. Findings on the same line are grouped. Existing issues
elsewhere and the effects of deletions, such as removing a check on
another line, can go unreported.

Python, JS/TS, Java, Go, PHP, Rust, Dart, C#, Kotlin, C++ and shell files
get the full `verify` checks. Config files such as YAML, JSON, TOML and
`.env` get the secrets scan. Edits made through shell commands don't get
a per-edit check. [Shell events](protocol.md) record changed files where
supported.

## When the agent stops

Skylos records the rule and a hash of the source line under the session ID
in `.skylos/agent-session.json`. It stores no source text in that identifier.
`stop` rechecks every file with an open issue, including unchanged files.
For example, defining a missing function in another module can fix a call.

Outstanding issues block the first stop. If the agent has already continued
and the same issues remain, Claude Code and Codex show a warning and let
it stop. Cursor sends no further follow-up for those issues.

### When tests run

Commit `[tool.skylos.done]` to enable [Done checks and tests](../done-gate.md#in-the-agent-loop).
A block includes the receipt path. On success Claude Code shows the test
count and receipt path. Codex and Cursor stay quiet.

A repeated stop reuses the same session's pass if the tree, policy and
Skylos version match and `.skylos/receipts/latest.json` is still that receipt.
The recorded edits are rechecked. No new receipt is written. Look for
`done_reused: true` in the [log](troubleshooting.md). Any change or a
failed or unfinished result triggers fresh checks.
