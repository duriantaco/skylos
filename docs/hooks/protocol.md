# Hook events and JSON responses

[Agent hooks](../agent-hooks.md) / [Troubleshooting](troubleshooting.md)

Each installed hook exits `0`. The client reads the decision from JSON on
standard output. The manual [`skylos hook recheck`](edits.md) command uses
exit codes.

## Events by client

| Skylos | Claude Code | Codex | Cursor |
|---|---|---|---|
| `session-start` | `UserPromptSubmit` | `UserPromptSubmit` | `beforeSubmitPrompt` |
| `pre-read` | `PreToolUse` on `Read` | — | `beforeReadFile` |
| `pre-bash` | `PreToolUse` on shell | `PreToolUse` on shell | `beforeShellExecution` |
| `pre-edit` | `PreToolUse` on edit | `PreToolUse` on edit | — |
| `post-edit` | `PostToolUse` on edit | `PostToolUse` on edit | `afterFileEdit` |
| `post-bash` | `PostToolUse` on shell | `PostToolUse` on shell | — |
| `post-failure` | `PostToolUseFailure` on edit or shell | — | — |
| `stop` | `Stop` | `Stop` | `stop` |

- **Claude Code** matches `Bash` and `PowerShell` for shell commands,
  and `Edit`, `Write` and `MultiEdit` for edits. Two failure handlers
  cover the two groups.
- **Codex** matches `Bash` for shell commands and `apply_patch`, `Edit`
  and `Write` for edits. It has no separate read hook.
- **Cursor** uses the named events above. Skylos doesn't use Cursor's
  generic `preToolUse` or `postToolUse` events or Codex MCP-tool events.

`pre-edit` also captures the file for `skylos provenance`. `post-bash` and
`post-failure` record files changed by commands or partial tool calls.
Lines from those events stay unattributed.

## Before a tool runs

### Claude Code and Codex

For an ordinary allowed action, Skylos sends no output. The client's normal
permission prompt still applies. A blocked action gets this response.

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "..."
  }
}
```

When [package policy](packages.md#configure-approval) requires approval,
Claude Code receives `"ask"` with a reason and `additionalContext`.
Codex doesn't support `"ask"` here, so Skylos denies the action.

For an install explicitly allowed by policy, Skylos sends `systemMessage`
without a `permissionDecision`. Claude Code also gets `additionalContext`
under `hookSpecificOutput`.

### Cursor

A permission hook must return JSON. Empty output can block the action.

| Result | Output |
|---|---|
| Allow | `{"permission":"allow"}`. Policy notes go to stderr. |
| Deny a file read | `{"permission":"deny","user_message":"..."}` |
| Deny a command | `{"permission":"deny","user_message":"...","agent_message":"..."}` |
| Ask about a command | `{"permission":"ask","user_message":"...","agent_message":"..."}` |

## Prompts, edits and stopping

- **Prompt.** On the first prompt, Claude Code gets up to six lines about
  blocking checks, PR rules and the command `skylos done --base <base>`.
  It uses the same base as `skylos open`. Skylos sends these instructions
  as `hookSpecificOutput.additionalContext` with `hookEventName`
  set to `UserPromptSubmit`. Codex gets no such instructions. Cursor gets
  `{"continue":true}`. [Config warnings](config.md#session-start) can appear
  at any prompt.
- **Edit.** A clean edit produces no output. Blocking findings give Claude
  Code and Codex `{"decision":"block","reason":"..."}`. Notes go only to
  Claude Code as `additionalContext` for `PostToolUse`. Cursor gets no
  immediate feedback.
- **Stop.** Open issues give Claude Code and Codex the same block response.
  Cursor gets `{"followup_message":"..."}`. A clean stop returns `{}`.
  A passing Done run adds a `systemMessage` for Claude Code.

See [runtime errors](troubleshooting.md#when-skylos-cant-check-an-action)
for unchecked actions.

## Client references

[Claude Code](https://code.claude.com/docs/en/hooks) ·
[Codex](https://developers.openai.com/codex/hooks) ([current docs](https://learn.chatgpt.com/docs/hooks)) ·
[Cursor](https://cursor.com/docs/agent/hooks)
