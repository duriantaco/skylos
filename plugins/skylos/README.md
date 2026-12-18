# Skylos for coding agents

Ask your agent to check the code it changed and show the evidence. The
plugin uses the [Skylos CLI](https://github.com/duriantaco/skylos) in your
local checkout. These checks need no Skylos account, API key or MCP server.

| In Claude Code | What to ask in any supported client |
| --- | --- |
| `/skylos:scan` | Scan this project for dead code, security issues and secrets. |
| `/skylos:verify` | Check my uncommitted changes for broken imports and invalid calls to local APIs. |
| `/skylos:done` | Run the tests and check whether the change weakened any checks. |
| `/skylos:guardrails` | Preview optional hooks for Claude Code or Codex. |

## Install

Use Python 3.11 or newer. Install the CLI in an environment your agent
can access and check that `skylos` is on its PATH. The commands below
were tested with Skylos 5.12.2.

```sh
uv tool install skylos
skylos --version
```

Choose your client, then start a new agent session in the project you
want to check. To install from a local Skylos checkout, run the commands
from its root and replace `duriantaco/skylos` with `"$PWD"`.

### Claude Code

```sh
claude plugin install skylos --marketplace duriantaco/skylos
```

### Codex

```sh
codex plugin marketplace add duriantaco/skylos
codex plugin add skylos@skylos
```

### Antigravity

Run from the root of a Skylos checkout.

```sh
agy plugin install ./plugins/skylos
```

## What runs

Installing the plugin adds four skills. It leaves your project files and
hooks alone. The scan command disables report uploads. Verification can
look up dependencies on public package registries. Ask for an offline
review to omit those lookups.

**Done runs project tests** and writes a receipt under `.skylos/receipts/`.
Use it on trusted code. Ask for a static scan when reviewing an unfamiliar
repository. Your agent may include command output in its conversation.

Automatic hooks are optional and installed separately. Preview them before
changing settings. Removing the plugin leaves separately installed hooks
in place. See the [hook guide](https://github.com/duriantaco/skylos/blob/main/docs/agent-hooks.md)
for supported clients, scopes and removal.
