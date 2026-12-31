# MCP servers and agent settings

[Agent hooks](../agent-hooks.md) / [Package checks](packages.md)

[Server decisions](#why-was-an-mcp-server-blocked) · [Config files](#which-files-are-checked) · [Prompt warnings](#session-start) · [Harden settings](#harden-agent-settings)

## Why was an MCP server blocked?

An unpinned server such as `npx -y pkg` or `uvx pkg` can fetch a different
release on the next launch. Review the suggested version and pin the package, for example
`claude mcp add x -- npx -y some-mcp@1.4.2`. The pin applies to that
package. Its dependencies can still change.

| Server | Decision |
|---|---|
| Exact package version like `pkg@1.4.2` or `pkg==2.1.0` | Run [install checks](supply-chain.md) for existence, malware, release age and npm provenance. Block failed checks. |
| No exact version, including `@latest`, `@^1` or `uvx --from pkg tool` | Check today's version and block. If too new, suggest the newest older version without a malware report. |
| Git or URL source, untrusted registry, image without a digest, unknown launcher | Ask under `direct_source` or `on_unverified`. |
| Project script like `node ./server.js` or installed module like `python -m pkg` | Allow. No download is needed. |
| Remote server (`--transport http` or `"url"`) | Allow with a note. Plain `http://` to a nonlocal host gets “could not verify”. |

**Codex blocks when a check needs approval.** Its hook can't ask you.

Skylos unwraps `timeout`, `sudo`, `nohup`, `env`, `nice`, `time`, `stdbuf`
and `sh -c`. The ca9 parser handles `npx`, `npm exec`, `pnpm dlx`, `yarn dlx`,
`bunx`, `uvx`, `uv tool run`, `pipx run`, `docker run` and `cmd /c`.

- Review `--registry`, `--index-url` and variables in `env` or `-e` such as
  `npm_config_registry`, `PIP_INDEX_URL` and `UV_INDEX_URL`. A custom
  registry outside [`trusted_registries`](packages.md) needs approval.
- Skylos asks about wrappers that start several programs, inline code
  (`node -e`, `python -c`), `uv run --with` and programs outside the project.
  Scripts in hidden home folders and vendor look-alikes also need review.
  Malware still blocks.

If every MCP addition and config edit says “could not verify”, check that
ca9 supports `ca9.api.agent_config` and `parse_mcp_server`. Upgrade with
`pip install -U ca9`.

## Which files are checked?

| Location | Files |
|---|---|
| Project and home | `.claude/settings.json`, `.claude/agents/*.md`, `.cursor/mcp.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `.codex/config.toml`, `.gemini/settings.json` |
| Project only | `.mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json`, `.claude/settings.local.json` |
| Home only | `~/.claude.json` for the user and each project |

`pre-edit` compares the current and proposed contents using ca9. It reads
JSON with comments and trailing commas. Duplicate keys need approval.
Cursor has no `pre-edit` hook. Check [the next prompt](#session-start).

### Shell commands

`pre-bash` checks `claude mcp add`, `codex mcp add` and `gemini mcp add`.
It handles environment prefixes, `bash -c`, `npx @anthropic-ai/claude-code`,
Claude's `add-json`, `-s` or `--scope`, `--transport`, `-e KEY=V`, `--`
before the command and global options like `--debug` or Codex's `-c k=v`.

Skylos asks before the following actions.

- Importing with `add-from-claude-desktop` or choosing the program at runtime.
- Running `claude plugin install`, `claude plugin marketplace add` or
  `gemini extensions install` or `gemini extensions link`.
- Writing a config through the shell when the final content is unknown.
  This includes redirects, `tee`, `sponge`, globs, `cp`, `mv`, `rsync`,
  `curl -o` or `-O`, `wget`, inline code, `sed -i` and `perl -i`.
- Restoring config paths with `git checkout` or `git restore`, applying
  patches that touch them or can't be read (`git apply`, `git am`, `patch`),
  and extracting archives with `tar x` or `unzip`.

This check allows `cat`, `jq`, `git diff`, `git add` and plain branch
switches. [Other shell checks](shell.md) still apply.

### Settings that need approval

- **Automatic commands** include hooks, agent frontmatter hooks and MCP
  servers, Codex `notify`, VS Code `folderOpen`, and Claude's `statusLine`,
  `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport` and `otelHeadersHelper`.
- **Environment changes** include `PATH`, `BASH_ENV`, `PYTHONPATH`,
  `NODE_OPTIONS`, `LD_*`, `DYLD_*`, `CLAUDE_CODE_SHELL_PREFIX`, `HTTPS_PROXY`,
  `HTTP_PROXY`, registry variables, `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL`.
- **Plugins and servers** include `enabledPlugins`, `extraKnownMarketplaces`,
  `enabledMcpjsonServers` and `enableAllProjectMcpServers: true`.
- **Hook changes** include removing a Skylos hook, changing its event or
  matcher, shortening its timeout, `disableAllHooks: true` or an agent
  running `skylos agent install-hooks --uninstall`. Other removals are allowed.

Skylos recognizes its own hooks by the exact command written by
`skylos agent install-hooks` on this machine. The executable must be the
running console script or `skylos` on PATH, outside project and temporary
directories. Settings must leave PATH and loader variables alone.
Project symlinks, extra commands and `python -m skylos.entry` don't qualify.
[SKY-D365](../agent-config-and-publish-rules.md) uses the same rule without
the machine-specific check.

## Session start

With [Done configured](../done-gate.md#in-the-agent-loop), `session-start`
records the starting checkout on the first prompt. Later prompts keep that
baseline so existing changes aren't attributed to the agent.

At each prompt, `session-start` reports unchecked changes to servers,
commands, code-loading settings, Skylos hooks and duplicate keys. These
can come from Cursor, shell edits, another program or a branch switch.
Only the exact change Skylos checked is exempt once it lands.

The first run records a snapshot in `.skylos/cache/agent-configs.json`.
It stores names and hashes only. Commands, URLs and environment values
stay out of the snapshot.

Once per session, hourly or when a server changes, Skylos rechecks what
each server would run today. It reports malware, releases inside the
cooldown and missing packages. Clean unpinned servers get no repeat
warning. Servers left unchecked after eight seconds count as unverified.

Warnings never block a prompt. Claude Code shows them to you and the agent.
Codex shows them only to you. In Cursor, check the Hooks output channel.

## Harden agent settings

```bash
skylos agent harden            # Preview the settings
skylos agent harden --offline  # Skip version lookups
skylos agent harden --write    # Confirm changes in a terminal
```

Review the preview first. After you answer `y` in an interactive terminal,
`--write` adds missing list entries and preserves unrelated keys in three
JSON files. The agents enforce these settings.

| File | Proposed settings |
|---|---|
| `~/.claude/settings.json` | Deny reads of `~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.npmrc`, `~/.pypirc` and `~/.claude.json` through `permissions.deny` and sandbox `credentials.files`. Set `failIfUnavailable: true` and `allowUnsandboxedCommands: false`. |
| `.claude/settings.json` | Deny `Read(./.env)` and `Read(./.env.*)`. List approved MCP commands and URLs in `allowedMcpServers`. |
| `.cursor/sandbox.json` | Set `"readBoundary": "workspace"` so Cursor 3.23+ asks before reading outside the project. |

**Codex is preview only.** The suggested `~/.codex/config.toml` sets
`sandbox_mode = "workspace-write"`, `approval_policy = "on-request"`
and disables network access. Codex can still read `~/.ssh`. Skylos
generates no version-pinned MCP allowlist for Codex or Cursor.

### Claude Code limits

- `Read` rules cover file tools and recognized file commands. Python or
  Node scripts can still read files. The sandbox covers shell commands.
  Hooks, MCP servers, the status line and `apiKeyHelper` run outside it.
- `allowedMcpServers` matches exact `serverCommand` or `serverUrl` entries,
  even for servers added in other scopes. Update the MCP config to match
  the suggested pin. Skylos checks malware and release age before pinning
  and explains omissions. It excludes wrappers, inline code and programs
  outside the project.
- Anyone who can edit project settings can widen this list. Binding it
  requires an administrator to set it in managed settings with
  `allowManagedMcpServersOnly`.
