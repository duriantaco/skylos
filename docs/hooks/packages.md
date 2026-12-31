# Package installs and one-shot runners

[Agent hooks](../agent-hooks.md) / [Shell commands](shell.md)

[Approval settings](#configure-approval) · [Private registries](#private-registries) · [Package exceptions](#package-exceptions) · [Supported commands](#supported-commands)

Before an install, `pre-bash` checks the packages the command would fetch.
Start with the reason in the agent's message.

| What happened | What to do |
|---|---|
| Missing package, missing version or one-edit look-alike of a popular name (SKY-D222, SKY-D225) | Check the spelling and version. If it's private, [check the registry](#private-registries). |
| Malware, recent release, missing npm provenance or little package history | [Review the version and publisher](supply-chain.md). |
| Git, URL, archive or unfamiliar registry | Verify the source before approving. See [`direct_source`](#direct-sources). |
| Skylos couldn't verify the install | Check connectivity, use explicit names and split large commands. See [`on_unverified`](#unverified-installs). |
| An install such as `npm ci` or `uv sync` failed | [Check the lockfile](supply-chain.md#lockfiles-and-requirements-files). |

## Configure approval

Set these options in the project root's `pyproject.toml`. Replace the
example registry names with your own.

```toml
[tool.skylos.hooks]
direct_source = "ask"
on_unverified = "ask"
block_hook_bypass = true
trusted_registries = ["https://pypi.corp.example/simple", "npm.corp.example"]
```

Both install policies accept `"ask"`, `"deny"` or `"allow"`. Invalid values
revert to the default and appear in the message. The stricter policy wins
if both apply. Blocking findings take precedence. `block_hook_bypass`
controls the separate [Git check](shell.md#git-hooks).

- **Claude Code** prompts even in auto mode. The agent sees the reason in
  `additionalContext`. An unattended `-p` run denies the request.
- **Cursor** sends `permission: "ask"` with `user_message` and `agent_message`.
  If your client runs without prompting, set both policies to `"deny"`.
- **Codex** denies `ask` requests because its `PreToolUse` can't prompt.

`deny` blocks the command. `allow` keeps the normal permission flow and
displays a warning through `systemMessage` in Claude Code and Codex, or
the Hooks output channel in Cursor.

### Direct sources

`direct_source` covers Git repositories, URLs, wheels, tarballs, archives
outside the project and archives downloaded in the same command. A GitHub
commit hash can refer to a fork even when the URL names the parent repo.

Untrusted registry overrides also qualify, including `--index-url`,
`--extra-index-url`, `-i`, `-f URL`, `--registry`, `--@scope:registry=`,
`PIP_INDEX_URL`, `UV_INDEX_URL`, `NPM_CONFIG_REGISTRY`, `GOPROXY` and
`GOSUMDB=off` on the command line.

### Unverified installs

`on_unverified` covers timeouts, HTTP 429 or 5xx responses, and names the
hook can't resolve, such as `pip install $PKG`, `xargs npm i` or `npx $(...)`.
It also applies beyond 25 packages per command and to install or Git
commands longer than 16,384 characters, excluding here-document bodies.
[Time and lockfile limits](supply-chain.md#limits) apply too.

## Private registries

`trusted_registries` matches a host and any supplied path prefix.
A trusted registry specified on the command line skips public registry
and OSV queries. A pin from an untrusted override still gets a malware
check. Public mirrors such as `registry.yarnpkg.com`, `registry.npmmirror.com`
and common PyPI mirrors get the usual checks.

| Tool | Settings Skylos reads |
|---|---|
| npm tools | `registry=` and `@scope:registry=` in `.npmrc` from the working directory up to the project root, `~/.npmrc` and `npm_config_registry` |
| pip, pipx, pipenv | `PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `pip.conf` and `pip.ini` |
| uv | `UV_*INDEX*`, `uv.toml` and `[tool.uv]` |
| Poetry and PDM | `[[tool.poetry.source]]` or `[[tool.pdm.source]]` for the active tool |
| Go | `GOPROXY`, `GOPRIVATE` and `GONOPROXY` in the environment or `go env -w` |

- Scoped npm names with their own registry stay off npmjs.org. Trusted
  scopes pass. Other scopes use `on_unverified`. `GOPRIVATE` modules pass
  without a public proxy query.
- If a configured alternative could supply a missing public package or
  version, a trusted registry can explain it. Otherwise Skylos asks by
  default. It still checks for look-alikes.
- For a publicly available package and a declared alternative, the usual
  checks apply unless the name matches `internal_packages`. For an
  undeclared alternative, Skylos checks pinned versions for malware and
  reports gaps in the checks. See [Cloud policy](supply-chain.md#cloud-policy).

### Package exceptions

For internal names or intentional look-alikes, add exact names in
`pyproject.toml`. These exceptions skip package checks unless Cloud
requires the malware check.

```toml
[tool.skylos]
hooks_allow_packages = ["internal-pkg", "npm:my-reactt"]
```

Optional prefixes are `npm:`, `pypi:`, `go:` and `jsr:`. PyPI uses PEP 503
normalization (`Foo_Bar` matches `foo-bar`). Other ecosystems ignore case
but preserve punctuation. Popular packages and known neighbors like
`preact` and `pyaml` are exempt from look-alike findings.

## Supported commands

| Tool | Installs and runners |
|---|---|
| pip | `pip install`, `pip3`, `pip3.12`, `python -m pip install`, `pip download`, `pip wheel` |
| uv | `uv pip install`, `uv add`, `uv tool install`, `uv tool run`, `uvx`, `uv run --with` |
| Other Python tools | `poetry add`, `pdm add`, `pipenv install`, `pipx install`, `run` and `inject` |
| npm | `install`, `i`, `add`, `install-test`, `exec`, `x`, `init`, `create`, `pack <spec>` and `npx` |
| pnpm | `add`, `install <pkg>`, `dlx`, `create` and `pnpx`, including `corepack pnpm` |
| Yarn | `add`, `global add`, `dlx`, `create` and `yarn workspace <ws> add` |
| Bun | `add`, `install <pkg>`, `x`, `create` and `bunx` |
| Deno | `run`, `install` and `add` with `npm:` or `jsr:`, plus `deno add @scope/name` |
| Go | `go get`, `go install` and `go run pkg@version` |

Skylos follows pipes, command chains, line continuations, environment
assignments, `export`, `sudo`, `env`, `timeout`, `xargs`, `bash -c`, `eval`
and `$(...)`. It reads pins, scopes, aliases (`foo@npm:bar@1`), extras,
PEP 508 markers and multiple packages. `npm create foo` fetches `create-foo`.

Options such as `npx -y --package=foo bar`, `uvx --from foo bar`,
`pip install -U -r reqs.txt pkg` and `pnpm --filter web add x` are supported.
Arguments after a runner's package belong to the program.

Local installs such as `pip install -e .`, in-project archives, `workspace:`,
`file:`, `link:`, `pip install --no-index` and `npx --no` can run without
a registry check.
So can `npx` for a project bin, a command in `node_modules/.bin` here
or in a parent directory, or a global npm bin.

Skylos saves registry results in `.skylos/cache/dependency_versions.json`
and retries inconclusive queries. For PEP 440 local versions like
`torch==1.11.0+cu113`, it checks the public version `1.11.0`.
