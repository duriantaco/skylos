# Supply-chain checks

[Agent hooks](../agent-hooks.md) / [Shell commands](shell.md)

[Blocked installs](#why-was-the-install-blocked) · [Settings](#configure-checks) · [Lockfiles](#lockfiles-and-requirements-files) · [Limits](#limits)

For direct PyPI and npm installs, `pre-bash` checks the version the
package manager would fetch. [Lockfile entries](#lockfiles-and-requirements-files)
get the malware check only. See [package installs](packages.md) for
missing names, registry choices and approval prompts.

## Why was the install blocked?

| Reason | What to do |
|---|---|
| Known malware | Avoid the flagged version, even if the registry has already removed it. |
| Release under 48 hours old | Wait for the cooldown or review the suggested older version with no malware report. |
| Lost npm provenance | Review the suggested earlier release with a provenance attestation. |
| Little registry history | Verify the publisher and package. Add the reviewed name to `approved_packages` if appropriate. |

### Malware

Skylos sends fresh OSV `querybatch` requests. It checks for a `MAL-*` ID
or alias, `malicious-packages-origins` or CWE-506. Withdrawn records don't
count. Ordinary CVEs appear in `skylos . -a` and don't block installs.

If OSV doesn't answer, Skylos tries the installed ca9 feed. Refresh it
with `ca9 feed update`. Without either source, the hook applies
[`on_unverified`](packages.md#unverified-installs).

### Release age and provenance

- **npm** uses `latest`, the selected tag (`--tag`, `NPM_CONFIG_TAG` or
  `.npmrc` `tag=`) or the version matching the range. Loss of provenance
  blocks only when earlier versions had it. An unavailable provenance
  lookup alone doesn't block.
- **PyPI** uses the newest matching final release, skipping yanked versions.
  It respects `--pre`, `PIP_PRE`, `--prerelease allow` and pins in
  constraints files (`-c`, `PIP_CONSTRAINT`, `UV_CONSTRAINT`). An unreadable
  constraint leaves the install unverified.

If the installed `ca9.api` lacks these checks, the hook reports that it
couldn't verify the install. Upgrade with `pip install -U ca9`.

## Configure checks

Use the project root's `pyproject.toml`. Replace the example patterns
with package names served by your declared registry.

```toml
[tool.skylos.supply_chain]
block_malware = true
min_release_age_hours = 48
check_provenance = true
internal_packages = ["acme-*", "@acme/*"]
```

Setting `block_malware = false` routes malware reports through
`on_unverified`, which asks by default. Zero hours disables the cooldown.
`check_provenance` applies to npm. See [package history and scan settings](../dependency-scanning.md#supply-chain-checks)
for the separate check on new or rarely published package names.

## Lockfiles and requirements files

| Tool | Commands that can read locked packages |
|---|---|
| npm | `npm ci` and `npm install` with or without package names |
| pnpm, Yarn, Bun | `pnpm install`, `pnpm add`, `yarn`, `yarn add`, `bun install`, `bun add` |
| uv | `uv sync`, `uv run`, `uv add`, `uv remove`, `uv pip sync` |
| Poetry and Pipenv | `poetry install`, `poetry add`, `pipenv sync`, `pipenv install` |
| pip | `pip install -r requirements.txt`, including nested files |

The malware check covers named, versioned entries even from mirrors or
private indexes. Entries matching `internal_packages` on a declared
registry stay private. For requirements files, only an exclusive private
`--index-url` keeps those names off OSV. `--extra-index-url` leaves the
public index in use. Examples such as `--index-url https://pypi.org/simple`
and `--extra-index-url https://download.pytorch.org/...` still get checked.
A constraint pin supplies the version for an unpinned requirement.

The [direct source policy](packages.md#direct-sources) covers `name @ url`,
`git+...`, URL lines, `pip install -r https://...` and lockfile archives,
Git sources or URLs from unfamiliar hosts.

A missing lockfile normally leaves the command free to run. If an earlier
command could rewrite a lockfile, manifest, requirements file or included
file, Skylos reports the install as unverified. Run the update separately.
Examples include `curl -o`, `cp`, `mv`, `tee`, `>`, `sed -i`, `git checkout`,
`git pull`, `patch`, `unzip` and `tar`. Read-only commands like `cat`,
`grep` and `git diff` count only with redirection.

## Cloud policy

A synced `supply_chain` policy in `.skylos/config.yaml` can tighten local
settings. Cloud's `trusted_registries` or `private_registries` lists replace
the project's registry lists when supplied. When Cloud requires malware
checks, `hooks_allow_packages` still skips existence, age and provenance
checks but no longer skips malware checks.

## Limits

- The install check has **20 seconds** including registry queries, within
  the hook's 30-second timeout. It checks up to **5,000 packages per
  lockfile**. Unchecked entries count as unverified.
- Use text `bun.lock`. Binary `bun.lockb` is unsupported. Global installs
  like `npm i -g` and `uv run --no-sync` skip the project lockfile.
- `go mod download` and `package.json` ranges without a lockfile are
  outside this check. Use `skylos . -a` or `skylos done` for manifests.
- Skylos can't follow shell aliases, functions, hidden file writes,
  lifecycle scripts, installs inside scripts or PEP 723 inline dependencies.
  Cargo, Gem, Composer and Conda installs are outside this hook.
