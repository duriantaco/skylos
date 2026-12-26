# Configuration & Repo Conventions

When Skylos flags code that is genuinely live or exempt by design in your
repository — such as a custom plugin folder, an internal decorator registry, a
standalone demo module, or a local developer CLI tool — **do not sprinkle
dozens of `# skylos: ignore` comments across your codebase**.

Instead, declare your repository's conventions once in `pyproject.toml` (under
`[tool.skylos...]`) or in a standalone `skylos.toml` / `.skylos.toml` (same
keys at the top level).

## Let Skylos draft the config for you

If a scan produces a burst of findings from one folder, custom decorator, or
class, run:

```bash
skylos whitelist --suggest           # cluster dead-code findings into 1 rule
skylos whitelist --suggest . -a      # also cluster security & quality rules by folder
```

Skylos groups repeated patterns (3+ findings sharing a decorator, parent class,
or directory) and prints ready-to-paste TOML snippets you can review and add to
`pyproject.toml` or `skylos.toml`.

---

## Choose the right lever (from broadest to most surgical)

| Situation | Use this (1 rule instead of many ignores) |
|---|---|
| Custom plugin/demo/script modules loaded dynamically | `[tool.skylos.dead_code] entrypoint_paths` or `entrypoint_modules` |
| Custom decorators, base classes, or framework hooks | `[[tool.skylos.dead_code.entrypoints]]` |
| Whole folder of examples, scripts, benchmarks, or docs | `[tool.skylos.non_library_dirs]` |
| One folder exempt from a specific rule (e.g. a local CLI wrapper) | `[tool.skylos.overrides."path/**"]` with `ignore` and/or `whitelist` |
| Adopting Skylos on an existing repo with legacy findings | `skylos baseline .` and scan with `--baseline` or `--diff origin/main` |
| 1–3 one-off dynamic symbols | `[tool.skylos.whitelist.documented]` or `[tool.skylos.whitelist.temporary]` |
| A single exceptional line with a concrete safety invariant | Inline `# skylos: ignore[SKY-XXXX] why this is safe` |

---

## 1. Declare custom entrypoints (reachability roots)

Configured dead-code entrypoints act as **reachability roots**: declaring one
entrypoint automatically keeps the private helpers, classes, and methods it
calls alive too — so you declare the entry once instead of suppressing every
helper underneath it.

### Whole plugin, script, or standalone modules

Use `entrypoint_paths` (glob) or `entrypoint_modules` (dotted module glob) when
an entire file or directory is imported or executed dynamically. Unused imports
and unused local variables inside those files are still caught.

```toml
[tool.skylos.dead_code]
entrypoint_paths = ["plugins/**/*.py", "scripts/*.py"]
entrypoint_modules = ["my_pkg._educational", "my_pkg.plugins.*"]
```

### Custom decorators, base classes, and lifecycle methods

Use `[[tool.skylos.dead_code.entrypoints]]` to match symbols across the entire
repository by convention:

```toml
[[tool.skylos.dead_code.entrypoints]]
decorators = ["my_app.task", "my_app.rpc"]
reason = "registered dynamically by internal task runner"

[[tool.skylos.dead_code.entrypoints]]
type = "class"
base_classes = ["InternalPlugin"]
reason = "loaded via subclass discovery"

[[tool.skylos.dead_code.entrypoints]]
type = "method"
name = ["setup", "run", "teardown"]
parent = { base_classes = ["InternalPlugin"] }
reason = "plugin lifecycle hooks"
```

### Celery workers and schedulers

Skylos reads literal `celery -A` and `celery --app` commands in a `Procfile`,
the final stage of a `Dockerfile`, and Compose services built from local
source. It also recognizes `python -m celery`. It never starts the worker.

Procfile commands can start with literal environment assignments and `exec`.
For local Compose builds, Skylos reads the selected Dockerfile and applies
the service's `entrypoint` and `command` overrides. It also checks named
Dockerfiles selected by a direct `docker build --file` command in GitHub
Actions when the build runs at the project root. The file can come from
a literal matrix value. Shell wrappers and dynamic paths can prevent lookup.

For example, `celery -A proj worker` can select `proj.celery.app`.
An explicit target such as `celery -A proj.jobs:queue worker` selects only
`queue`. Skylos checks the final assignment against a Celery constructor.
Other instances in the same module can still be reported.

If a deployment runs outside the repository, Skylos may still report
`SKY-U003`. For a verified Celery instance without a known launch, the
warning includes an entrypoint example. Run `skylos whitelist --suggest .`
to print the same rule, even for a single finding. Neither command edits
your configuration.

Check which app your worker actually loads before adding the rule. For
example, if `celery -A proj worker` loads `proj.celery.app`, add this to
`pyproject.toml`.

```toml
[[tool.skylos.dead_code.entrypoints]]
type = "variable"
full_name = "proj.celery.app"
reason = "Loaded by an external celery -A command"
```

In `skylos.toml` or `.skylos.toml`, use `[[dead_code.entrypoints]]`.
For a factory or a dynamic lookup, you can declare the exact variable
manually even if Skylos cannot identify the returned app.

### Custom non-library directories

If your repo uses non-standard directory names for demos, scripts, or tests,
map them once:

```toml
[tool.skylos.non_library_dirs]
demos = "example"
notebooks = "example"
dev_scripts = "script"
```

---

## 2. Scope rule ignores or whitelists to one path (`overrides`)

Use `[tool.skylos.overrides."<glob>"]` when a specific rule or symbol pattern
applies only to one subtree — for example, a local developer CLI tool that
intentionally launches user-selected binaries (`SKY-D212`), or a legacy module
with dynamic helpers:

```toml
[tool.skylos.overrides."tools/dev_cli/**"]
ignore = ["SKY-D212"]
reason = "local developer CLI intentionally runs user-selected executables"

[tool.skylos.overrides."pkg/legacy/*.py"]
whitelist = ["LegacyAdapter.dispatch", "compat_*"]
reason = "called via getattr() from serialized jobs"
```

- `whitelist` matches simple names (`compat_*`), `Class.method` names
  (`LegacyAdapter.dispatch`), and full qualified names (`pkg.legacy.*`).
- Every finding suppressed by an override is still recorded in `suppressed`
  with its `reason`, so reviews stay auditable.
- You can also place a separate `.skylos.toml` or `skylos.toml` inside a
  subdirectory; Skylos inherits settings from the repo root down to the nearest
  folder (add `root = true` to stop inheritance).

---

## 3. Adopt Skylos on an existing repo without noise (`baseline` & `--diff`)

If you are turning Skylos on for a mature repository, do not ignore hundreds of
old findings by hand:

```bash
# Freeze existing findings once:
skylos baseline .

# Only fail on newly introduced issues:
skylos . -a --baseline

# Or only scan lines changed in your branch/PR:
skylos . -a --diff origin/main
```

---

## 4. Surgical one-offs (`whitelist` & inline ignores)

For 1–3 truly one-off symbols, record why they are kept (or set an expiry date
for temporary migrations):

```toml
[tool.skylos.whitelist.documented]
"SimpleBytePairEncoding.train" = "public educational API referenced in docs"

[tool.skylos.whitelist.temporary]
"legacy_*" = { reason = "remove after v3 migration", expires = "2026-12-31" }
```

CLI shortcuts:

```bash
skylos whitelist "SimpleBytePairEncoding.train" --reason "public educational API"
skylos whitelist --show
```

For a single exceptional line, always name the specific rule ID and explain the
invariant:

```python
query = build_query(user_id)  # skylos: ignore[SKY-D211] user_id is validated int from router
```

---

## Standalone `skylos.toml` (non-Python or multi-language repos)

If your repo does not use `pyproject.toml`, put the exact same tables at the
top level of `skylos.toml` (or `.skylos.toml`):

```toml
exclude = ["generated", "dist"]

[dead_code]
entrypoint_paths = ["plugins/**/*.ts"]

[overrides."tools/cli/**"]
ignore = ["SKY-D212"]
reason = "local developer CLI"
```

---

## CI & Skylos Cloud policy precedence

In CI and Skylos Cloud workflows, repository files (`pyproject.toml`,
`skylos.toml`) are treated as PR-controlled input. When an operator-managed
Skylos Cloud security or license policy is active, repository-level `ignore`
and `overrides` cannot weaken mandatory org security or license checks.
