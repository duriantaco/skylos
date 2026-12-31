# Configuration & Repo Conventions

Use project configuration to tell Skylos how your application starts,
which plugins it loads and where local exceptions apply. Put settings
under `[tool.skylos]` in `pyproject.toml` or at the top level of
`skylos.toml` or `.skylos.toml`.

Done reads [test commands and blocking checks](./done/settings.md) from the base commit.
To protect fixtures, use [`protected_paths` on 5.14.0](./done/fixtures.md#skylos-5140)
or [`extra_protected_paths` when supported](./done/fixtures.md#add-paths-without-replacing-defaults).

## Check a dead-code false positive

Before deleting a symbol, check how the service starts. A worker, plugin
loader or scheduler can use Python code without a call in the repository.
Run these commands from the same project root you use in CI.

```bash
skylos .
skylos whitelist --suggest .
```

1. Confirm which symbol the external command loads. If you are unsure,
   leave the finding visible.
2. Copy the complete block for that symbol, including the double brackets,
   to the end of your project config. Use **one** file. In `pyproject.toml`
   keep the `tool.skylos.` prefix. In `.skylos.toml` or `skylos.toml` omit it.
   If the project has no config, create `pyproject.toml` in the scan root.
3. Run `skylos whitelist --show` to check the loaded rule. Rerun `skylos .`
   from the same directory. Check that the warning for that symbol is gone and
   unrelated unused symbols are still reported.

Both scans leave your config unchanged. A single [Celery app](#celery-workers-and-schedulers)
can get an exact suggestion. Skylos also groups three or more findings that
share a decorator, parent class or directory. Use `skylos whitelist --suggest . -a`
to include security and quality rules by folder.

### A Python method is called through a parameter

If Skylos reports a method as unused, check which object reaches the call.
For example, in `dates = client.dates()`, the local variable and the method
have different owners. Skylos can follow a call such as `run(Client())` when
it can resolve the receiver and the path to the method.

If a plugin supplies the object at runtime, add a type annotation such as
`def run(client: Client):` when that describes the actual contract. If you
have verified the call and the receiver stays dynamic, put a rule-specific
exception on the **method definition** and explain who calls it.

```python
class Client:
    def dates(self):  # skylos: ignore[SKY-U001] Called by the configured calendar plugin
        return self.calendar.dates()
```

Rerun `skylos .` and check that unrelated unused methods are still reported.
This exception applies to one line. If a tool starts execution at that method
and you also need its helpers to stay live, [declare an entrypoint](#1-declare-custom-entrypoints-reachability-roots).

---

## Choose a rule for the finding

| Situation | Recommended setting or command |
|---|---|
| One externally loaded symbol | An [entrypoint with its exact `type` and `full_name`](#celery-workers-and-schedulers) |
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

Suppose `proj/celery.py` contains the following assignment and the worker
starts with `celery -A proj worker`.

```python
from celery import Celery

app = Celery("proj", task_routes=("proj.router.route_task",))
```

**Check the app name first.** An explicit `-A proj.jobs:queue` selects
`proj.jobs.queue`. For the shortcut `-A proj`, Celery 5.7's
[`find_app` loader](https://docs.celeryq.dev/en/stable/_modules/celery/app/utils.html#find_app)
checks the non-module attributes `app`, then `celery`. For a package, it
next tries `proj.celery` recursively. An imported module bound to `celery`
can take precedence over a file named `celery.py`. If that import fails,
Celery looks for the first Celery instance in the package namespace.
For a plain module it goes straight to that last step after the named
attributes. Imported instances count, and their order matters.

**If the command runs outside the repository**, Skylos can still report
`SKY-U003` on `app`. The router string tells Skylos about `route_task`,
but it cannot establish which app the worker starts. Look for **How to fix**
under **Unused Variables** or run `skylos whitelist --suggest .`. If you
confirm the worker loads `proj.celery.app`, use the block for your file.

In `pyproject.toml` at the project root, add this block.

```toml
[[tool.skylos.dead_code.entrypoints]]
type = "variable"
full_name = "proj.celery.app"
reason = "Loaded by an external celery -A command"
```

If you already use `skylos.toml` or `.skylos.toml`, put this block there.

```toml
[[dead_code.entrypoints]]
type = "variable"
full_name = "proj.celery.app"
reason = "Loaded by an external celery -A command"
```

Use the finding's full dotted name, including any service prefix. A broad
whitelist for `app` can hide unused instances in other modules. After the
rescan, a separate unused function such as `never_called` should still appear.
If there is no hint, for example when a factory creates the app, get the
exact `type` and `full_name` from `unused_variables` in `skylos . --format json`.

**If the launch is in the repository**, Skylos checks literal `celery -A`,
`celery --app` and `python -m celery` commands without starting a worker.

- A `Procfile` command can start with literal environment assignments and `exec`.
- Skylos checks the final stage of a `Dockerfile`. It also reads named
  Dockerfiles selected by a root-level GitHub Actions `docker build --file`
  command, including literal matrix values.
- For local Compose builds it reads the default Compose file and its default
  override, such as `compose.override.yaml`. A service command replaces the
  image's default arguments. A service with a different executable and the
  standalone image can both count as launchers. Check `docker compose config`
  if you use other files, shell wrappers or environment substitutions.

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
