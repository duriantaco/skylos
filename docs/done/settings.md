# Configure Done

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

To change the test command or make a check block, commit your settings to
the **base branch** first. For example, in `pyproject.toml` you can run
pytest and require tests to cover changed lines.

```toml
[tool.skylos.done]
test_command = "pytest -q"

[tool.skylos.done.checks]
changed_lines_checked = "block"
```

To protect fixtures on Skylos 5.14.0, [keep the defaults in `protected_paths`](fixtures.md#skylos-5140).
Once all runners support [`extra_protected_paths`](fixtures.md#add-paths-without-replacing-defaults),
you can list just the extra files. For a large list, use a
[protected path manifest](fixtures.md#protect-a-large-list-of-files).

## Which settings apply?

Done reads only the first file it finds at the repository root in this order.

1. `.skylos.toml`
2. `skylos.toml`
3. `pyproject.toml`

Use `[done]` and `[done.checks]` for top-level settings in a standalone
Skylos file. Use `[tool.skylos.done]` and `[tool.skylos.done.checks]`
in `pyproject.toml`.

| How you run Done | Compares your checkout with | Reads settings from |
|---|---|---|
| `skylos done` with uncommitted edits | `HEAD` | `HEAD` |
| `skylos done` on a clean branch | Merge base with the target branch | Target branch tip |
| `skylos done --base origin/main` | Merge base with `origin/main` | Tip of `origin/main` |
| `skylos done --session ID` or the [Stop hook](agent-hooks.md) | Starting checkout | `HEAD` at session start |

On a clean branch Done tries `origin/HEAD`, `origin/main`, `origin/master`,
`main` and `master` in that order. The verdict names the base. Use `--base`
to choose one explicitly. An empty comparison exits `2` without a receipt.

## Test results

Done runs `test_command` without a shell. It defaults to pytest if available.
Known blocking findings can stop the test run before it starts.

- **[pytest](pytest.md)** writes a JUnit report using flags Done supplies.
- **[Jest or Vitest](javascript-tests.md)** and **[Go](changed-lines.md#go-coverage)**
  need a command that writes JUnit XML and a matching `junit_xml` path.
  This applies to every non-pytest runner when `tests_pass` blocks.
- **UNFINISHED** means Done couldn't confirm the result. Check the last
  output line on the [receipt](receipts.md), missing dependencies, the
  JUnit path and the time budget. Exit code zero alone can't confirm tests ran.

## Check modes and defaults

Choose a mode under `[tool.skylos.done.checks]`. See [what each check
does](../done-gate.md#checks).

| Mode | Effect |
|---|---|
| `block` | A failure or unfinished check stops the change. |
| `advise` | Show the result without blocking. |
| `shadow` | Record the result only on the receipt. |
| `off` | Skip the check. |

Skipping a blocking check, including with `--no-tests`, gives an
`incomplete` verdict. Use `off` on the trusted base to disable it.

```toml
[tool.skylos.done]
test_command = "pytest -q"        # default if pytest is available
test_budget_seconds = 300         # 10 to 3600
max_stop_blocks = 3               # 1 to 10, local Stop retries
changed_lines_budget_seconds = 120 # 10 to 1800
max_protected_paths = 10_000       # 1 to 1_010_000 including defaults, at most 1_000 globs
# protected_paths_file = "ci/protected-paths.txt" # literal paths and dir/ prefixes (up to 128 MiB)
# junit_xml = "reports/junit.xml" # for non-pytest commands that write JUnit
verify_preexisting = true          # base runs: label failing tests, count computed cases,
                                   # confirm JS/TS tests that stopped running
preexisting_timeout_seconds = 120  # 10 to 1800, for each base run
allow_preexisting_failures = false # true: verified already-failing tests stop blocking
type_checker = "auto"              # use a supported project checker
type_check_timeout_seconds = 120    # 10 to 1800, only used when type_check is enabled

[tool.skylos.done.checks]
tests_pass = "block"              # block | advise | shadow | off
test_tampering = "block"
gate_tampering = "block"
secrets = "block"
unknown_imports = "advise"
changed_lines_checked = "advise"
test_special_casing = "block"
silenced_checks = "advise"
security_controls = "block"
guardrail_tampering = "advise"
branch_orphans = "advise"
type_check = "off"                  # explicit --type-check enables a blocking run
```

[`branch_orphans_block_rules`](unused-code.md) belongs in `[tool.skylos.done]`.
When `branch_orphans = "block"` the default blocking rules are `SKY-A135`
and `SKY-A136`. Other findings stay advisory.

## Optional type checking

Run `skylos done --type-check` for a blocking type check on this run.
Choose a supported checker with `--type-checker mypy`. Install it first.
To enable the check for every run, commit these settings on the base.

```toml
[tool.skylos.done]
type_checker = "auto"                 # auto | mypy | pyright | pyrefly | tsc
type_check_timeout_seconds = 120        # 10 to 1800

[tool.skylos.done.checks]
type_check = "block"                  # or advise for a nonblocking report
```

New errors block. Errors confirmed on the base appear as `preexisting`
advice. If the checker is missing or the comparison can't establish the
origin of errors, the check is unfinished. Even a clean run on the branch
may be inconclusive if checker settings or dependencies changed.

The JSON receipt includes each diagnostic's origin, location, code and
severity. Text and Markdown receipts also show the origin.

`--type-check` can strengthen an advisory policy. It can't replace a checker
required by the base. Earlier blocking checks must pass first.
`--no-tests` leaves an enabled type check in place.
