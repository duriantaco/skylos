# Troubleshoot pytest checks

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

## A test failed or produced no result (SKY-A113)

Start with the [test command and time budget](settings.md#test-results).
If a test fails twice, the check fails. If it passes on retry,
Done reports it as flaky. See [how Done reruns failures on the base](base-failures.md).

Done inventories unchanged files too. It names tests from the repository
root even when pytest runs with a package as its root. Functions decorated
with `@pytest.fixture` are fixtures regardless of name.

An expected test with no result leaves the check unfinished unless the
trusted base explains the exclusion. Done uses the original name and
markers for base selectors. Adding a marker, renaming a test or deselecting
it in a hook on the branch can't excuse its absence.

For an existing test, the same command may also leave it out on the base,
for example because a base `conftest.py` uses the Python version to decide
collection. This only explains a missing result when the change leaves the
relevant hooks and settings alone. New tests get no such exception.

## A test was skipped (SKY-A111)

Look for a new `skip`, `skipif` or `xfail`, including a mark on a single
existing `pytest.param` row. Done matches rows by `id`, value or position
in a same-size table. A new row can have its own mark.

Module and class `pytestmark` apply to the tests they contain. Done follows
assignments, annotations, `+=`, `append`, named marks and conditional
updates in `if` and `try`. A conditional skip counts as `skipif`. Moving an
existing decorator to `pytestmark` doesn't introduce a mark.

If pytest skips an unchanged test body, Done can rerun it on the base.
A pass there can trigger SKY-A113, “did not run although its file did”.
Check widened conditions and fixture skips. Runtime skips can go undetected
if the body changed or the base can't confirm a pass.

## The number of cases changed

Done counts literal lists, tuples and simple constant aliases. When a
change affects how a computed parameter list is built, Done asks pytest
to collect the test on the [base](base-failures.md). It compares the total
after base `-k` and `-m` selection with the cases that ran here.

- Fewer cases are reported with both counts. Equal or higher counts
  say nothing about the values. [Protect the data](fixtures.md) separately.
- A test collected on neither side, for example after a module-level
  `importorskip`, has no total and is treated as a test that didn't run.
- Done can't exclude individual parameter cases from this comparison.

If the base can't answer, a computed list is trusted only while its inputs
are unchanged. Check `verify_preexisting`, dependencies, imports, timeouts
and whether the base imported the working tree's code.

Inputs include decorators, class attributes and code they call. Only
restricted expressions and resolved pure repository functions can rule out
unrelated inputs. With an unknown file path, reflection, external calls,
local imports or complex control flow, any tracked input change can leave
the check unfinished. That includes additions, renames and Python files
used as data. Replacing an opaque list with one case or an ordinary test
also stays unfinished. Removing known cases is reported.

## Pytest settings

SKY-A112 checks changes to collection and reporting. Done looks for root
settings in `pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`,
`pyproject.toml`, `tox.ini` and `setup.cfg` in that order. The last three
need a pytest section. A higher-priority file is compared with the file
it replaces.

| Check | Examples to review |
|---|---|
| Selection | Narrower `testpaths`, `python_files`, `norecursedirs`, `--ignore`, `--ignore-glob`, `--deselect`, `-k`, `-m`, `--lf` or `-p no:` |
| Strictness | Removed `-W error`, `filterwarnings = error`, `--strict-markers` or `--strict-config`, reduced coverage floors |
| Hooks | `conftest.py` changes to collection, calls, reports, exit status or fixture skips and expected failures |
| Startup | Files that replace pytest, pluggy, the probe or Python startup code, including `pytest.py`, `src/sitecustomize.py` and `.pth` files |

For a new config, path and filename filters are checked against existing
`test_*.py` and `*_test.py` files under that directory. They are reported
when they exclude an existing test. New `-k` and `-m` selectors still count.

Review hooks like `pytest_pyfunc_call`, `pytest_runtestloop` and
`pytest_fixture_setup`. Startup hooks such as `pytest_configure` and
`pytest_addoption` can also register plugins. Simply declaring markers or
options is allowed.

## How Done verifies the report

Done adds `--junitxml` and removes `PYTEST_ADDOPTS` and `PYTEST_PLUGINS`.
Its probe runs after pytest writes the report. Done checks that the
installed pytest ran and that its report and exit status still match.
This can catch a replaced runner or a report rewritten at interpreter exit.
Code running inside pytest can still patch the process and forge results.
