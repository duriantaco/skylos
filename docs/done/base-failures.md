# Was the test already failing?

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

When tests fail, Done reruns them on the base to see which failures are new.
**Every failure blocks by default**, including one that already existed.
Read the SKY-A113 lines on the receipt or the summary in the agent's Stop
message.

| Label on the receipt | What happened on the base |
| --- | --- |
| Introduced (`introduced`) | The test passed. A flaky test can also get this label. |
| New test (`new_test`) | The file was missing, or pytest collected the file without this test. Counts as introduced. |
| Already failing (`preexisting`) | The same test failed twice in its own body with the same kind of failure as in this change. |
| Not checked (`undetermined`) | Done could not confirm the cause. [Check the rerun](#why-was-a-failure-not-checked). |

```text
FAIL       Tests pass when Skylos runs them: 3 of 5 tests failed: 2 introduced (1 new test), 1 already failing on the base
           tests/test_calc.py:6  SKY-A113 tests/test_calc.py::test_sub failed (introduced by this change: passes on main (merge base cd8a705)): assert 4 == 2
           tests/test_calc.py:9  SKY-A113 tests/test_calc.py::test_mul failed (already failing on main (merge base cd8a705)): assert 7 == 6
           tests/test_calc.py:15  SKY-A113 tests/test_calc.py::test_new_thing failed (introduced by this change: new test, not on main (merge base cd8a705)): assert 4 == 5
```

## When can an existing failure pass?

Done reruns tests at the [same base as the comparison](settings.md#which-settings-apply).
To allow verified failures, set `allow_preexisting_failures = true` in the
trusted base's `[tool.skylos.done]` and keep `verify_preexisting` enabled.
Every failure must qualify. The receipt records use of the allowance.

The allowance applies to a merge base (`--base` or a clean branch) or a
session start (`--session` or the Stop hook). It never applies to a
comparison against HEAD, which can include the agent's own commits.

## Why was a failure "not checked"?

Done verifies up to 100 failing tests. Remaining failures get this label.
For other cases, check the reason on the receipt.

- **Environment.** A dependency manifest or lockfile changed, the base has
  submodules, or Git filters such as LFS are required. Done installs
  nothing. If your command manages its own environment (`uv run`,
  `poetry run`, `pdm`, `hatch`, `tox`, `nox`, `pipenv`, `pixi`, `conda`),
  point `test_command` at the interpreter, e.g. `.venv/bin/python -m pytest`.
- **Setup.** Collection or fixture setup failed. Look for syntax, import,
  missing file, package, fixture, permission or connection errors. Check
  for imports from the working tree or an installed copy. A failing
  control test can also indicate missing local config or a built extension.
- **Different result.** The failure changed kind (`TypeError` versus
  `AssertionError`) or the second base run passed.
- **Missing evidence.** The run failed to start, exceeded
  `preexisting_timeout_seconds`, skipped the test, wrote no results or
  produced ambiguous names. For runners other than pytest, an absent JUnit
  result alone cannot prove the test is new. Done can't rerun unnamed
  tests from commands that report only an exit code.

## Which tests run again?

- **pytest** runs the failing tests and up to three passing controls with
  the same command or interpreter. The base comes first on the import path.
  Done redirects in-repository `PYTHONPATH` entries there. Missing tests
  or import errors in one file leave the other tests free to run.
- **Jest and Vitest** rerun failing files when results name the files
  (for `jest-junit`, enable `addFileAttribute`) and the command runs the
  runner directly or through a single-command npm script. Otherwise Done
  repeats the full command and matches JUnit class and test names. It
  symlinks `node_modules` and redirects workspace links to the base.
- **Other JUnit commands** such as `gotestsum` run in full.

Done creates a private detached Git worktree with hooks, filters and helpers
disabled. Your working tree, index, HEAD and refs stay untouched. Done
removes its worktree and registration even after errors, Ctrl-C or SIGTERM.
After SIGKILL the next run cleans up leftover Skylos registrations.
