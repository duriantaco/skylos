# Do tests cover the changed lines?

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

SKY-A120 gives advice by default. Open `unverified` in the
[receipt](receipts.md) to find lines that need attention. [Go](#go-coverage)
measures execution. [Python](#python-tracing-and-mutation) also checks
whether a test notices when the code changes.

## Go coverage

Use a Go command that writes JUnit XML. For example, with `gotestsum`
installed, commit these settings to the base.

```toml
[tool.skylos.done]
test_command = "gotestsum --junitfile go-junit.xml -- -race ./..."
junit_xml = "go-junit.xml"
```

When production statements change, Done adds a temporary `-coverprofile`
to `go test` or the Go arguments of `gotestsum`. If you supply a profile
path, Done checks that the run refreshed it. Custom wrappers and
`gotestsum` raw, watch and rerun modes are unsupported.

| Result | What to check |
|---|---|
| Uncovered | No test ran a changed statement block. Look in `unverified`. |
| Unmeasured | A changed statement was outside the profile. Did the command include its package? |
| Incomplete | The profile is missing, stale or unreadable. |

The PR comment shows counts under **Go coverage**. Done excludes test files,
comments and declarations outside function bodies. The profile can't
identify individual tests or say whether an assertion would catch a mistake.
See also [Go test changes](go-tests.md).

## Python tracing and mutation

Done uses pytest to check executable lines changed in production code.
It runs mutations only after all tests pass.

| Message | What to do |
|---|---|
| `No test runs shop/billing.py:26-28 (in refund).` | Add a case that takes this branch. |
| `No test fails if shop/billing.py:14 changes > to >=.` | Add an assertion for the boundary value. |

Done traces each changed line to the tests that ran it using
`sys.monitoring` on Python 3.12+ or `sys.settrace` on earlier versions.
It then changes the line in memory and reruns only those tests. It leaves
the working tree alone and writes no bytecode.

For example, Done can flip a comparison, swap `and` and `or`, negate a
condition, return a default, change an integer by one, swap `+` and `-`,
assign or pass `None`, or remove a call. On a multiline statement it
mutates only the part you changed.

### Limits

- Done tries up to 20 mutations within `changed_lines_budget_seconds`
  (default 120). Each gets twice the tests' normal time plus 15 seconds.
  A timeout on a mutation counts as caught. Remaining lines past the
  limits are marked **not checked**.
- Code run only at import time and files imported from an installed copy
  aren't evaluated. A subprocess is outside the trace, so lines it runs
  can appear uncovered.
- Done skips logging, `print`, imports, docstrings, type hints, module and
  class bodies, `raise NotImplementedError`, exception messages,
  `if TYPE_CHECKING:`, `if __name__ == "__main__":`, test files and `migrations/`.
- An executed line that has no applicable mutation, such as `return None`,
  counts as checked. It's counted separately in the summary and stays off
  `unverified` and the PR's **not checked** list.
