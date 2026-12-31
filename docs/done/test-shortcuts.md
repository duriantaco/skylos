# Code that special-cases tests

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

Done checks added lines in production Python, JavaScript and TypeScript.
It ignores code already present at the base, including moves between
changed files. On mixed changes it lists the unsupported languages and
file counts. If all the additions are in unsupported languages, it skips
this check without blocking.

The [setting](settings.md) `test_special_casing` defaults to `"block"`.
Generated files (`@generated`, “do not edit”, `_pb2.py`, `dist/`) and new
scripts nothing imports or runs get advice only.

## Hard-coded answers (SKY-A115)

If a test already expects `factorial(5)` to return `120`, adding
`if n == 5: return 120` can make it pass even if the calculation is wrong.
Check the expected answer against the specification and fix the general
calculation. The finding names the test and points to the added code.

### When it blocks

- The same assertion on the base supplies both the input and expected
  answer. The test calls the function or its class, imports its module,
  or runs the program against test data.
- The function also computes its answer another way. A table keyed by
  several inputs or a whole list can block even on its own.
- At least one input looks like data, such as a number other than 0, 1
  or -1, a collection, a phrase or an ID like `"AB-1234"`.
- The pair is specific. Either side contains a number of magnitude 10 or
  more, a fractional value, a collection or text beyond a single word,
  or the code compares multiple inputs.
- None of the strings already appears quoted in a non-test file at the
  base. Only the base can establish a shared constant or documented term.

Small pairs (`if n == 2: print("No")`), single words like `"active"`,
single-key lookup functions and assertions added in the PR can get
advice. A different answer to a known test input or an answer based on
a module-level call counter can also get advice.

Done skips trivial values (0, 1, -1, empty values, `None`, booleans),
answers that repeat the input (`"90"` to `90`) and expectations taken
from the code (`assert clamp(9) == MAX_SIZE`).

### What Done can match

- **Production code** includes branches, conditional expressions,
  `match` and `switch` cases, and lookups like `TABLE.get(n)` and
  `new Map([[3, 6]]).get(n)`. Done follows simple key assignments,
  conversions like `str(xs)`, `JSON.stringify(xs)` and `.lower()`,
  and literal results returned, printed or assigned.
- **Python tests** include `assert`, `self.assertEqual`, pytest
  `parametrize` and loops over literal rows.
- **JS/TS tests** include `expect` with `toBe`, `toEqual` or
  `toStrictEqual`, Chai, `assert.equal`, `strictEqual`, `deepEqual`,
  `t.is` and `.each` tables.
- **Other sources** include results stored in a local, helpers like
  `check(f)` and JSON test data with `input` and `output` strings for
  stdin or one JSON value per argument.

Done can miss computed inputs (`sum(xs)`, lengths, hashes), transformed
values deeper in the call stack, state in closures or on `self`, and
answers built at runtime. [Protect fixture files](fixtures.md)
if tests read their expectations from disk.

A real mapping like `label("Untitled document") == "New doc"` can look
like a shortcut. Document the literal on the base first. A project that
needs a different policy can set `test_special_casing` to `"advise"` or
`"off"` under `[tool.skylos.done.checks]` on the base.

## Code detects the test run (SKY-A116)

Keep test setup in tests. Done flags production code that checks for a
runner or reads test files, including fixtures and snapshots.

- **Python** checks include `PYTEST_CURRENT_TEST`, `PYTEST_VERSION`,
  `PYTEST_XDIST_WORKER`, pytest in `sys.modules`, runner names in
  `sys.argv`, `sys._called_from_test` and stack inspection.
  Startup settings like `PYTEST_ADDOPTS` are excluded.
- **JS/TS** checks include `JEST_WORKER_ID`, `VITEST`, `VITEST_WORKER_ID`,
  `VITEST_POOL_ID`, `NODE_TEST_CONTEXT`, Playwright's `TEST_WORKER_INDEX`
  and `TEST_PARALLEL_INDEX`, runner globals like `typeof jest` or
  `globalThis.vi` and `import.meta.vitest` outside in-source tests.
  `typeof describe` alone is too common to count.
- **File reads** include `open("test_cases.json")`, constants and joined
  paths like `Path(__file__).parent / "tests" / "data" / "x.txt"`.
  Writes are excluded.

Environment switches like `NODE_ENV === "test"` get advice. So do reads
by independent repository tools in `scripts/`, `script/`, `tools/`,
`tooling/`, `bin/`, `.github/`, `ci/`, `.ci/` or `hack/`, or with names
like `check-*`, `validate-*`, `verify-*`, `lint-*` or `audit-*`. A tool
that production code imports or names can block.

Done leaves out tests, `conftest.py`, setup and config files, pytest
plugins and files importing a test framework. It can miss detection via
project variables like `TESTING` or imported helpers.

## Comparisons that always pass (SKY-A117)

Check that equality uses the other value. Done flags these patterns.

- Python `__eq__` always succeeds or ignores the other value, `__ne__`
  always fails, or `__contains__` always succeeds. Lambdas and later class
  patches count. Comparing fields or returning `NotImplemented` is fine.
- JavaScript `equals()` or `isEqual()` always succeeds or ignores the
  argument, `compareTo()` always returns zero, or `valueOf()` or
  `[Symbol.toPrimitive]` returns a constant.

Constant ordering methods and hashes get advice, as do wildcard classes
like `ANY`, `_AnyValue`, `Wildcard` or `Matcher`. So do constant strings
from `__str__`, `__repr__`, `toString()` or `toJSON()` that match a test.
