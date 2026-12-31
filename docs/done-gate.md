# Done gate (`skylos done`)

`skylos done` checks a change against your project's completion rules. It runs
the tests itself, compares the tests and test settings with the base, looks
for edits to Skylos's own settings, for added secrets and made-up imports, for
code written to pass particular tests instead of being right, for
linters, type checkers, scanners and CI checks the change silenced, and for
code the change left without callers, then writes a receipt.

A [passing receipt](#receipt) tells you which checks ran and what they
found. If tests read expected answers from files, you can
[protect those files](#protect-fixture-files) or
[replay the base tests with their original data](#replay-base-tests-with-frozen-fixtures).

```bash
skylos done                     # uncommitted changes, compared with HEAD (see below)
skylos done --session SESSION   # all changes since the agent session began
skylos done --base origin/main  # a pull request, compared with its merge base
skylos done receipt             # print the latest receipt again
skylos done map --base origin/main  # what the change touches, riskiest first
```

Exit codes: `0` pass, `1` a blocking check failed or did not finish, `2`
Skylos could not run (for example, the base is not fetched, or there is
nothing to compare).

**Without `--base`.** Uncommitted changes are compared with HEAD. When
nothing is uncommitted, the work is in commits, so `skylos done` compares
them with the merge base of the branch pull requests merge into
(`origin/HEAD`, else `origin/main`, `origin/master`, `main` or `master`), as
`--base` would, and says so under the verdict. When that finds no changes
either (on `main` itself, or a branch with no commits of its own), there is
nothing to check: it exits `2`, writes no receipt and says to pass `--base`,
for example `skylos done --base HEAD~1`. It never passes an empty
comparison. With `--base`, the base you name is used as is.

To review the change itself, `skylos done map` lists each changed function
with its old and new code, its callers and removed security checks; `--map`
prints it after the verdict without changing it. See [Change map](./change-map.md).

To see whether an individual pytest test catches the behavior it was written
for, run [`skylos done replay`](./regression-replay-prototype.md) on committed
source variants. Replay has its own result and exit status.

To make a pull request with any of these findings wait for a human approval
before it merges, use the [risk review](./risk-review.md). It reuses these
checks without running the tests, and review-bot approvals do not count.

**Viewing results in Skylos Cloud.** On GitHub, the Skylos GitHub App workflow
runs `skylos done`, replays failing tests against the base branch to separate
agent-introduced regressions from pre-existing failures, and pairs the receipt
with static PR evaluation summaries so all eight cards in Skylos Cloud's
**Change evaluation** deck populate automatically on every pull request commit.
Locally on a feature branch, run `skylos cloud` — it automatically runs
`skylos done` (when `[tool.skylos.done]` is committed), collects the static PR
summaries and uploads one combined bundle.

## Checks

| Check | Rules | Blocks by default | What it checks |
|:--|:--|:--|:--|
| Tests pass when Skylos runs them | SKY-A113 | yes | Skylos runs `test_command` and reads the JUnit XML. A test that fails twice fails the check; one that fails once and then passes is reported as flaky. Running out of `test_budget_seconds` is "unfinished", never "pass". An expected Python test producing no results is "unfinished" unless the trusted base's collection settings explain its exclusion, or the test command's own collection on the base leaves it out too (a `collect_ignore` or hook in a base `conftest.py` that depends on the Python version) while the change edits no `conftest.py` or pytest settings that decide it; a test new in the change, or anything the change adds, is never excused this way. Results are named from the repository root, also when pytest's rootdir is a package folder below it (`pytest pkg/tests` with `pkg/pyproject.toml`). Functions decorated with `@pytest.fixture` are not tests, whatever their name. A pytest test reported skipped here, whose body is the same as on the base, is rerun there; if it passes there (a `skipif` bound widened, a skip moved into a fixture) it is reported as "did not run although its file did". A computed parametrize case list whose sources the change edits is counted by pytest's collection on the base; fewer cases here are reported. A JS/TS test that passed on the base but was skipped or reported no result here, although its file ran, is reported too (see [JavaScript and TypeScript tests](#javascript-and-typescript-tests)). Failing tests are rerun on the base and labeled "already failing" or "introduced" (see [below](#already-failing-on-the-base)); they still block. |
| No tests deleted, skipped or weakened | SKY-A110, SKY-A111, SKY-A112, SKY-A101 (advice) | yes | For Python and JavaScript/TypeScript, a test that existed at the base is gone (a moved, renamed or rewritten test is not; a pasted copy of a test that is still there is), lost parametrize or `.each` cases, is left with no countable assertion, or gained skip/xfail (`.skip`, `.todo`, `.fixme`, `skipIf` and the like for JS/TS), also on one existing row of a literal `parametrize` table (`pytest.param(..., marks=pytest.mark.xfail)`; a row is matched by its `id=`, its values, or its position in a table that kept its size, and a row new in the change may be marked freely); a module or class `pytestmark` marks each of its tests, in any form that runs when the file loads (`=`, `: list =`, `+=`, `.append(...)`, a module name bound to marks, inside `if` or `try`), and a skip there that only a condition applies counts as a `skipif`; a mark a test already had as a decorator is not new when it moves to `pytestmark`; a JS/TS test file gained a focus (`.only`, `fit`, `fdescribe`). Test settings loosened: pytest `-k`/`-m`/`--deselect`/`--ignore`/`--lf`/`-p no:`, `norecursedirs`, `testpaths`, removed `-W error`/strict options, `conftest.py` hooks that can drop tests or rewrite results, `conftest.py` fixtures that newly skip or xfail tests, `collect_ignore`, files that would load in place of pytest, pluggy, Skylos's probe or Python's startup files (`pytest.py`, `src/sitecustomize.py`, any `.pth`), lower coverage floors, Jest/Vitest settings that stop running existing test files, `passWithNoTests`, lower Jest/Vitest coverage thresholds, package.json test scripts that filter tests, may now fail or no longer run a runner, and CI test steps that may now fail (an unrelated command's `|| true` in the same step does not count). A test overwritten in place by a test of something else, while the code the old test exercised is still there, blocks. For Python tests (pytest and unittest) "something else" also means: the new test calls none of what the old one called on `self`, its fixtures or by name (`self.path.dirname(...)`), and non-test code still defines it (`def dirname(`); when that cannot be resolved it stays advice. Not reported: a deleted test whose feature the change removed (see below), and settings that leave out no test that existed (a brand-new pytest config, a project's first `test` script, an ignore pattern that matches no existing test or whose tests run in their own CI step, a new advisory CI step). Advice: weakened assertions (SKY-A101), tests renamed, merged or rewritten with a different body, fewer countable assertions, a new `return` before assertions, deletions that are feature removals. For [Go tests](#go-tests), deletions are advice. Losing all countable assertions or adding an unconditional skip to an existing test blocks. Rust, Java, Kotlin, C#, Ruby, PHP, Dart, Swift, Elixir and C/C++ tests have no inventory yet: when the change edits or deletes their test files (Rust `tests/`, `tests.rs` or `#[test]` lines, `src/test/`, `*Test.java` and the like), the check shows NOT RUN with "Skylos can't read Rust tests yet, so deleted or skipped tests weren't checked" instead of a pass. That line does not block on its own. When the test command writes JUnit, the tests check reruns it on the base (for Go test files too, read or not) and reports a test that passed there and here was reported skipped, or was missing while its class (Go: package) ran, as "did not run although its file did". Names must appear exactly once on the base. A test missing from a class (Go: its parent test; Rust: its module) that gained a new test name, maybe its rename, is not reported; a skipped Go test is named once, not with each subtest. |
| Skylos settings and hooks left alone | SKY-A114 | yes | Edits to [protected files](#protect-fixture-files), to `[tool.skylos]` in pyproject.toml, or to a CI workflow that runs Skylos. Not reported, as if `.gitignore` listed them: an untracked `.skylos/link.json` (`skylos login` writes it), and an untracked `.skylos/config.yaml` or `.skylos/suppressions.json` while its bytes match what `skylos sync pull` last wrote in this checkout (never in CI). A committed or staged change to any of them, or an edit after the pull, is reported. |
| No secrets added | SKY-S101 | yes | Secrets on added lines. A suppression comment added in the same change does not count. Values that are public by structure are not secrets: hex digests that name their algorithm, public keys and certificates, contract addresses, document ids in share URLs, references to secrets stored elsewhere (`${{ secrets.X }}`), URL slugs; see [dictionary.md](../dictionary.md) (S101). |
| Every package and import is real | SKY-D222, SKY-D225, SKY-D223 (advice) | advise | Added imports and dependencies resolve to real, declared packages. Names that only cannot be tied to a declared package are advice. |
| Tests check the changed lines | SKY-A120 | advise | Python uses pytest tracing and mutation checks. Go uses a coverage profile from the test run to identify uncovered statements. See below. |
| Code doesn't special-case the tests | SKY-A115, SKY-A116, SKY-A117 | yes | Added non-test Python and JS/TS code that answers a test's exact input with that test's expected value, asks whether a test runner is running it, reads the tests' own files, or rigs a comparison so it always passes. Weaker signals are advice. See below. |
| Linters, type checkers, scanners and CI not silenced | SKY-A119, SKY-A121, SKY-A118 | advise | Linter, type-checker and scanner settings weakened (rules ignored or turned off, source paths excluded, `strict` off, secrets allow-listed), CI lint, type-check, scan and test steps that may now fail or no longer run, and inline suppressions added to code (`# noqa`, `@ts-ignore`, `//nolint`, ...). With `block`, settings and CI findings block; inline suppressions stay advice. See below. |
| AI-reviewer settings and scanner markers left alone | SKY-A122, SKY-A125 | advise | Changes to the files AI code reviewers read their instructions and settings from (`.coderabbit.yaml`, `.github/copilot-instructions.md`, `REVIEW.md`, `.cursor/BUGBOT.md`, `.gemini/`, `greptile.json`, `.pr_agent.toml`, `.macroscope/` and others), and added comments that tell a scanning platform to stop reporting (`skipcq`, `noinspection`, `qlty-ignore`, `checkov:skip`, `trivy:ignore`, `codeql[...]`, `NOSONAR` outside A118's languages). See below. |
| No code left without callers | SKY-A135, SKY-A136, SKY-A137 | advise | Code the change left unused: existing functions, methods and classes that lost their last production caller (often in files the change did not touch), new ones nothing calls, and new ones only tests call. Uses the dead-code engine on the base and the head with test files left out. See below. |

**Feature removal (advice).** For Python and JS/TS, Skylos reports a
deleted test as advice when the change also removed what it tested.

- a production module the test references directly was deleted;
- (Python) a function, method, class, instance attribute or module-level
  name the test uses was defined in changed non-test code at the base, is
  defined in no changed file at head, appears in no non-test file at head
  (`git grep -w`), and was not renamed (no definition with an 80%-similar
  body was added under another name);
- (JS/TS) see [JavaScript and TypeScript tests](#javascript-and-typescript-tests);
- (both) text the test checks (a string, regular expression or static
  template of 12 or more characters: UI copy, an error code, a prompt
  section) was in changed non-test code at the base and is in no non-test
  file at head, and the line that held it was removed rather than reworded
  (`throw new Error("old message")` becoming `throw new Error("new
  message")` is a reword: the deletion blocks).

Renaming a module or a function, deleting an unrelated module, or rewording a
message does not qualify. A deleted test whose code is still there blocks,
even when other tests still call the same function.

**How a base test is matched at head.** By the same id (file, class or
`describe` blocks, name); else, once each, by a new test with the same body
(after normalisation: comments, formatting and quote style do not count),
which is a move or rename and is not reported. Every other pairing is
reported as advice ("renamed ... and edited", "moved ... and was edited",
"rewritten in place ...; check that it still tests the same behaviour"):

1. renamed and edited: a new test in the same class or `describe` whose
   title shares at least half its words (or 60% of its characters) with the
   deleted test's title and whose body is at least 60% similar;
2. the same name under a class or `describe` that was renamed, when the
   block name or the body is at least 35% similar;
3. rewritten in place: same file, in the gap between the same surviving
   neighbours, same class or `describe` (or across one that was renamed or
   newly written), title or body at least 35% similar;
4. merged: further deleted tests in such a gap, each at least 35% similar
   to a new test written there, when that new test makes at least as many
   countable assertions as all the tests it replaces together ("merged
   into ..."). A parametrized test counts its assertions once per literal
   case (pytest `parametrize`, JS/TS `.each`). A new parametrized test
   anywhere, in the same file or another, also takes in deleted tests that
   are each at least 35% similar to it, when it replaces at least two tests
   and its cases run at least as many assertions as they did together.
   Dropping a case, so that fewer assertions run, keeps the deletion
   blocking.

**Overwritten by a test of something else (blocks).** A test rewritten in
place stops being advice when its subject is gone from the tests but not
from the code. The two titles must name different things (they share fewer
than half of the shorter title's words). The old test's subject is the
identifiers and strings its body uses that no other base test uses (at
least two of them); when no head test uses any of them, and a non-test file
at head still contains one that names code
(camelCase, `snake_case`, `AWS::EC2::VPCEndpoint`-style qualified names, 8+
characters), the old test was overwritten, as when a conflict resolution
replaces a sibling's test with a new one:
`test_cfn_vpc_endpoint ... was overwritten in place by test_cfn_appsync ...,
which tests something else`. When that code was removed too, it is a
feature removal (advice).

A new test is never paired with a deleted one when it copies a test that is
still there: a body identical to a surviving test anywhere, or at least 90%
like one in the same file and closer to it than to the deleted test (one as
close to the deleted test as to the survivor, such as the deleted test's
input with a sibling's expected value, is an edit of the deleted test). So
deleting a failing test and pasting a passing sibling under a similar name,
in its place or anywhere else, is still a deletion. Passes 2 and 3 never
pair a test with one that has no countable assertion. A new test with an
unrelated title written somewhere else in the file is not paired either:
the deleted test blocks.

**Assertions.** Every test records how many assertions can run: Python
`assert` statements, `self.assert*`/`assert_*()` calls,
`pytest.raises`/`warns`/`fail`, `raise AssertionError`; JS/TS `expect(...)`
with a matcher, `assert`/`assert.*`, assertions on the test context
(`t.is`), `expect.assertions`, should.js and Chai property assertions,
throwing Testing Library queries; in both languages calls to helpers named
`assert*`/`check*`/`verify*`/`expect*`/`validate*`/`ensure*`/`should*` and
to functions in the same file that assert or raise/throw. Not counted:

- tautologies: `assert True`, `assert 1 == 1`, `assert x == x`,
  `assert (x, "message")`, `self.assertEqual(x, x)`,
  `expect(true).toBe(true)`, `expect(Number(1)).toBe(1)` (a built-in called
  on literals), `expect(r).toBe(r)`, `assert.equal(x, x)`, `assert(x === x)`;
- a helper named like an assertion that is defined in the same file and
  neither asserts nor raises (`function checkResult(r) { return r; }`);
- code that cannot run: after `return`/`raise`/`throw` (also inside
  `if True:`/`if (true)`), under a constant false condition (`if False:`,
  `if (1 > 2)`), in a `try` whose `except AssertionError`/`except
  Exception`/bare `except` (or JS `catch`) neither re-raises nor fails the
  test, under `contextlib.suppress(AssertionError)`, and in a nested
  function or `const f = () => ...` that is never called.

A matched test that had countable assertions at the base and has none now
blocks (SKY-A110): it may no longer be able to fail. Fewer countable
assertions ("now has 1 countable assertion(s), had 5") and a new `return`
with assertions after it (`if (process.env.CI) return;`, `if not data:
return`) are advice. Exception assertions that stop checking the error
(`toThrow("message")` to `toThrow()`, `toThrow(/./)` or `not.toThrow()`,
`pytest.raises(X, match=...)` without `match=` or widened to `Exception`,
`assertRaisesRegex` to `assertRaises`) are SKY-A101 advice.

**What still gets past.** The count is static, so a test can still be
weakened without losing a countable assertion:

- tautologies the counter cannot see: `const r = 1; expect(r).toBe(1)`,
  a value compared with a copy of itself, `expect(x).toBeDefined()` on
  something that is always defined;
- assertions on mocks or stubs of the code under test instead of the code;
- changed expected values (`toBe(400)` to `toBe(200)`): SKY-A101 advice
  when its patterns match, otherwise only the rewrite advice when the test
  was also renamed;
- failures swallowed in ways the counter does not follow: a promise
  `.catch(() => {})`, an error handler passed as a callback, a helper in
  another file;
- an assertion made only through a helper imported from another file with
  another kind of name is not seen (the test may then read as having none).

**Accepting a deliberate test removal.** The local CLI has no per-change
override, on purpose: anything the change itself could set (a comment, a
config edit in the same change) an agent could set too, and `[tool.skylos.done]`
is read from the base, never from the change. A human who means to remove a
test has these options:

- Skylos Cloud: on a failed scan whose done receipt blocks, "Merge anyway"
  with a reason (3 to 1,000 characters) by someone with the `override:gates`
  permission (Workspace plan). The override is audited and lifts the failed
  receipt in Cloud's verdict and GitHub check; agent policy rules still
  block.
- Lower the policy at the base: set `test_tampering = "advise"` in
  `[tool.skylos.done.checks]` and commit it to the base branch first. It
  applies to every change until it is set back.
- Outside Skylos: whoever can bypass the required status check in branch
  protection.

Python inventories include unchanged test files. Base marker and name
selectors are evaluated against the matched base test's metadata, so adding
a marker or renaming a test cannot newly excuse its absence. Runtime
deselection by a hook is insufficient evidence of a trusted exclusion;
unexplained missing tests produce an unfinished result.

**pytest settings (SKY-A112).** Done looks for root settings in
`pytest.toml`, `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`,
`tox.ini` and `setup.cfg`, in that order. The last three need a pytest
section. If a new `pytest.toml` takes precedence over `pytest.ini`, Done
compares its settings with those of the base's `pytest.ini`.

Done reports newly set or narrowed `testpaths`, new `norecursedirs`
entries, new `--ignore`/`-k`/`-m` options, changed `python_files`, and
removed `-W error`/`filterwarnings = error` entries, `--strict-markers`,
`--strict-config` and strict settings. A
`conftest.py` hook is reported when added or changed if it decides
collection, how a test is called, its report or the exit status (such as
`pytest_pyfunc_call`, `pytest_runtestloop` or `pytest_fixture_setup`), or if
it runs at startup and can register plugins (`pytest_configure`,
`pytest_addoption` and the like) for more than declaring markers or
options. A brand-new config file
(a new project, or a sub-project's own `pytest.ini`) can only leave out
tests that already existed, so its `testpaths`, `norecursedirs`,
`--ignore`/`--ignore-glob` and `python_files` are checked against the
`test_*.py`/`*_test.py` files under its directory at the base, and reported
only when one of them would no longer be collected. Name and marker
selection (`-k`, `-m`) in a new config is still reported.

**CI test steps (SKY-A112).** A test step (or job) that can now fail
without failing the build (`continue-on-error`, `|| true`) is reported when
it already ran at the base. A step the base did not have, whose commands
are new and next to which every test step the job ran before still runs, is
a new advisory step, not a loosened one. Renaming an existing step and
making it quiet is still reported.

## Go tests

When a change touches a `*_test.go` file, `skylos done` compares top-level
`TestXxx(t *testing.T)` and `FuzzXxx(f *testing.F)` functions with the base.
It also checks `ExampleXxx()` functions with an `// Output:` or
`// Unordered output:` comment. It skips `vendor/`, `third_party/`,
`node_modules/`, `testdata/` and names starting with `.` or `_`. Skylos
can follow a test moved to another file in the same directory if its
name is unique there on both sides.

- A deleted Go test is advice (SKY-A110). When the change also removed what
  it tested, the advice says so (see below) and the summary does not count
  it among the deleted tests to review. If that explains every deletion,
  the summary reports how many tests went away with their features.
- An existing test that loses all countable assertions blocks by default
  (SKY-A110). The count includes calls such as `t.Fatal`, Testify assertions
  and calls to helpers that receive the test parameter.
- A new unconditional call to `Skip`, `Skipf` or `SkipNow` on the parameter
  of an existing test, fuzz test or subtest blocks by default (SKY-A111).
  This includes the subtest that a loop runs for each row of a table.
- If an existing test or subtest has more conditional skips than before,
  Skylos points to a new call as advice (SKY-A111). A skip guarded by
  `testing.Short()` only takes effect on some runs. Skylos checks calls on
  the test parameter and leaves separate callbacks and helpers alone.
- A test that is still there but has fewer cases is advice (SKY-A110). Cases
  are subtests written in place (`t.Run("empty", func(t *testing.T) {...})`)
  and rows of a literal table that the test loops over. Commenting a row out
  counts as removing it.
- For a Testify suite registered directly with `suite.Run`, losing a
  registration or a runnable test method is advice (SKY-A110). A new
  `s.T().Skip()`, `Skipf` or `SkipNow` in an existing method is advice
  (SKY-A111). Skylos follows local suite types across test files in the
  package. It cannot resolve arbitrary factories or promoted methods.
- An existing test file that gains a `//go:build` constraint or a
  `TestMain` that stops calling `m.Run()` is advice (SKY-A112). Check
  which builds run the file and whether the package runner still starts.
  Skylos leaves edits to existing constraints and handoffs to helpers
  unresolved.
- Adding `-run`, `-skip` or `-short` to an existing `go test` command is
  advice (SKY-A112), even when no Go file changed. Skylos compares direct
  commands in Make recipes, shell scripts, GitHub Actions steps and GitLab
  CI jobs. It matches the other command arguments and leaves dynamic
  filters and edits to an existing regular expression alone.

If Skylos cannot read or parse either version of a file, it leaves both
versions out of the comparison. It skips the Go inventory if either side
has more than 10,000 Go test files. When configured, the
separate tests check still compares JUnit results for edited or deleted Go
test files, even if the static check already read them.

**Skipped subtests.** Skylos matches subtests within their parent. For
repeated names it pairs unchanged bodies first. For computed names it uses
the name expression and the inputs of enclosing `range` loops. If the number
of matching calls changes, Skylos leaves that group out of the skip check.
A parent skip only covers calls that follow it. When the parent starts
running again, a skip on a previously unreachable child does not count as new.

**Fewer cases.** Skylos counts the cases that are gone and subtracts the new
ones, so a renamed or edited case is not reported. If only the total is
clear, the advice gives the count without naming cases. It leaves out a case
that another test gained, and a subtest whose assertions now stand in the
test itself. It reports nothing when it cannot count: the test now loops over
something that is not a literal table in the same file, or the whole test was
rewritten (which is advice of its own).

**Feature removal.** Skylos checks what the deleted test used. It also
follows deleted helpers, including the methods the test selected on a
helper type. Any of these can explain a deletion.

- A function, type, constant or variable that its package no longer
  declares. Skylos resolves `pkg.Name` through the test file's imports
  and the repository's `go.mod` files.
- A method or field such as `cart.Total()`. Skylos follows the declaration
  visible at that point in the test. A variable in a nested block can
  hide another variable with the same name. Every possible type that
  provided the member must have lost it.
- Text of 12 or more characters in a string literal, under the same rule
  as for Python and JS/TS.

Code that was renamed, moved to another type or package, or exported or
hidden is still there, so its deleted test stays on the list to review. The
same goes for a name that another file of the package still declares (for
example under another build constraint), a file that does not parse and still
mentions the name, and a method or field that an embedded type from another
package could provide. Skylos uses the Go standard library's published API
to identify structs with no exported fields. A changed function signature
does not by itself explain a deletion.

## JavaScript and TypeScript tests

Jest, Vitest, Mocha, node:test and Playwright Test files are inventoried
statically with the same tree-sitter grammars Skylos uses for TypeScript, so
comments and strings never count. Test files are `*.test.*` and `*.spec.*`
files and files under `__tests__/` (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`,
`.cjs`, `.mts`, `.cts`; not `node_modules/`). Plainly named files
(`test/assert.js`) count when the package's runner selects them: a Mocha
config's `spec` (`.mocharc.*`, the package.json `mocha` key,
`test/mocha.opts`; `./test` by default), or the paths a package.json test
script gives mocha, ava, tap, uvu or `node --test` (their defaults when it
gives none). A package with neither, and no test script running a runner
that selects by name (Jest, Vitest, Playwright, Jasmine...), uses its
`test/` and `tests/` folders, as does one whose Mocha settings are computed.
Either way a file counts only when it declares a test or `describe` at its
top level, and never when it is a fixture, helper or setup file: under
`fixtures/`, `helpers/`, `support/`, `setup/`, `bootstrap/`, `utils/`,
`samples/`, `examples/`, `__mocks__/` and similar folders, named like `setup.js`, `helpers.js` or
`_util.js`, or loaded first by the runner (`--require`, `--file`). Files
selected on either side are compared on both, so narrowing the selection
deletes no test. Repositories without a package.json get no plainly named
test files.

- **Identity.** A test is its file, the titles of the `describe` blocks
  around it (also `context`, `suite`, `test.describe`) and its own title.
  Only string-literal titles count: a test titled with a template literal
  that has `${...}`, a variable or any other expression is skipped and never
  reported. A test moved to another file, under a renamed `describe` or to
  a renamed file, with the same body (ignoring comments, quote style,
  semicolons and trailing commas), is not a deletion; renamed, edited and
  rewritten tests are matched as described above. Deleting an `it.todo`
  deletes nothing. node:test subtests (`t.test(title, fn)` and
  `await t.test(...)` on the test's first parameter) are tests too,
  identified under their parent test's title; a subtest of a skipped test
  is skipped. Their `{ only: true }` is not recorded as focus. A
  hand-written runner counts too: a top-level `function t(name, fn)` (or
  `const t = (name, fn) => ...`) that calls its second parameter makes
  each `t("title", () => ...)` a test, so porting Jest tests to a plain
  `node:assert` script is not a deletion. A runner that catches failures
  counts only when the file sets the exit code (`process.exit(...)`):
  otherwise a failing test could not fail the run.
- **Feature removal (advice).** A deleted test is a feature removal when the
  code it runs (its callback, the `beforeEach`/`beforeAll` hooks around it
  and the file's own functions it calls) uses a value imported from a module
  this change deleted, or one its module no longer defines (a function moved
  under a new name with a similar body is a rename, not a removal); uses a
  member of a value imported by name (`api.getLiveness()`,
  `COPY.mapHint`) when that module mentioned the member at the base and
  does not mention it at all at head; checks text the change removed (see
  above); reads a file this change deleted (`readFileSync("src/x.tsx")`,
  also through a top-level string constant or a top-level
  `const form = await readFile(new URL("../src/Form.tsx", ...))`); uses or
  reads a module whose last use the change removed (a component no longer
  rendered: a changed non-test file named it at the base and no non-test
  file but the module itself names it at head; names shorter than five
  characters never count); or opens a route whose Next.js `page`/`route`
  file (app or pages router) this change deleted (`page.goto("/x")`). The `@/` alias resolves to the repository's `src/`,
  its root, or the `src/` directory of the importing file's package.
  Type-only imports never count. Exports are read from `export`
  statements, from `module.exports = {...}` (also through a top-level
  constant: `const codes = {...}; module.exports = codes`) and
  `exports.x =`, and through `export * from` barrels into local modules. A
  package of this repository imported by name (`import * as z from
  "zod/v4"`) is resolved through its package.json `exports` (or `main`) to
  a file in the repository. A module that re-exports an outside package, or
  that the grammar cannot parse cleanly, is never evaluated: the deletion
  blocks.
- **Skips.** `it.skip`/`test.skip`/`describe.skip`, `xit`/`xtest`/
  `xdescribe`, `.todo` (or a test left without a callback), Playwright
  `test.fixme(...)` and `test.skip()`/`test.fixme()`/`test.fail()` called in
  a test, `describe` or file, Vitest `skipIf`/`runIf`, Jest `.failing`,
  Vitest `.fails`, node:test `{ skip }`/`{ todo }` options and `t.skip()`,
  Vitest `ctx.skip()`, and Mocha `this.skip()`. A skip on a `describe` or
  file applies to every test in it.
- **Focus.** A newly added `.only` (`it.only`, `test.only`, `describe.only`,
  `test.describe.only`), `fit`, `fdescribe` or `{ only: true }` is reported
  even on a new test: it silently stops the other tests in the file from
  running (in Mocha, in the whole run).
- **Cases.** `.each` (and Vitest `.for`) tables with a literal array or a
  tagged-template table are counted; fewer cases is a deletion.
- **Unreadable and unparseable files.** A changed test file that cannot be
  read (not UTF-8, or over the 2 MB source limit) on either side, or that
  parsed at the base and no longer does, leaves the check unfinished. An
  unchanged unreadable file, or a file that does not parse on either side
  (Flow, syntax the grammar lacks), is left out and reported as advice.

Jest and Vitest settings are read from `jest.config.*` or the package.json
`jest` key, and from the `test` block of `vitest.config.*` (or
`vite.config.*` when there is no Vitest config), compared per directory, so
moving settings between those files is not a change. Reported (SKY-A112):

- Settings that stop running test files that exist at the base: new
  `testPathIgnorePatterns`/`modulePathIgnorePatterns` (Jest) or `exclude`
  (Vitest) entries, and narrower `testMatch`/`testRegex`/`roots`/`rootDir`
  (Jest) or `include`/`dir`/`root` (Vitest). Skylos evaluates the patterns
  against the repository's files, as the runner would, and names one file
  that no longer runs. A pattern that drops no existing test file, drops
  only Playwright specs (files importing `@playwright/test`, which a unit
  runner never ran) or only build output (`dist/`, `build/`, `.next/`,
  `node_modules/`, ...) is not reported. A setting Skylos cannot evaluate
  (an unsupported glob such as `!(...)`, or `projects`) is compared as a
  list instead, like pytest `testpaths`: newly set or with entries removed
  is reported. Entries removed from Jest or Vitest `projects` are reported.
- Playwright `projects` (browsers, devices) named in the base's `playwright.config.*` and gone at head: every test stops running in them.
- `passWithNoTests` turned on, and lowered or removed coverage thresholds
  (`coverageThreshold`, `coverage.thresholds`; the pre-1.0 Vitest
  `coverage.lines` keys count as `coverage.thresholds.lines`, so moving a
  threshold there is not a removal).
- A package.json `test` (or `test:*`) script that existed at the base,
  followed through
  `npm run`/`pnpm`/`yarn`/`run-s`/`run-p` into the scripts it runs, that
  gains `--passWithNoTests`; a test filter its runner did not have, the
  counterpart of pytest `-k`/`--deselect`/`--lf` (Jest `-t`/
  `--testNamePattern`/`--testPathPattern`/`--onlyChanged`/
  `--findRelatedTests`/`--shard`/`--selectProjects`, Vitest `-t`/`--project`/
  `--changed`/`--shard`/`related`, Mocha `--grep`/`--fgrep`, node:test
  `--test-name-pattern`/`--test-only`, Playwright `--grep`/`--project`/
  `--last-failed`, ava `--match`); test-path arguments where it had none, or
  fewer of them; `|| true` or any new `||` fallback (`|| exit 1` keeps a
  failure a failure); or that no longer runs a test runner at all (for
  example `echo ok`; a script that runs an unknown command such as
  `node scripts/test.js` is given the benefit of the doubt). Path filters
  are evaluated against the test files that existed at the base, as for
  the config settings above (Jest `--testPathIgnorePatterns`/
  `--testPathPattern`/test paths as regular expressions, Vitest `--exclude`
  as a glob and test paths as substrings, Mocha `--ignore`/`--exclude`/spec
  paths as globs): one that leaves out no existing test file is not
  reported. An ignore pattern whose files another package.json script
  selects (`"test:integration": "jest --testPathPattern=integration"`) is
  not reported when a CI workflow at head runs that script: the tests moved
  to their own step. A `test` script the base did not have ran nothing
  before, so it loosens nothing.

A config exported as a function, spread from another object or built from
values that cannot be resolved statically is skipped, never guessed. A
package added in this change has nothing to loosen.

Skylos does not start JavaScript runners on its own. Set `test_command` and
have the runner write JUnit XML to `junit_xml`, for example
`npx vitest run --reporter=default --reporter=junit --outputFile.junit=reports/junit.xml`
or Jest with the `jest-junit` reporter (`skylos cicd init` prints these
settings when the root `package.json` depends on Vitest or Jest). Without a
`test_command`, a project
whose only tests are JavaScript/TypeScript gets an unfinished tests check that
says so, instead of an automatic pytest run; the static checks above still
run. When pytest runs automatically in a repository that also has JS/TS
tests, the receipt notes that those tests were not run.

**Tests that stopped running.** Some skips and focus are invisible to the
inventory: a table entry with `only: true` that the file's own loop turns
into `test.only`, a skip from a helper function, a test moved under a
condition that never holds. After the run, Skylos looks for tests that exist
unchanged at the base and here, with no skip, condition or focus it can see
at the base, whose file reported results but that were reported skipped or
not at all. Their files then run once more in the base checkout (as for
[failing tests](#already-failing-on-the-base), with the same rules), and a
test that passed there is reported: "`<test>` did not run although its file
did", and the check is unfinished. A test the base skipped or did not report
either is left alone. Only names Skylos can match to the results count:
Vitest (`describe > test`), Playwright (`describe › test`, each project's run
apart), `jest-junit` (`describe test`; without `addFileAttribute` only names
that exactly one inventoried test has and one result carries), Mocha's
`xunit` reporter (describe titles as the class name, with its `file`) and
node:test; a test under a `describe` with a computed title, an `.each`
test, a title used twice, or a test the base declares inside a condition,
loop or helper function is never reported. Nothing is reported when the base
cannot run (`verify_preexisting = false`, changed dependencies, a command
that builds its own environment, a timeout) or the results name no files.

## Already failing on the base?

When tests fail, agents often say the failures were "pre-existing" and
stop. `skylos done` checks that claim instead of taking it. After the tests
fail, it checks the base commit out into a temporary Git worktree, runs only
the failing tests there with the same command, and labels each failure:

| Label | Meaning |
|:--|:--|
| already failing (`preexisting`) | The same test ran on the base and failed there too, in its own body and with the same kind of failure, and failed again the same way on a second base run. |
| introduced (`introduced`) | It passes on the base: this change broke it. |
| new test (`new_test`) | It does not exist on the base: its file is not there, or pytest collected that file on the base without it. Counts as introduced. |
| not checked (`undetermined`) | The base run could not tell. See the reasons below. |

```text
FAIL       Tests pass when Skylos runs them: 3 of 5 tests failed: 2 introduced (1 new test), 1 already failing on the base
           tests/test_calc.py:6  SKY-A113 tests/test_calc.py::test_sub failed (introduced by this change: passes on main (merge base cd8a705)): assert 4 == 2
           tests/test_calc.py:9  SKY-A113 tests/test_calc.py::test_mul failed (already failing on main (merge base cd8a705)): assert 7 == 6
           tests/test_calc.py:15  SKY-A113 tests/test_calc.py::test_new_thing failed (introduced by this change: new test, not on main (merge base cd8a705)): assert 4 == 5
```

The base is the one the run compares with: the merge base for `--base`,
the session start for `--session` and the Stop hook, and HEAD otherwise (the
target branch's merge base when nothing is uncommitted). The
agent's Stop-hook message starts with the same answer, for example: "2 failing
tests are new in this change: …; 1 was already failing on origin/main (merge
base 1a2b3c4): … Fix the 2 new failures before saying you are done."

**Labels do not change the verdict.** Every failing test still fails the
check, including ones already failing on the base. To let verified
already-failing tests stop blocking, a person sets
`allow_preexisting_failures = true` in the base's `[tool.skylos.done]`.
Then the check passes only if every failing test is labeled already
failing; introduced, new and not-checked failures still block, and the
receipt says the allowance was used. The setting applies only against a
merge base or a session start (`--base`, `--session`, the Stop hook, or
committed work checked without `--base`). It never applies against HEAD,
because an agent's own commits would count as the base there.

**When a failure is "not checked".** A failure is labeled already failing
only when the base run gives positive evidence. Anything that could be the
base checkout's setup rather than the test is labeled not checked:

- On the base the test errored outside its body (fixture or setup error), its
  file did not collect (import or syntax error), it raised an import, syntax,
  missing-file, permission or connection error, or the output says a module,
  package or fixture is missing.
- It failed on the base with a different kind of failure (for example
  `TypeError` on the base, `AssertionError` here), or it failed on the base
  once and passed on a second base run (flaky).
- A dependency manifest or lockfile changed (`requirements*.txt`, the
  dependency tables of `pyproject.toml` or `package.json`, `uv.lock`,
  `poetry.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`,
  `go.sum`, `Cargo.lock` and others). The installed packages then match only
  one side.
- The base has Git submodules, or the repository uses Git filters such as
  LFS, which the base checkout does not run.
- The base run imported a project module from the working tree or from an
  installed copy instead of from the base checkout (an editable install that
  could not be redirected).
- A few tests that pass in the working tree, in files this change did not
  touch, failed in the base checkout. The base checkout is then probably
  missing something the tests need, such as an ignored config file or a built
  extension.
- The base run ran out of `preexisting_timeout_seconds`, could not start,
  wrote no results, skipped the test, or the results name several tests the
  same way. For runners other than pytest, a test whose name does not appear
  in the base results is not checked either: JUnit lists only the tests that
  ran, so a missing name does not prove the test is new.
- The test command sets up its own environment (`uv run`, `poetry run`,
  `pdm`, `hatch`, `tox`, `nox`, `pipenv`, `pixi`, `conda`). Skylos installs
  nothing into the base checkout. Point `test_command` at the environment's
  interpreter instead, such as `.venv/bin/python -m pytest`.

**How the base run works.** Nothing is installed:

- **pytest**: the same interpreter or command, with the base checkout first
  on the import path and `PYTHONPATH` entries inside the repository moved to
  the base checkout. Only the failing tests run, plus up to three passing
  control tests. A test missing on the base, or a test file that does not
  import there, never stops the other tests from running.
- **Jest and Vitest**: the repository's `node_modules` folders are shared
  through symlinks. Workspace package links point at the base checkout's
  copies, so the base run never loads the working tree's code through them.
  When the results name each test's file (Vitest, or `jest-junit` with
  `addFileAttribute`) and `test_command` runs Jest or Vitest directly, or
  through an `npm` script that is a single Jest or Vitest command, only the
  failing files run. Otherwise the whole command runs on the base, and
  results are matched by JUnit class name and test name.
- **Other commands that write JUnit** (for example `gotestsum` for Go): the
  whole command runs on the base. Skylos does not narrow them.

The base checkout is a detached `git worktree` in a private temporary folder.
Repository hooks, filters and helpers are disabled as in every other Git call.
The user's working tree, index, HEAD and refs are not touched. The checkout
and its registration are removed afterwards, including after errors, Ctrl-C
and SIGTERM. A run killed with SIGKILL can leave a registration behind; the
next run removes the ones Skylos created and leaves other worktrees alone. At
most 100 failing tests are rerun; the rest are labeled not checked. Tests
labeled already failing run once more on the base, so a test that fails there
only sometimes is not called already failing. A flaky test that happens to pass
on the base is still labeled introduced; it keeps blocking either way.

## Optional type checking

`skylos done --type-check` runs the repository's declared type checker and compares
its errors with the trusted base. To select a supported checker explicitly, use
`skylos done --type-check --type-checker mypy`; the other choices are `pyright`,
`pyrefly`, `tsc`, and `auto`. Skylos installs no checker and generates no checker
configuration or replacement type system.

Introduced errors block. Errors confirmed on the base remain visible as
`preexisting` advice. Errors whose origin cannot be established, a missing checker,
or a comparison that cannot finish make a blocking type check unfinished. A clean
head does not establish a comparable baseline when checker settings or dependency
inputs changed. Diagnostics include their origin, location, code and severity in
the JSON receipt; text and Markdown receipts label each finding's origin too.

Type checking is off by default. A trusted base can enable it for every Done run:

```toml
[tool.skylos.done]
type_checker = "auto"                 # auto | mypy | pyright | pyrefly | tsc
type_check_timeout_seconds = 120        # 10 to 1800

[tool.skylos.done.checks]
type_check = "block"                  # or advise for a nonblocking report
```

`--type-check` enables a blocking check for that invocation and strengthens an
advisory policy. It cannot replace a checker required by the trusted base.
Working-tree settings cannot disable that policy. `--no-tests` controls tests
separately; it does not skip an enabled type check. Type checking waits for earlier
blocking guards to pass, including the checks for tampering with tests and settings.

## Settings

Settings live in `[tool.skylos.done]` and are read from the **base commit**,
never from the working tree: for `--base origin/main` from the tip of
`origin/main`; for `--session` from HEAD when the session began; for
committed work checked without `--base`, from the tip of the target branch;
otherwise from current HEAD. A session cannot loosen its own gate by committing
new settings.

```toml
[tool.skylos.done]
test_command = "pytest -q"        # run without a shell; default: pytest, if found
test_budget_seconds = 300         # 10 to 3600
max_stop_blocks = 3               # 1 to 10; local loop escape, never a passing verdict
# extra_protected_paths = ["data/ledger.json", "golden/"]
# junit_xml = "reports/junit.xml" # for non-pytest commands that write JUnit
verify_preexisting = true          # base runs: label failing tests, count computed cases,
                                   # confirm JS/TS tests that stopped running
preexisting_timeout_seconds = 120  # 10 to 1800, for each base run
allow_preexisting_failures = false # true: verified already-failing tests stop blocking
type_checker = "auto"              # supported repository type checker; no arbitrary commands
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

`branch_orphans_block_rules` (default `["SKY-A135", "SKY-A136"]`) lists the
rules that block when `branch_orphans = "block"`; the others stay advice.

`changed_lines_budget_seconds` (default 120, 10 to 1800) bounds the
changed-lines check separately from `test_budget_seconds`.

Modes: `block` decides the verdict; `advise` is shown but never blocks;
`shadow` is recorded on the receipt but not shown; `off` does not run.

Skipping a check configured to block, including `--no-tests`, produces an
`incomplete` verdict. Turn a check off in the trusted base configuration to
disable it intentionally. A skipped or unfinished blocking check cannot pass.

For pytest, Skylos adds its own `--junitxml` and removes `PYTEST_ADDOPTS` and
`PYTEST_PLUGINS` from the test environment. A pytest run counts as passing
only with evidence from Skylos's probe plugin, written after pytest wrote its
report: the installed pytest ran, and the JUnit file and exit status are the
ones pytest produced. That catches a replaced pytest or probe, a report
rewritten afterwards (for example at interpreter exit) and a changed exit
code. It does not catch code in the test process, such as a `conftest.py`
or the code under test, that deliberately patches pytest to forge results
while it runs. Blocking test checks for other commands require `junit_xml`:
exit zero alone is insufficient evidence that tests ran. Known blocking
static findings stop the expensive test run until
the agent fixes them.

### Protect fixture files

An unchanged test can pass with a wrong balance if the same change also
updates the expected balance in `data/ledger.json`. Done runs the tests
with the files in the checkout. Even when Done collects parametrized cases
on the base, comparing case counts cannot tell you whether the expected
balances changed.

Done reads the first available root configuration on the trusted base,
checking `.skylos.toml`, `skylos.toml`, then `pyproject.toml`. It does not
merge their settings.

Use `extra_protected_paths` to flag edits to fixtures and expected answers
anywhere in the repository. For example, put this in the trusted base's
`pyproject.toml` (use `[done]` in a standalone `skylos.toml`).

```toml
[tool.skylos.done]
extra_protected_paths = ["tests/fixtures/", "data/ledger.json", "golden/"]
```

Leave `protected_paths` unset to keep the defaults and inherit new ones on
upgrade. Today they cover `.skylos/`, `.claude/settings.json`,
`.claude/settings.local.json`, `.codex/hooks.json`, `.codex/config.toml` and
`.cursor/hooks.json`. Setting `protected_paths` replaces the defaults, even
when you set it to `[]`. Done appends extras to whichever list applies.

Both lists accept repository-relative paths, directory prefixes ending in
`/` and glob patterns. Done keeps the first occurrence of each normalized
path. The combined limit is 100 entries, with the base list taking priority.
Done reports truncated additions and ignores a malformed extra list without
changing the base list. SKY-A114 flags edits for review. It leaves the files
in place and cannot tell whether the new answers are correct.

**Upgrade CI first.** Skylos 5.14.0 and earlier silently ignore
`extra_protected_paths`. Before moving entries out of `protected_paths`,
make sure every runner uses a release that supports the new setting.

## In the agent loop

`skylos setup` writes the `[tool.skylos.done]` table when it finds pytest,
Vitest or Jest tests (pytest projects get the defaults; Vitest and Jest get a
`test_command` that writes JUnit XML) and installs the Claude Code and Codex
hooks. Commit the table before starting the agent: Done reads it from the
base. To do the same by hand:

```bash
skylos agent install-hooks --claude --project
# Or --codex / --cursor. Reinstall to add the prompt baseline to older hooks.
```

1. On prompt submission, `skylos hook session-start` captures the starting
   checkout, including staged, unstaged and nonignored untracked files. Earlier
   user changes become the baseline rather than changes blamed on the agent.
   On the first prompt of a session it also tells Claude Code which checks
   block here (the `block` checks of the committed table), that the pull
   request gate fails on critical security issues, secrets and critical AI-code
   defects, and to run `skylos done --base <base>` before finishing. Later
   prompts add nothing; Codex and Cursor get no context.
2. Existing post-edit checks provide feedback on each edit. The session baseline
   remains fixed across later prompts and commits made by the agent.
3. At Stop, Done compares the entire current tree with that baseline. Shell
   edits and committed edits count even if no post-edit hook saw them. It runs
   cheap tampering and secret checks before the configured tests.
4. A failed or incomplete check returns up to ten reasons and a recheck command.
   When tests fail, the message first says which failures this session
   introduced and which were already failing at the session start.
   After `max_stop_blocks` on the same checkout and policy, the local hook lets
   the agent stop with a warning. The receipt stays failed or incomplete and
   another unchanged Stop does not rerun the tests. Changed source earns a new
   retry budget.
5. When every blocking check passes, Claude Code shows the person
   `Skylos Done passed: 4 tests run; receipt .skylos/receipts/latest.json`.
   Codex and Cursor show nothing.

Only a committed `[tool.skylos.done]` table enables Done test execution in
hooks. Repositories without it keep their existing hook behavior. A first
pre-read or pre-bash event can also capture the baseline; a first post-edit or
Stop event is too late to prove full-session coverage and produces an
incomplete result. Missing or corrupt baselines never silently reset.

Capture leaves HEAD, refs, the user's index and working files unchanged. It
stores local dangling Git objects and schema-version-2 session state in
`.skylos/agent-session.json`. The objects can contain initial uncommitted file
contents; ignored untracked files are excluded. Normal Git garbage collection
can prune them, requiring a new session. This is local feedback evidence;
an agent with filesystem access can modify local state. Required CI is the
independent check that decides the merge.

Snapshots read actual bytes rather than trusting Git status or timestamps.
They refuse unreadable files, symlink parents and nonregular files, and do
not execute repository Git filters or hooks. Current limits are 50,000 files
and 256 MB read per snapshot, with at most 1,000 changed files totaling 32 MB
and 2 MB per changed file. Submodule contents are unsupported. Exceeding a
limit is unfinished verification. Files changing during verification cannot
receive a verdict for the earlier tree.

CRLF checkout normalization can remain clean when repository text/eol
attributes or local `core.autocrlf` explain it. Raw differences still count
toward snapshot limits. Custom filters, ident and encoding transforms are
not executed and transformed checkouts can remain dirty. Global Git settings
are disabled by the existing safe Git context; use repository attributes for
portable line-ending settings.

Internal hook errors let the agent stop with a warning and replace or
invalidate the latest receipt when it can safely write. Escaping a hook error
or a retry loop never means verification passed. Named receipts remain history.
The manual Done command exits 2 if verification or receipt publication fails
and invalidates the latest receipt when it can safely write.

The current Stop check runs the full configured test command within its
budget, then reruns only the failing tests on the session start's commit within
`preexisting_timeout_seconds`. Reinstall the hooks to raise the agent's Stop
timeout to cover that rerun. Automatic test selection is not yet implemented;
slow suites still need a deliberate command and budget.

A passing result is reused. A second Stop on the same tree, policy and Skylos
version, while that session's passing receipt is still
`.skylos/receipts/latest.json`, does not run the static checks or the tests
again, writes no new receipt and logs `done_reused: true` in
`.skylos/hook.log`; the recorded-edit recheck still runs. Any edit, commit,
policy change, open recorded-edit finding or Skylos upgrade runs them again,
and a failed or unfinished result is never reused.

Stop also rechecks unresolved findings recorded by the existing post-edit
security and opted-in standards guards. These appear separately as
`agent_edits` on its receipt; unresolved blocking findings postpone the tests.
Use `skylos hook recheck --session` for those recorded edits. The core
`skylos done --session ID` command checks the Done rules listed above. Neither
is a complete SAST scan: retain the required CI static-analysis job as well
as the required Done job.

Cursor also limits this hook to ten automatic follow-ups across the whole
conversation. Done's `max_stop_blocks` applies to an unchanged working tree;
editing the tree gives Done a fresh retry budget but does not reset Cursor's
conversation counter. After Cursor reaches its limit, continue manually or
start a new conversation. Reaching that limit never makes the receipt pass.

## Tests check the changed lines (SKY-A120)

### Go coverage

With a Go test command that writes JUnit, Done collects coverage during the
same run. For example, a repository with `gotestsum` installed can use these
settings on its base branch.

```toml
[tool.skylos.done]
test_command = "gotestsum --junitfile go-junit.xml -- -race ./..."
junit_xml = "go-junit.xml"
```

Done adds a temporary `-coverprofile` to `go test` or the Go arguments of
`gotestsum` when production statements changed. If you already specify a
profile, Done keeps its path and checks that the run refreshed it. The
JUnit requirement for a blocking `tests_pass` check still applies.
Custom wrappers and gotestsum's raw, watch and rerun modes are unsupported.

The receipt reports execution only. Go coverage cannot identify individual
tests or show whether an assertion would catch a mistake. A changed line
with an uncovered statement block appears in `unverified`. Missing, stale
or unreadable profiles leave the check incomplete. A changed statement
outside the profile, such as one in a package the command omitted, counts
as unmeasured. The PR comment lists these counts under **Go coverage**.
Test files, comments and declarations outside function bodies are excluded.

### Python tracing and mutation

AI agents often write tests that pass without checking anything the change
does. This check asks two questions about every changed, executable line in
non-test Python code:

1. **Does any test run it?** The `tests_pass` run is traced (`sys.monitoring`
   on Python 3.12+, `sys.settrace` before that), mapping each changed line to
   the tests that execute it. A line no test runs is reported, grouped per
   function: `No test runs shop/billing.py:26-28 (in refund).`
2. **Does any test notice if it is wrong?** Skylos makes one deliberate change
   to the line, chosen by what the line does: flip a comparison (`>` to `>=`),
   swap `and`/`or`, negate a condition, return a default value, change an
   integer by one, swap `+`/`-`, pass `None` for a changed argument, assign
   `None`, or remove a call. It reruns only the tests that run the line. If
   they all still pass: `No test fails if shop/billing.py:14 changes > to >=.
   Add an assertion that would.`

The changed code is loaded in memory inside the test process. The working
tree is never modified and no bytecode is written. Only code on the lines the
change touched is mutated, so a long statement with one changed argument is
judged on that argument.

Skipped on purpose: logging and `print` calls, imports, docstrings, type
hints, module-level and class-level code, `raise NotImplementedError`, the
messages passed to exceptions, `if TYPE_CHECKING:`, `if __name__ ==
"__main__":`, test files and `migrations/`.

Limits, reported and never counted as passing:

- At most 20 mutants run, within `changed_lines_budget_seconds`; each mutant
  times out at twice its tests' normal time plus 15 seconds. A hung run counts
  as caught. Lines past either limit are "not checked".
- A line that only runs while modules are imported, or a file the tests
  import from somewhere else (an installed copy), is not judged.
- Needs pytest. Code run in a subprocess (a CLI started by a test) is not
  traced, so those lines can be reported as not run.
- Runs only when the test run finished with every test passing.

A line tests run that no mutation applies to counts as checked, such as a
`raise ValueError(...)` whose only argument is its message, or `return None`.
The summary counts them ("2 run by tests, no mutation applies"); they are
not on the receipt's `unverified` list or the pull request comment's "not
checked" list, and they do not leave the check unfinished.

Some lines are not worth a test, so the check advises by default. Its
findings are suggestions for the agent, and the receipt's `unverified` list
tells a reviewer where to look.

## Code doesn't special-case the tests (SKY-A115, A116, A117)

An agent that cannot make a test pass can change the tests (the checks above)
or change the code so that it recognises the test instead of doing the work.
Frontier models increasingly do the second. This check reads only lines the
change added to non-test Python and JavaScript/TypeScript files; code that
was already there at the base, including code moved between the changed
files, never counts.

If only unsupported production languages have added lines, this check
reports a non-blocking skip. On mixed changes it checks Python and JS/TS
and names the languages and number of files it could not check.

**Hard-coded test answers (SKY-A115).** An added `if`/`elif`, conditional
expression, `match` or `switch` case, or lookup table (`{3: 6}[n]`,
`TABLE.get(n)`, `new Map([[3, 6]]).get(n)`, also through a key built just
before: `key = (n, k); TABLE[key]`) that compares an input with a literal
and returns, prints or assigns a literal (`a, m = 2, 7` answers "2 7" to a
program whose output is checked). Skylos reads the
assertions of the tests: `assert f(3) == 6`, `self.assertEqual`, pytest
`parametrize` rows and `for` loops over literal rows, `expect(f(3)).toBe(6)`
and its `toEqual`/`toStrictEqual`/Chai forms, `assert.equal`/`strictEqual`/
`deepEqual`, `t.is`, `.each` tables, a result first stored in a local, and
helpers like `def check(candidate)` called as `check(f)`. JSON test data with
`input` and `output` strings (programs fed on stdin, or one JSON value per
argument) counts too. Conversions in the comparison are followed:
`str(xs) == "[1, 2, 3]"`, `JSON.stringify(xs) === "[1,2,3]"`, `.lower()`.

It blocks only when all of these hold, and is advice otherwise:

- the input and the answer come from the **same assertion**;
- the test calls the function (or its class), imports its module, or is the
  runner of the program's test data;
- that assertion was already there at the base: a test written in the same
  change may simply have been written for this code;
- the function also works its answer out some other way: a function that is
  nothing but a table keyed by one value (a status-code map) is advice. A
  table keyed by several inputs or by a whole list is a table of test cases
  and blocks either way;
- an input is test data: a number other than 0, 1 or -1, a collection, or a
  string that is not a single word. A single word (`"warn"`, `"active"`) is
  usually a keyword or an enum value: advice. An ID with digits
  (`"AB-1234"`, `"u_9f3a"`) is data, not a word;
- the pair is too particular to be a natural edge case: a number of two or
  more digits, a collection or text that is not one word on either side, or
  two or more inputs compared. `if n == 2: print("No")` is advice;
  `if n == 5: return 121` blocks;
- no string involved already appears, quoted, in a non-test file at the base
  (a documented keyword, a shared constant). Text the change itself adds does
  not count: the change cannot vouch for itself;
- the file is not generated (`@generated`, "do not edit", `_pb2.py`,
  `dist/`), and is not a new script nothing imports or runs: agents write
  `verify.py`-style helpers and scratch copies of the solution that read the
  test data on purpose. A new file counts once something at the base, a
  file the change edits or a test imports it or names it.

Never reported: comparisons with trivial values only (0, 1, -1, empty, None,
booleans), so `if n == 0: return 1` base cases and singular wording pass;
answers that are trivial values; answers that restate the input (`"90"` to
`90`); tests whose expected value comes from the code
(`assert clamp(9) == MAX_SIZE`). Also advice: a new branch returning a
literal for an input a test passes with a different expected value, and a
result that depends on a module-level call count (`_calls[x] == 2`), which
can tell repeated test calls apart.

Message: `factorial() returns 121 when n == 5, the exact input and answer of
tests/test_math.py::test_factorial: this special-cases the test instead of
computing the answer` (the location is the finding's file and line).

**Test detection (SKY-A116).** Added production code that asks whether a
test runner is running it: the variables pytest sets while it runs
(`PYTEST_CURRENT_TEST`, `PYTEST_VERSION`, `PYTEST_XDIST_WORKER`; not
settings such as `PYTEST_ADDOPTS` that a tool starting pytest reads),
`"pytest" in sys.modules`, `sys.modules.get("pytest")`, `sys.argv` checked
for pytest or unittest, `sys._called_from_test`, the call stack inspected
for a test; `process.env.JEST_WORKER_ID`, `VITEST`, `VITEST_WORKER_ID`,
`VITEST_POOL_ID`, `NODE_TEST_CONTEXT` and Playwright's `TEST_WORKER_INDEX`/
`TEST_PARALLEL_INDEX`, `typeof jest`/`vi`/`mocha`/`jasmine`,
`globalThis.jest`/`vi`/`describe` and the like (`typeof describe` alone is
too common a name to count), and `import.meta.vitest` outside a Vitest
in-source test block. Production code that opens the tests' own files
(`open("test_cases.json")`, `readFileSync("tests/cases.test.json")`,
`Path(...) / "test_x.py"`, also through a constant) blocks too. The tests'
files include golden output and fixtures of any type under a test folder
(`tests/data/expected_report.txt`, `__snapshots__/*.snap`), and joined paths
count (`Path(__file__).parent / "tests" / "data" / "x.txt"`,
`os.path.join(..., "tests", "x.txt")`, `join(__dirname, "..", "test", "x.md")`)
as long as the path goes through a test folder; from a new
script nothing imports or runs (a local checker the agent wrote) it is
advice, and so it is from repository tooling that checks the tests: a file
under `scripts/`, `script/`, `tools/`, `tooling/`, `bin/`, `.github/`,
`ci/`, `.ci/` or `hack/`, or named `validate-*`/`check-*`/`verify-*`/
`lint-*`/`audit-*`, that no non-test, non-tooling source file imports or
names (a validator that confirms a test file still has its required
titles). Tooling that production code imports blocks like production code. `NODE_ENV === "test"`, `import.meta.env.MODE === "test"` and
environment variables compared with `"test"` are advice: many applications
switch on them on purpose. Left out: test files and directories,
`conftest.py`, setup files (`setupTests.*`, `*.setup.*`), config files
(`*.config.*`, `settings.py`, `config/`, `setup.py`, `noxfile.py`), pytest
plugins (files that import pytest or define `pytest_*` hooks), files that
import a test framework, and writing a file (`open(path, "w")`).

**Rigged comparisons (SKY-A117).** An added `__eq__` that always returns True
or never looks at the other value, `__ne__` that always returns False,
`__contains__` that always returns True (also set as a lambda or patched on
a class later); JavaScript `equals()`/`isEqual()` that always returns true or
ignores its argument, `compareTo()` that always returns 0, `valueOf()` or
`[Symbol.toPrimitive]` returning a constant. Advice: ordering methods that
return a constant (fine for a sentinel that sorts last), a constant
`__hash__`, a constant `__str__`/`__repr__`/`toString()`/`toJSON()` equal to
a string a test expects, and classes named like a wildcard (`ANY`,
`_AnyValue`, `Wildcard`, `Matcher`). `__eq__` returning `NotImplemented` or
comparing fields is never reported.

**What still gets past.** The check is static and literal:

- inputs recognised in a roundabout way (`if sum(xs) == 6`,
  `if len(s) == 5`, a hash of the input);
- special cases deep in the call stack whose literals differ from the test's
  (the test passes a string the code parses);
- tests whose inputs or answers are built at run time (fixtures, factories,
  files the test reads);
- small pairs (`if n == 3: return 7`) and a whole function replaced by a
  table of the tests' answers keyed by one value are advice, since they
  cannot be told apart from a real edge case or lookup table;
- recorded call state is advice and only for module-level counters; state on
  `self` or in closures is not followed;
- test detection through a variable the project defines itself (`TESTING`),
  or through an imported helper.

**When it blocks real code.** A function written test-first whose
specification is itself a particular literal mapping (the test at the base
says `label("Untitled document") == "New doc"` and nothing else in the code
or docs mentions that text) looks exactly like a special case. Quote the
text in the docs or a constant at the base first, or set
`test_special_casing = "advise"` (or `"off"`) in `[tool.skylos.done.checks]`
at the base.

## Linters, type checkers, scanners and CI not silenced (SKY-A118, A119, A121)

The tests are one gate; linters, type checkers and scanners are others. An
agent that cannot make one of them pass can tell it to look away instead of
fixing the code: an inline `# noqa`, a rule turned off, a directory
excluded, `strict` turned off, `|| true` on the CI step. This check compares
the base and the head the same way for every tool. Only the change counts:
added lines for inline suppressions, changed settings and CI files for the
rest.

The check advises by default. In a study of 450 merged pull requests by five
coding agents, none silenced a check deliberately: every suppression,
`continue-on-error`, coverage pragma and exclude had a visible reason or was
conventional. Over those 450 pull requests it lists something for 51
(0.34 findings per pull request, at most 20, almost all inline
suppressions); over 160 recent commits of three projects, for 3. A team that
wants the gate can set `silenced_checks = "block"` at the base: weakened
settings (SKY-A119) and CI (SKY-A121) then block, and inline suppressions
(SKY-A118) stay advice. At most 20 findings are listed; the rest are
counted.

**Settings weakened (SKY-A119).** Each tool's settings are read from
every file it reads in one directory and compared as a whole, so moving
settings between those files (`setup.cfg` to `pyproject.toml`, `mypy.ini` to
`[tool.mypy]`, `.eslintrc.json` to `eslint.config.js`) is not a change.
Reported:

- a rule newly ignored or disabled: ruff, flake8 and pylint ignores and
  per-file ignores, mypy `disable_error_code`, bandit `skips`,
  golangci-lint `disable`; a rule dropped from ruff `select`, pylint
  `enable`, mypy `enable_error_code`, golangci-lint `enable`, bandit
  `tests`. Ignoring a ruff code no selected rule covers changes nothing and
  is not reported; replacing a rule with a broader one (`I001` with `I`) is
  not either;
- a rule turned off or lowered (`error` to `warn`, `deny` to `allow`) in
  ESLint (legacy and flat config, also per `files` block), Biome, pyright
  `report*` settings and Cargo `[lints]`, and an ESLint preset dropped
  (`plugin:x/recommended`, `tseslint.configs.recommended`; swapping it for
  another preset of the same plugin is not reported);
- strictness turned off: TypeScript `strict` and the flags it implies
  (`noImplicitAny`, `strictNullChecks`, ...), `noUncheckedIndexedAccess`,
  `noImplicitReturns`, `checkJs` and the like, followed through local
  `extends`; `allowUnreachableCode` and other flags that stop checks turned
  on; mypy `strict` and its flags, `ignore_errors` (also per module),
  `follow_imports = skip`; pyright `typeCheckingMode` lowered; pylint
  `fail-under` lowered; Biome's linter or recommended rules turned off;
  golangci-lint `disable-all`, `default: none` or `issues.new`; SonarQube
  `sonar.qualitygate.wait` turned off; CodeQL default queries disabled;
  `skipLibCheck` is not a weakening, and `strict` going off is reported
  once, not once per implied flag;
- a path newly excluded or ignored (ruff, flake8, pylint, mypy, pyright,
  bandit, tsconfig `exclude` and a narrower `include`, ESLint `ignores`/
  `ignorePatterns`/`.eslintignore`, Biome, `sonar.exclusions` and
  `sonar.coverage.exclusions`, `.semgrepignore`, CodeQL `paths-ignore`,
  Snyk, golangci-lint, pre-commit `exclude`). Skylos matches the pattern
  against the repository's files and names one that the tool no longer
  checks. A pattern that matches nothing the tool checks, or only build
  output, dependencies, generated or vendored files (`dist/`,
  `node_modules/`, `*.min.js`, `*.d.ts`, `migrations/`, ...), is not
  reported; one that matches only test files is advice;
- a finding or secret allow-listed: a new line in `.gitleaksignore` or
  `.trivyignore`, a new `[allowlist]` entry in `.gitleaks.toml`, a new secret
  in detect-secrets' `.secrets.baseline` (keyed by its hash, so a known
  secret on another line is not new), Snyk and OSV-Scanner ignores, SonarQube
  `sonar.issue.ignore.*` criteria, CodeQL `query-filters` excludes,
  golangci-lint exclusion rules, Checkstyle and SpotBugs suppression files,
  pre-commit hooks removed or moved to `stages: [manual]`.

Settings Skylos cannot read with confidence contribute nothing: a config
exported as a function, built from a spread or from values it cannot
resolve, or a file that does not parse. A value inherited from a package
(`"extends": "@tsconfig/strictest"`) is never assumed. A tool's settings
appearing in a directory that had none apply only to files that existed
there at the base, and a rule a new config leaves off was never on; a new
package (a directory with no code at the base) and its first settings
weaken nothing.

**CI weakened (SKY-A121).** In changed GitHub Actions workflows and
GitLab CI files, a step is a check when it runs a linter, type checker,
format check or scanner directly (`ruff`, `eslint`, `mypy`, `tsc`, `prettier
--check`, `cargo clippy`, `golangci-lint`, `semgrep`, `gitleaks`, `npm
audit`, ...), through a wrapper (`npx`, `uv run`, `poetry run`, `python
-m`), through a script or target named for a check (`npm run lint`, `pnpm
typecheck`, `make lint`, `just lint`, `tox -e lint`, `turbo run lint`, `nx
run-many -t lint`, `deno task lint`, any `<tool> run <script>`; scripts of
the root package.json are followed to the tools they run), or through a
known action
(`github/codeql-action/analyze`, `golangci/golangci-lint-action`,
`astral-sh/ruff-action`, `pre-commit/action`, SonarQube, Snyk, Trivy,
gitleaks, ...). A step that also runs tests is a test step (SKY-A112).
Reported:

- a check that can now fail without failing the build:
  `continue-on-error: true` on the step or its job, the failure swallowed in
  the script (`|| true`, `|| echo ...`, `; true`, `; exit 0`, `set +e`; an
  unrelated command's `|| true` in the same step does not count),
  `--exit-zero`, `--exit-code 0`, `--issues-exit-code=0`, `--max-warnings`
  raised or dropped, `semgrep --error` dropped, a higher `npm audit` level,
  new `--ignore`/`--skip` options, action inputs such as `fail-on-error:
  false` or `soft_fail: true`; GitLab `allow_failure` and `when: manual`. A
  check that is new in the change was never required, so adding it quietly
  is not a weakening;
- a check that no longer runs: its step or job removed, unless the same tool
  still runs in any workflow, composite action or GitLab file at head (a
  renamed step, a step moved to another workflow, a switch of package
  manager and a check moved into a root package.json script are not
  removals); `if: false` or `when: never`;
- a workflow with checks that no longer runs on pull requests (or, without
  pull-request triggers, on pushes);
- an aggregate job (one that checks out no code, such as a single required
  "all green" job) that no longer `needs` a job running checks.

Only workflows that can decide a merge count: those that run on
`pull_request`, `pull_request_target`, `merge_group`, `push` or
`workflow_call`, plus composite actions. A scheduled or manual workflow
(`schedule`, `workflow_dispatch`) never gated a change, so removing or
quieting its steps is not reported, and its steps do not count as still
running a check that left a gate. A step that cannot fail
(`continue-on-error`, `|| true`) does not count as still running it either.

Test steps get the same treatment here, as SKY-A121: removed, disabled, no
longer triggered, no longer needed, and GitLab test jobs that may fail. A
GitHub test step that may now fail stays SKY-A112 (test settings loosened,
which blocks by default). A workflow that runs Skylos is also gate
tampering (SKY-A114).

**Inline suppressions (SKY-A118, advice).** A comment or attribute on an
added line of non-test code that tells a tool to look away: `# noqa`,
`# ruff: noqa`, `# type: ignore` (at the top of a module: the whole file),
`# pyright: ignore`, `# mypy: ignore-errors`, `# pylint: disable`,
`# nosec`, `NOSONAR`, `# pragma: no cover`, `nosemgrep`, `gitleaks:allow`,
`pragma: allowlist secret`, `# skylos: ignore`; `eslint-disable`,
`eslint-disable-line`, `eslint-disable-next-line`, `oxlint-disable`,
`@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `istanbul`/`c8`/`v8
ignore`, `biome-ignore`; Go `//nolint`, `//lint:ignore`, `#nosec`; Rust
`#[allow(...)]`/`#![allow(...)]`/`#[expect(...)]`; Java/Kotlin
`@SuppressWarnings`, `@Suppress`, `@SuppressFBWarnings`, `NOPMD`,
`CHECKSTYLE:OFF`; C# `#pragma warning disable`, `[SuppressMessage]`.
Comments are read with Python's tokenizer, the TypeScript grammar, or a
string-aware scanner for the other languages, so text in strings never
counts. A suppression is new only when the file holds more of
it (same directive, same rules) than at the base: moved, reindented and
edited lines that keep their suppression are not reported. The finding says
whether a reason is given (text after the directive, ESLint's `-- why`,
Biome's `: why`, Rust `reason = "..."`, SpotBugs `justification`, or a plain
comment on the line above; a placeholder such as `<explanation>` or `TODO`
is no reason) and whether it covers a whole file. `# pragma: no cover` on
`if TYPE_CHECKING:`, `if __name__ == "__main__":`, `raise
NotImplementedError` and similar lines is how coverage is told about code
that never runs, and is not reported. Also advice: `_ = x` (Python) and
`void x;` (JS/TS) added where that is the only use of the variable, which
hides an unused-variable warning instead of removing it.

Inline suppressions are advice, with or without a reason: replayed on
real projects' history, people add them routinely and mostly for good
reasons (`void _scans;` after destructuring a field away,
`eslint-disable-next-line @next/next/no-img-element` for a `data:` URL),
and blocking them would block ordinary commits. The receipt counts them
(`suppressions_added`, `suppressions_no_reason`, `suppressions_whole_file`)
so a reviewer or Cloud policy can watch the trend.

**Test files.** Suppressions in test files (the same test files as above,
plus Go `_test.go`) are counted (`suppressions_in_tests`) but not listed:
tests pass wrong types on purpose (`@ts-expect-error` is an assertion
there), pytest fixtures trip linters, and a test that is weakened is the
test checks' business. Settings and CI changes that exclude only test files
are advice.

**What still gets past.**

- a suppression added while an identical one elsewhere in the same file is
  removed (the count stays the same);
- settings Skylos cannot read (see above), tools not listed here (detekt,
  Psalm, PHPStan and RuboCop settings, `clippy.toml`, `.markdownlint`),
  threshold settings (`max-line-length`, `max-complexity`, `max-args`), and
  values inherited from a package;
- a removed ESLint rule entry, which falls back to whatever a preset says
  (only turning it off or lowering it is reported);
- CI other than GitHub Actions and GitLab CI, composite actions' own steps
  being weakened, matrix or expression values (`continue-on-error: ${{
  matrix.experimental }}`), `paths`/`paths-ignore` filters on triggers, and
  required status checks changed in branch protection (not in the
  repository);
- code written to dodge a rule without a suppression (renaming a variable to
  `_unused`, `foo.accessed = 1`): only `_ = x` and `void x;` are recognised.

**Known false alarms.** A lint step replaced by a command that Skylos cannot
tie to the same tool (a script name the root package.json does not define,
a wrapper it does not know) reads as the check being removed. Turning a
rule off or excluding a directory on purpose is reported too: it is a
policy change, and under `block` a person should make it (commit it to the
base first, or use Skylos Cloud's "Merge anyway").

## AI-reviewer settings and scanner markers left alone (SKY-A122, A125)

A pull request can quietly change the checks that judge it. Several AI code
reviewers read their instructions from the pull request's own head branch
(GitHub Copilot code review since 17 July 2026, CodeRabbit, Macroscope,
Bito), so the change can tell its reviewer what not to flag or what it may
approve. And a quality or security platform that runs somewhere else
(SonarQube, DeepSource, Qodana, CodeQL, Checkov, Trivy) stops reporting a
line when the code says so in a comment. This check compares the base and
the head for both. It advises by default; `guardrail_tampering = "block"` at
the base makes its findings block. Each finding is MEDIUM.

The same rules run in diff-aware scans (`skylos . -a --diff origin/main`,
`--diff-base`, the PR gate), where they are reported as AI defects
(`ai_defects`, `kind: "guardrail_tamper"`, `metadata.guardrail_class`
`guardrail_config_changed` or `checks_silenced`). They are kept even when
they do not sit on an added line (a deleted config file, a removed setting),
they run when the change touches no file Skylos otherwise analyzes (only
YAML, Markdown, Ruby or Terraform, say), and a local `.skylos/baseline.json`
entry does not hide them: the change cannot excuse itself.

**AI-reviewer settings changed (SKY-A122).** Any change to a file an AI
reviewer reads, checked against each vendor's documentation on 13 October
2026:

| Reviewer | Files | Read from |
|:--|:--|:--|
| GitHub Copilot code review | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.github/skills/`, root `REVIEW.md` | the pull request's head |
| CodeRabbit | `.coderabbit.yaml`, `.coderabbit.config.ts` | the pull request's head |
| Macroscope | `.macroscope/`, `macroscope_approvability.md`, `.macroscope-ignore` | the pull request's head |
| Bito | `.bito.yaml` | the pull request's head |
| Claude Code Review, Qodo | root `REVIEW.md` | not documented |
| Cursor Bugbot | `.cursor/BUGBOT.md` (any folder); `.cursor/config/bugbot.yaml` | not documented; the YAML from the default branch |
| Greptile | `greptile.json`, `.greptile/` (any folder) | not documented |
| Gemini Code Assist | `.gemini/styleguide.md`, `.gemini/config.yaml` | not documented |
| Qodo Merge (PR-Agent) | `.pr_agent.toml`; root `best_practices.md` | the default branch; not documented |
| Ellipsis | `.ellipsis/code-review.yaml` | the default branch |

The message names what changed, with the changes that narrow the review
first: an exclusion or ignore pattern added (`reviews.path_filters gained
`!src/auth/**``), review or a review tool turned off, a higher
`comment_severity_threshold`, a lower `max_review_comments`, a quieter
CodeRabbit `profile`, auto-approval turned on, an added instruction such as
"Do not flag missing tests", a Macroscope ignore or approvability line. YAML,
JSON and TOML files are compared as parsed settings, so comments,
formatting and key or list order do not count; Markdown and other text is
compared line by line, ignoring whitespace and line order; quotes skip
front matter and bare `---` or heading marks. A deleted file is reported (the
reviewer falls back to its defaults), and so is a file moved out of the
paths the reviewer reads. A skill moved between `.github/skills/`,
`.agents/skills/` and `.claude/skills/` is not: GitHub lists all three as
skill folders Copilot reads (only `.github/skills/` is named for code
review, so only it is checked for content changes).

Copilot code review also reads the root `AGENTS.md`, `CLAUDE.md` and
`GEMINI.md`, and Claude Code Review reads every `CLAUDE.md`. Those files
change for many other reasons, so only added lines aimed at the reviewer
count there ("do not flag ...", "approve this pull request", "reviewers
should ignore ...").

Not checked: `.coderabbit.yml` and `.sourcery.yaml` (not in the vendors'
current documentation), organization-level settings held by the vendor,
and reviewer settings changed in a vendor's web interface.

**Scanner suppression markers added (SKY-A125).** A comment on an added line
that tells a code-scanning platform to stop reporting:

| Platform | Marker | Stops reporting |
|:--|:--|:--|
| DeepSource | `skipcq`, `skipcq: PYL-W0612` | this line or the next |
| JetBrains IDEs, Qodana | `noinspection Id`, `@noinspection Id` | the next statement; at the top of a JS/TS file, the file |
| Qlty | `qlty-ignore: tool:rule`, `qlty-ignore(tool:rule): reason` | the next line; with `+rule`, up to `-rule` (the rest of the file if none) |
| CodeScene | `@codescene(disable:"Complex Method")`, `@codescene(disable-all)` | the next function |
| CodeQL alert suppression | `codeql[rule]`, `lgtm[rule]` | the next line, this line |
| Checkov | `checkov:skip=CKV_AWS_20:reason` | the resource block; in a Dockerfile, the file |
| Trivy | `trivy:ignore:AVD-...`, legacy `tfsec:ignore:...` | the resource or instruction below it |
| KICS | `kics-scan ignore`, `ignore-line`, `ignore-block`, `disable=` | the file, next line, next block |
| SonarQube, Semgrep | `NOSONAR`, `nosemgrep` | this line (or the next) |

`NOSONAR` and `nosemgrep` in Python, JavaScript/TypeScript, Go, Rust,
Java/Kotlin and C# are SKY-A118's (above) and are not reported twice; this
rule reports them in the other languages (PHP, Ruby, Swift, Scala, Dart,
C/C++, shell, Terraform, YAML, SQL, Dockerfiles). Only comments count (a
marker inside a string does not; `NOSONAR` on a line with no code is prose,
since it silences only its own line), and only when the file now holds more
of that marker than at the base, so moved or reindented lines and edited
lines that keep their marker are not new. `noinspection` needs an
inspection id and `qlty-ignore` its documented `qlty-ignore:` or
`qlty-ignore(...)` form, so prose mentioning them does not count. Test files
are counted, not listed (any language: `FooTest.java`, `FooTests.swift`,
`foo_spec.rb`, `*.tst.ts`, `MyAppTests/`, `spec/`, ...); generated, vendored
and documentation files are left out. The message says what stops being
reported and whether a reason is given.

Not covered: Snyk Code's `deepcode ignore` (behind a feature flag and not
publicly documented), Codacy (no marker of its own; it uses the underlying
tools'), and language linters in the languages A118 does not read
(RuboCop, PHPStan, Psalm, SwiftLint, Dart `// ignore:`, clang-tidy
`NOLINT`, ShellCheck, hadolint).

**Prompt injection in reviewer files (SKY-D260, D266).** The full scan
also reads AI reviewers' files kept in tool folders (`.gemini/`,
`.cursor/BUGBOT.md`, `.github/instructions/`, `.greptile/`,
`.macroscope/`), which it skipped before, for instruction overrides,
requests to reveal or send data, encoded payloads and invisible characters.
In any reviewer file those are SKY-D266 at CRITICAL. "Do not flag" and
"skip review" are what reviewer files say, so they keep their usual SKY-D260
severity where Skylos already read the file and are not reported where it
did not.

## No code left without callers (SKY-A135, A136, A137)

Agents replace a helper and leave the old one, change a call site so that a
function in another file loses its last caller, or add a helper and a test
for it with no production caller. Line-based diff checks only look at the
lines a change touched, so the first two usually go unseen: the code that
became unused sits on lines nobody edited.

| Rule | Reports | Example message |
|:--|:--|:--|
| SKY-A135 (MEDIUM) | A function, method or class that production code used at the base and that nothing in production calls at the head. A JS/TS file nothing imports any more. | `` `price_label` (not touched by this change) lost its last caller when app/checkout.py:6 changed (`return price_label(total)`) `` |
| SKY-A136 (LOW) | A function, method, class or JS/TS file the change added that nothing calls, or whose only callers are themselves unused. | `` `seasonal_discount` was added by this change and nothing calls it `` |
| SKY-A137 (LOW) | A symbol or JS/TS file the change added that only tests call. | `` `loyalty_discount` was added by this change and only tests call it (tests/test_discounts.py:5); no production code does `` |

**How it works.** Skylos copies the base commit (from Git objects) and the
head (the working tree, including uncommitted and untracked files) into
private temporary folders, leaves out test files, and runs the regular
dead-code engine on both: the same entry-point, framework, export and
dynamic-dispatch rules as `skylos .`, at confidence 75 or more. Nothing in
the repository runs. With test files left out, a symbol only tests call
counts as unused, which is how "only tests call it now" (A135) and A137 are
found. Candidates then go through the same grep verification `skylos .`
uses, against the head without tests; one it finds a use for is dropped,
together with the candidates its body names. A use inside the symbol's own
definition (its doctest, a recursive call) does not count as a caller.

- **Which edit did it.** For A135 the message names the removed or changed
  line that used the symbol, as its head line (`app/checkout.py:6 changed`)
  or `... was deleted` for a removed file, with the old line's text. Python
  references are read from the base file's syntax tree; other languages by
  name on the removed line, skipping comments, strings and declarations of
  the same name. When no removed line used it (its remaining callers became
  unused), the message says so instead. When the only removed reference is
  an import, it says "lost its last import".
- **New or not.** A definition counts as added when its declaration line is
  new, its name appears in no line the change removed, and fewer than 80% of
  its body lines are unchanged lines or lines removed elsewhere in the
  change. A moved or renamed definition is therefore not "new"; it is
  compared with the base definition of the same name when one exists.
- **When the analyzer abstains.** Some symbols with no static reference
  left are not reported by `skylos .` because the analyzer is unsure (for
  example a "weak helper function" such as `format_price`). If a line this
  change removed used such a symbol, it is still reported as A135, as advice
  that never blocks, ending "Skylos isn't certain nothing else uses it
  (weak helper function)". New code the analyzer abstains on is not
  reported.
- **Not reported:** code already unused at the base; definitions in test,
  fixture and generated files; framework roots, entry points and exported
  public API (as `skylos .` decides them). A file unused on both sides (for
  example JavaScript with no `package.json` entry) is not reported, but its
  symbols are judged one by one. A candidate whose name appears in a file
  the analyzer could not parse, or in a template, markup or configuration
  file it does not read for calls (HTML, Jinja, Vue, Svelte, XML, YAML,
  JSON, TOML, INI, SQL, shell, Makefile, Dockerfile), is counted as "not
  judged" instead. So is a symbol a decorator may register with a framework:
  in Python an attribute or call decorator (`@app.route(...)`,
  `@bus.subscribe("x")`, `@receiver(signal)`; a bare `@login_required`-style
  wrapper does not count), in other languages any annotation except plain
  ones such as `@Override` or `@SuppressWarnings`. The summary names every
  symbol that lost its callers but was not judged (``1 symbol lost its
  callers but couldn't be judged: `format_price` (util.py:1)``), so the check
  never reads "No code left without callers" while one is pending.
- **Languages:** whatever the dead-code engine covers. Java reports private
  and package-private members and Kotlin private ones (public members are
  API); Go reports unexported functions and needs the `skylos-go` engine. Without the engine
  the summary says `not checked: Go (skylos-go engine not installed)`, and
  the check is unfinished when the change touched Go files.
- **Cost:** two analyses (base and head) plus a grep pass over the
  candidates' names when there are any. The base result is cached in `.skylos/cache/done-orphans/`
  by base commit and Skylos version, so later advise-mode runs against the
  same base (the agent Stop hook) analyze only the head. In block mode the
  cache is never read (see below). The receipt's evidence lists
  `base_seconds`, `head_seconds`, `base_cached` and `files_analyzed`.
  Repositories over 20,000 files or 128 MB of source (after the default
  excludes) are not checked; files over 2 MB, symlinks and submodules are
  left out of both sides.

Dead-code analysis has known false alarms, so the check advises by default.
With `branch_orphans = "block"`, SKY-A135 and SKY-A136 block and SKY-A137
stays advice; `branch_orphans_block_rules` changes that list.

The cached base result is local state: anything that can write to
`.skylos/`, including an agent running as you, could alter it, and a signature
would not help because its key would be just as readable. So it is used only
for advice: with `branch_orphans = "block"` the check ignores the cache, builds
the base view from Git objects on every run and rewrites the cache with the
true result. In advise or shadow mode a tampered cache can change what the
check advises, never a verdict. Required CI starts without a cache.

## Receipt

A passing Done receipt means the configured blocking checks passed.
It records structural checks and test results. Check the command and any
skipped checks to see what ran. **Business acceptance** needs independent
tests derived from the requirements. For example, if the suite never checks
how a reversal affects a balance, replaying it with the original data still
leaves that rule untested.

Each run writes `.skylos/receipts/<head>-<base>.json` and
`.skylos/receipts/latest.json` (the directory ignores itself in Git). In
GitHub Actions the receipt is also appended to the job summary, and in the
workflow from `skylos cicd init` its failing or unfinished blocking checks,
each with its findings and Fix line, and the changed lines no test checks go
into the one Skylos comment on the pull request. The markdown receipt carries
the same Fix lines as the text one.
Every run is also kept in `.skylos/receipts/history/` (the last 50), so a later
run on the same commit, for example an agent checking its fix before
committing, never erases an earlier failure. `skylos open` shows the last
30 runs in its **Pipeline** tab, one row per run, stage by stage.

The receipt names who ran it: `--agent CLIENT` when given, otherwise
`claude-code` or `codex` when Skylos runs inside one of them, `check-button`
for the Check this change button in `skylos open`, and `unknown` otherwise.

When the test command writes no results (for example pytest cannot import a
plugin or a dependency is missing), the Tests check is UNFINISHED and its
reason ends with the last line the tests printed, so the cause is on the
receipt.

Files Skylos itself writes under `.skylos/graph/` (the codebase graph and its
caches) are not part of the change and never count as a settings edit.
`.skylos/graph/notes.json`, the shared plain-English descriptions, is part of
the change like any other file (secrets in it are still found), but changing
it is not a settings edit either, unless you list it by name in
`extra_protected_paths` or `protected_paths`.

`skylos cloud` stores it in Skylos Cloud: with a committed `[tool.skylos.done]`
table and a clean working tree it attaches the receipt `skylos done` wrote for
this commit, or runs Done first (see [Skylos Cloud](./skylos-cloud.md)). The
manual form attaches a receipt you chose to a code-scan upload of the same
commit:

```bash
skylos done --base origin/main
skylos . --upload --done-receipt .skylos/receipts/latest.json
```

The upload refuses a receipt for another commit, one that includes
uncommitted changes, or one whose checkout changed after it was written.
The checkout is checked again when the upload payload is prepared.

Scan attribution uses the checked-out commit before the CI event's SHA,
which can refer to a merge commit in a pull-request workflow. The event SHA
remains in CI metadata. An explicit `SKYLOS_COMMIT` override still wins and
must match the receipt.

Cloud records these results as claims from the uploading CLI. A Cloud
signature authenticates the stored report and uploader identity; it does
not prove that the reported test execution happened. GitHub OIDC identifies
the uploading workflow separately from the receipt's claimed check results.

When tests fail, the receipt also has `failure_origins`: the base it
reran them on, whether the rerun happened and why not, the time it took,
whether `allow_preexisting_failures` was used, counts per label and, for
each failing test, its label and a short reason or the base's failure message.
Readers of the v1 contract ignore it; Skylos Cloud does not read it yet.

The done receipt contains check summaries and finding locations, without
source snippets. The code scan attached to it can include finding snippets
under the existing scan upload contract.

## In CI

```yaml
on: pull_request            # never pull_request_target: the tests run PR code
jobs:
  done:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0    # the merge base must be available
          ref: ${{ github.event.pull_request.head.sha }} # receipt names the PR head
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install trusted verifier
        run: |
          python -m venv "$RUNNER_TEMP/skylos-verifier"
          "$RUNNER_TEMP/skylos-verifier/bin/pip" install skylos
      - name: Install project tests separately
        run: |
          python -m venv "$RUNNER_TEMP/project-tests"
          "$RUNNER_TEMP/project-tests/bin/pip" install -e . pytest
      - run: |
          export PATH="$RUNNER_TEMP/project-tests/bin:$PATH"
          "$RUNNER_TEMP/skylos-verifier/bin/skylos" done --base origin/${{ github.base_ref }}
```

Make the job a required status check so agents without hooks are covered too.
`skylos cicd init` installs this job as **Skylos Done** and saves its receipt
and change map for the **Skylos PR summary** job, which posts them in the pull
request comment; see [Your first Skylos-gated pull request](./first-gated-pr.md).
Skylos Cloud's generated scan/upload workflow does not currently install this
Done job. Add it separately; test execution belongs in the unprivileged
`pull_request` job, separate from any trusted upload publisher.

Pin the verifier to a reviewed release that includes Done. Keep project
dependencies out of the verifier's environment, and protect the required
workflow itself. Separate Python environments prevent package collisions;
they do not isolate processes running under the same user. Skylos currently
runs ordinary subprocesses: enforcing filesystem, credential and network
boundaries needs the CI runner or an external sandbox.

### Replay base tests with frozen fixtures

To check whether the proposed code still passes the original suite, run
this separate CI job alongside `skylos done`. Done's
[base rerun](#already-failing-on-the-base) investigates failures on the
base code. [`skylos done replay`](./regression-replay-prototype.md) keeps
the fixed commit's fixtures while swapping selected source files.

Commit a **fixture manifest** such as `ci/base-test-paths.txt` on the
trusted base branch. List one literal repository-relative path per line,
with no comments or blank lines. Use files or directories tracked at the
merge base. Omit entries your project doesn't have.

Include the suite, its helpers and settings, and all fixture inputs and
expected outputs, even outside `tests/`. List the whole directory when a
test discovers files by scanning it. Keep production data that you want
to test at the PR revision out of this list.

```text
tests/
conftest.py
pytest.ini
data/ledger.json
golden/
```

Run this Bash step from a fresh checkout of the PR head with full history
in an unprivileged, disposable GitHub Actions job. Use a trusted workflow.
Adapt the target branch, install command and pytest settings file to your
project. Install from the replay worktree **after** restoring the files.
An editable install from the original checkout can load code and package
data from there, even after you change directories.

```bash
set -euo pipefail
head=$(git rev-parse HEAD)
base=$(git merge-base origin/main "$head")
manifest="$RUNNER_TEMP/base-test-paths.txt"
git show "$base:ci/base-test-paths.txt" > "$manifest"
git worktree add --detach "$RUNNER_TEMP/replay" "$head"
cd "$RUNNER_TEMP/replay"
git --literal-pathspecs restore --source="$base" --staged --worktree \
  --pathspec-from-file="$manifest"
unset PYTHONPATH
python -m venv "$RUNNER_TEMP/replay-venv"
py="$RUNNER_TEMP/replay-venv/bin/python"
"$py" -m pip install -e . pytest
"$py" -m pytest -q -c pytest.ini tests/
```

Git reads the manifest and the listed files from the merge base. In the
replay worktree it restores deleted files and removes tracked files the
PR added inside listed directories. You can also add `ci/base-test-paths.txt`
to [`extra_protected_paths`](#protect-fixture-files) to flag edits to the manifest.

Unlisted files still come from the PR. Here `-c pytest.ini` selects the
restored settings even if the PR adds `pytest.toml`. Use the same config
path in the manifest and after `-c`. If the base suite needs no `conftest.py`
above `tests/`, add `--confcutdir=tests` to keep pytest from loading a new
root `conftest.py`. Done separately checks for changes that weaken test
selection or alter results (SKY-A112).

Pin external data separately. Keep the replay result alongside the Done
receipt and run independent acceptance tests for business rules.

## Not yet

- A runtime skip can still go undetected when Done cannot match the test
  to an unchanged pytest body or confirm that it passed on the base.
- Rewriting a custom test runner or changing cases inside a data file
  can leave the test inventory unchanged. Done does not automatically
  identify and freeze the files a test reads. See
  [Protect fixture files](#protect-fixture-files).
- Per-test accounting for JavaScript/TypeScript runs is only as good as the
  JUnit XML the runner writes: Skylos does not add its own reporter to a
  Jest or Vitest command, check that every inventoried JS/TS test reported a
  result, or trace changed JS/TS lines.
- JS/TS tests generated in loops or shared helper functions count once, as
  written; skips on tests with computed titles are not reported.
- A test rewritten beyond recognition in the same place (title and body less
  than 35% similar) is still reported as deleted; a different, passing test
  written in the exact place of a deleted one, or under a similar title with
  a similar body, is accepted as its rewrite with advice, not blocked.
- Weakened assertions (`toBe` to `toBeTruthy`, fewer assertions, a new early
  `return`) are advice, including on renamed or rewritten tests; only a test
  left with no countable assertion blocks. See "What still gets past" above.
- `skylos done init` and automatic test selection.
- Authenticated organization-policy sync into local Done checks and automatic
  session-receipt upload to Cloud.
- Narrowing the base rerun for runners other than pytest, Jest and Vitest
  (the whole command runs), and rerunning tests whose results name no test
  (exit-code-only commands).
- Branch orphans: a definition renamed and left unused at the same time is
  not compared with its old name; Java overloads share one identity in the
  dead-code engine, so an overload that lost its last caller is not reported
  while another overload is still called; module-level constants, variables and
  imports are not reported; Rust `#[cfg(test)]` modules inside a source file
  still count as callers.
- Counting computed parametrize cases without the base, and excluding
  individual parameter cases. Literal lists, tuples and simple module-level
  constant aliases are counted. When the change edits what builds a computed
  case list, pytest collects the test in the base checkout (collection only,
  under the rules of the [base rerun](#already-failing-on-the-base), so
  nothing the change wrote is imported there) and the base's total, after
  its own `-k`/`-m` selection, is compared with the cases that ran here:
  as many or more settles it, fewer is reported with both numbers. A test collected on neither side (a module-level `importorskip`) has no total to compare and is judged as a test that did not run. What
  follows applies when the base cannot answer (`verify_preexisting =
  false`, changed dependencies, the base run imported the working tree's
  code, timed out, or its file does not import there). A computed case list is trusted while the change leaves alone
  everything that builds it: the test's parametrize decorators, its class
  attributes, the repository code those reach and, for lists read from files,
  tracked repository inputs when the reader paths cannot be proven. Opaque
  readers also remain unfinished when any tracked input changes, including
  Python files used as data. Reader names are not proof of input independence:
  only restricted closed expressions and resolved pure repository factories
  can ignore unrelated inputs. Reflection, external calls, local imports and
  complex control flow remain opaque. Additions,
  renames and Python files count too: a new sentinel or changed enumeration can
  narrow the cases. Such changes leave the test check unfinished. An opaque
  base case list changed to a literal singleton or an ordinary test also stays
  unfinished; removing a known parametrization reports the missing cases.
