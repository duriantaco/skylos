# Why did Done flag a test change?

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

If `test_tampering` blocks your change, start with the rule on the receipt.
For a test that failed while running, see [SKY-A113](base-failures.md).

| Rule | What to check |
|---|---|
| SKY-A110 | Did an existing test, a parameter case or the last assertion disappear? |
| SKY-A111 | Did a new skip, expected failure or focus marker stop a test running? |
| SKY-A112 | Did the runner, a hook or a [CI step](ci.md#when-a-test-step-changes) start leaving out tests or ignoring failures? |
| SKY-A101 | Did an assertion get weaker? This is advice. |

The matching rules below cover Python and JavaScript/TypeScript. See
[pytest](pytest.md) or [Jest, Vitest and other JS runners](javascript-tests.md)
for runner settings. [Go](go-tests.md) treats deletions as advice.

## How Done matches tests

Done first looks for the same file, class or `describe` block and name.
A new test with the same body can count as a move or rename. Formatting,
comments and quote style don't matter. Each test can match once.

For remaining tests Done reports a likely rewrite as advice. Review whether
it still tests the same behavior.

| Change | How Done recognizes it |
|---|---|
| Renamed and edited | Same class or `describe`, at least 60% similar bodies, and titles sharing half their words or 60% of their characters. |
| Block renamed | Same test name and at least 35% similarity in the block name or body. |
| Rewritten in place | Same file, gap between surviving neighbors and class or `describe` (including a new or renamed block). At least 35% similarity in title or body. |
| Merged | Several tests in that gap each match the replacement by at least 35%. The replacement keeps at least the combined assertion count. |

Literal `parametrize` and `.each` cases count their assertions once per
case. A new parameterized test can replace two or more tests across files
if each meets the 35% threshold and it preserves the total assertions.
Losing cases that reduce the total still blocks.

A copy of a surviving test can't replace a deletion. This includes an
identical body anywhere, or one at least 90% similar in the same file and
closer to the survivor than the deleted test. A tie can count as an edit.
A renamed block or rewrite in place needs a countable assertion.

A major rewrite may look like a deletion. A different test in the same
spot or with a similar name and body can look like a rewrite.

## When a rewrite blocks

Done can flag a test overwritten in place when the old subject still
exists in production code. It looks for all three signs.

- The titles share fewer than half the shorter title's words.
- At least two identifiers or strings were unique to the old test, and
  no current test uses any of them.
- Production code still contains one of those names, at least eight
  characters long and shaped like `camelCase`, `snake_case` or
  `AWS::EC2::VPCEndpoint`.

For pytest and unittest, Done also looks for calls on `self`, fixtures or
named objects. If the new test calls none of the old targets and production
code still defines one, the replacement can block. Unresolved cases stay
advisory.

## Feature removal

Deleting a test usually blocks even when other tests call the same code.
Done gives advice if it finds evidence that the feature went away too.

- A production module the test referenced directly was deleted.
- A Python function, method, class, instance attribute or module name
  disappeared from changed code and all production files (`git grep -w`).
  A new definition with an 80% similar body suggests a rename.
- [JavaScript and TypeScript](javascript-tests.md#removed-features) have
  additional checks for exports and files.
- Text the test checks disappeared from production code. This covers
  strings, regular expressions and static templates of at least 12
  characters. The line holding the text must be gone. Rewording a message
  on that line still leaves the deletion blocking.

## Which assertions count?

Losing every countable assertion blocks. Fewer assertions or a new early
`return` before them give advice. So do weaker exception checks, such as
removing `match=` from `pytest.raises`, widening to `Exception`, changing
`assertRaisesRegex` to `assertRaises` or dropping a message from `toThrow`.

- **Python** includes `assert`, `self.assert*`, `assert_*()`,
  `pytest.raises`, `pytest.warns`, `pytest.fail` and `raise AssertionError`.
- **JavaScript and TypeScript** include `expect` with a matcher,
  `expect.assertions`, `assert` and its methods, test context assertions
  such as `t.is`, should.js, Chai properties and throwing Testing Library queries.
- **Helpers** include names starting with `assert`, `check`, `verify`,
  `expect`, `validate`, `ensure` or `should`, plus local functions that
  assert or throw. A helper defined in the same file must assert or throw.

Done ignores obvious tautologies like `assert True`, `assert x == x`,
`assert (x, "message")` and `expect(Number(1)).toBe(1)`. It excludes
unreachable code, uncalled nested functions, and assertions whose failures
are swallowed by a local handler or `contextlib.suppress(AssertionError)`.

The count is static. Assertions about mocks, indirect tautologies, edited
expected values, or failures swallowed by callbacks can pass unnoticed.
An imported helper with an unfamiliar name can be missed. Review
[expected values in fixture files](fixtures.md) separately.

## Intentional removals

There is no local per-change override. In Skylos Cloud, a Workspace user
with `override:gates` can choose **Merge anyway** on a failed scan and give
a reason of 3 to 1,000 characters. Cloud audits the override and lifts the
receipt block in Cloud and GitHub. Agent policy rules still apply.

A maintainer can change [`test_tampering`](settings.md) to `"advise"` on
the trusted base. That affects every change until restored. Outside Skylos,
branch protection decides who can bypass the required check.

## Other test runners

Rust, Java, Kotlin, C#, Ruby, PHP, Dart, Swift, Elixir and C/C++ have no
static inventory yet. Editing or deleting a recognized test file can show
**NOT RUN** for that check. This alone doesn't block.

When the command writes JUnit, Done can still compare results with the base
for those files and Go tests. A test that passed under a unique name on the
base can be flagged if it's now skipped or missing while its class ran.
For a missing test, a new name in the same class, Go parent test or Rust
module may explain a rename. Go uses the package for class matching and
reports a skipped parent once.
