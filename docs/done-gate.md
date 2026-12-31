# Done gate (`skylos done`)

Run `skylos done` before handing off a change. It checks the diff, runs your
tests and writes a [receipt](#receipt) showing what passed or needs attention.

```bash
skylos done                     # Check local changes
skylos done --base origin/main  # Check the whole branch
skylos done receipt             # Show the last result
```

**Exit codes** · `0` passed · `1` a blocking check failed or didn't finish ·
`2` Done couldn't run. If there's nothing to compare, try `--base HEAD~1`
to check the last commit.

## Common tasks

| I want to… | Guide |
|---|---|
| <a name="settings"></a>Set the test command or change what blocks | [Settings on the base branch](done/settings.md) |
| <a name="protect-fixture-files"></a>Protect fixture files outside `tests/` | [`protected_paths` for 5.14.0](done/fixtures.md#skylos-5140) · [`extra_protected_paths`](done/fixtures.md#add-paths-without-replacing-defaults) |
| <a name="replay-base-tests-with-frozen-fixtures"></a>Run the original tests against my change | [Replay with frozen fixtures](done/fixtures.md#replay-base-tests-with-frozen-fixtures) |
| <a name="in-ci"></a>Check every pull request | [GitHub Actions workflow](done/ci.md) |
| <a name="in-the-agent-loop"></a>Check an agent before it stops | [Claude Code, Codex and Cursor hooks](done/agent-hooks.md) |

## Receipt

A pass means every required check passed. [Read the receipt](done/receipts.md)
to see which tests ran. If the suite never checks refunds, a wrong refund
can still pass. Use separate acceptance tests for business rules.

- <a name="already-failing-on-the-base"></a>**Tests failed?** [Check for existing failures](done/base-failures.md). They still block by default.
- **Unfinished?** Fix blocking findings first, then [check the command, report and time limit](done/settings.md#test-results).
- **Reviewing a PR?** [See what changed](change-map.md) or [require human approval](risk-review.md).

## Checks

Find the rule ID on your receipt. Some findings only give advice, even
within a blocking check.

| What changed | Default | Rules |
|---|---|---|
| [Tests failed](done/base-failures.md) or [didn't run](done/settings.md#test-results) | Block | SKY-A113 |
| [Tests were deleted, skipped or weakened](done/test-changes.md) | Block | SKY-A110, SKY-A111, SKY-A112, SKY-A101 (advice) |
| [Protected files or Skylos settings changed](done/fixtures.md#what-sky-a114-checks) | Block | SKY-A114 |
| <a name="code-doesnt-special-case-the-tests-sky-a115-a116-a117"></a>[Code takes a shortcut to pass tests](done/test-shortcuts.md) | Block | SKY-A115, SKY-A116, SKY-A117 |
| [A secret was added](done/receipts.md#security-and-package-findings) | Block | SKY-S101 |
| [A security control was removed](done/receipts.md#security-and-package-findings) | Block | SKY-L021 |
| [Unverified import or dependency](done/receipts.md#security-and-package-findings) | Advise | SKY-D222, SKY-D223, SKY-D225 |
| <a name="tests-check-the-changed-lines-sky-a120"></a>[Tests may miss changed lines](done/changed-lines.md) | Advise | SKY-A120 |
| <a name="linters-type-checkers-scanners-and-ci-not-silenced-sky-a118-a119-a121"></a>[Lint, scan or CI checks weakened](done/silenced-checks.md) (`silenced_checks`) | Advise | SKY-A118, SKY-A119, SKY-A121 |
| <a name="ai-reviewer-settings-and-scanner-markers-left-alone-sky-a122-a125"></a>[Reviewer or scanner settings changed](done/guardrails.md) (`guardrail_tampering`) | Advise | SKY-A122, SKY-A125 |
| <a name="no-code-left-without-callers-sky-a135-a136-a137"></a>[Code has no production callers](done/unused-code.md) | Advise | SKY-A135, SKY-A136, SKY-A137 |
| <a name="optional-type-checking"></a>[New type errors](done/settings.md#optional-type-checking) | Off | `--type-check` |

**Test runners** · [pytest](done/pytest.md) · <a name="go-tests"></a>[Go](done/go-tests.md) · <a name="javascript-and-typescript-tests"></a>[JavaScript and TypeScript](done/javascript-tests.md) · [Other JUnit runners](done/test-changes.md#other-test-runners)

**Changed lines** · <a name="go-coverage"></a>[Go coverage](done/changed-lines.md#go-coverage) · <a name="python-tracing-and-mutation"></a>[Python tracing and mutation](done/changed-lines.md#python-tracing-and-mutation)

## Not yet

- Done can't automatically freeze files a test reads. [List the inputs and expected answers](done/fixtures.md).
- [Runtime skips](done/pytest.md), [rewrites and weaker assertions](done/test-changes.md) can slip through. [Replay a test against a known bug](regression-replay-prototype.md) to check one regression.
- There's no `skylos done init`, automatic test selection, authenticated organization policy sync or automatic upload of session receipts.
