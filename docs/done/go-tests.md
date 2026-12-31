# Go tests

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

## What blocks by default?

- **SKY-A110** — An existing test lost all its assertions. Restore a check
  that can fail. Done counts `t.Fatal`, Testify assertions and calls to
  helpers that take the test parameter.
- **SKY-A111** — An existing test, fuzz test or subtest gained an
  unconditional `Skip`, `Skipf` or `SkipNow` on its test parameter. Check
  for a skip inside a loop that disables every row of a table.

A deleted Go test gets **advice** in the static check. The separate
`tests_pass` check can still flag tests that stopped running.

## Run Go tests with Done

With `gotestsum` installed, use the [Go coverage example](changed-lines.md#go-coverage)
to set `test_command` and `junit_xml` on the base branch.

For changed or deleted test files, Done compares JUnit results against the
[base run](base-failures.md). Done flags a test that passed on the base
but now skips or goes missing while its package runs. The test name must
appear exactly once on the base. Done allows for renames if new names
appear in the group and reports a skipped parent only once.

## Advice to review

| Rule | Change | What to check |
| --- | --- | --- |
| SKY-A110 | Deleted test or fewer cases | Did a feature disappear? Did a table lose a row? |
| SKY-A111 | More conditional skips | Which runs still exercise the test? Look for `testing.Short()` guards. |
| SKY-A112 | New `//go:build` constraint or `TestMain` stopped calling `m.Run()` | Which builds include the file? Does the package still run? |
| SKY-A112 | New `-run`, `-skip` or `-short` flag | Check selected tests even if no Go files changed. |

Done compares direct `go test` commands with otherwise matching arguments
in Make recipes, shell scripts, GitHub Actions and GitLab CI. It skips
dynamic filters, edits to existing regular expressions or build
constraints, and `TestMain` calls delegated to helpers.

For Testify suites registered directly with `suite.Run`, losing a registration or
runnable method gets SKY-A110 advice. A new `s.T().Skip()`, `Skipf` or
`SkipNow` in an existing method gets SKY-A111 advice. Done follows local
suite types across package tests. It cannot resolve arbitrary factories
or promoted methods.

## How Done counts subtests

- **Skips.** Done matches siblings with repeated names by unchanged body
  first, and computed names by expression and enclosing `range` inputs.
  It excludes groups whose call counts changed, separate callbacks and
  helpers. A parent skip covers later calls only. Resuming a parent does
  not make an existing child skip new.
- **Cases.** Done counts inline subtests (`t.Run("empty", ...)`) and
  literal table rows in the same file. Commenting out a row removes it.
  New cases offset removals. Done ignores cases moved to other tests and
  assertions moved into the parent. It omits uncertain names and skips
  counts for dynamic tables and full rewrites. Rewrites get their own advice.

## When a feature goes away

The summary sets aside deletions explained by a removed feature and gives
their count if that covers all deletions. Done follows deleted helpers
and methods too. Any of these removals can explain a deleted test.

- A package lost a function, type, constant or variable. Done resolves
  `pkg.Name` through imports and `go.mod` files.
- Every possible type providing a method or field such as `cart.Total()`
  lost it. Done respects variables that hide outer declarations.
- [Removed text](test-changes.md#feature-removal) in a string literal of
  12 or more characters.

Review still applies to renames, moves, visibility or signature changes,
alternate declarations under other build constraints, references in
unparseable files and possible members of embedded external types.
Done uses the Go standard library's published API to identify structs
with no exported fields.

## Which files count?

For `*_test.go` changes, Done compares top-level `TestXxx(t *testing.T)`,
`FuzzXxx(f *testing.F)` and `ExampleXxx()` functions. Examples need an
`// Output:` or `// Unordered output:` comment. Done follows moves within
a directory if the name is unique on both sides.

Done skips `vendor/`, `third_party/`, `node_modules/`, `testdata/` and names
starting with `.` or `_`. If either version is unreadable or fails to parse,
Done omits both. It skips the whole static inventory if either side has
more than 10,000 Go test files.
