# Weakened checks and inline suppressions

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

Done compares the change with the base. All three rules **advise by default**.
To block weakened settings and CI, set `silenced_checks = "block"` under
`[tool.skylos.done.checks]` in the [base settings](settings.md).

| Rule | What to check | With `"block"` |
| --- | --- | --- |
| [SKY-A118](#inline-suppressions-sky-a118) | Does the new suppression have a reason and a narrow scope? | Advice |
| [SKY-A119](#tool-settings-sky-a119) | Which rules or files lost coverage? | Blocks |
| [SKY-A121](#ci-jobs-and-steps-sky-a121) | Will a failed check still fail the build? | Blocks |

Settings and CI changes that exclude only tests stay advisory. For
intentional policy changes, have a maintainer review and commit the policy
on the base first, or use the authorized “Merge anyway” option in Cloud.

## Inline suppressions (SKY-A118)

Done reports new directives in production code. It compares the count of
each directive and rule per file. Moving a suppression or replacing one
with an identical one in the same file leaves the count unchanged.
Strings do not count.

| Language or tool | Examples |
| --- | --- |
| Python | `# noqa`, `# ruff: noqa`, `# type: ignore`, `# pyright: ignore`, `# mypy: ignore-errors`, `# pylint: disable`, `# nosec`, `# pragma: no cover` |
| Scanners | `NOSONAR`, `nosemgrep`, `gitleaks:allow`, `pragma: allowlist secret`, `# skylos: ignore` |
| JS/TS | `eslint-disable`, `eslint-disable-line`, `eslint-disable-next-line`, `oxlint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `istanbul`, `c8` or `v8 ignore`, `biome-ignore` |
| Go | `//nolint`, `//lint:ignore`, `#nosec` |
| Rust | `#[allow(...)]`, `#![allow(...)]`, `#[expect(...)]` |
| Java/Kotlin | `@SuppressWarnings`, `@Suppress`, `@SuppressFBWarnings`, `NOPMD`, `CHECKSTYLE:OFF` |
| C# | `#pragma warning disable`, `[SuppressMessage]` |

Other platforms and languages may fall under
[SKY-A125](guardrails.md#scanner-suppression-added-sky-a125).
Done also flags `_ = x` in Python or `void x;` in JS/TS as the variable's
only use. Other workarounds like renaming it to `_unused` can slip through.
Coverage pragmas on `if TYPE_CHECKING:`, `if __name__ == "__main__":` or
`raise NotImplementedError` are routine exclusions and are ignored.

The finding says whether the directive covers the whole file and whether
it gives a reason. A reason can follow the directive, use a tool's reason
field or appear as a comment immediately above it. Placeholders like
`TODO` or `<explanation>` do not qualify.

Done lists up to 20 SKY-A118 findings and counts the rest. The receipt
records `suppressions_added`, `suppressions_no_reason`, `suppressions_whole_file`
and `unused_var_tricks`. Test suppressions, including those in Go
`_test.go` files, count toward `suppressions_in_tests` without individual
findings. Tests may deliberately exercise invalid inputs.

## Tool settings (SKY-A119)

Done compares a tool's settings across files in the same directory.
Moving mypy settings from `mypy.ini` to `pyproject.toml` is fine.
A new config is checked against existing files in its directory. A new
package with no code at the base has no prior policy to weaken.

### Changes that count

- **Disabled rules.** New ignores, per-file ignores, disabled codes or
  dropped selections in Ruff, Flake8, pylint, mypy, Bandit or golangci-lint.
  Ruff ignores outside the selection and broader replacements like `I001`
  to `I` are fine.
- **Lower severity.** ESLint (legacy, flat and per-file), Biome, Pyright
  `report*` and Cargo `[lints]`. Dropping an ESLint preset counts unless
  another preset from the same plugin replaces it.
- **Looser type checks.** TypeScript `strict` and implied flags,
  `noUncheckedIndexedAccess`, `noImplicitReturns`, `checkJs` and
  `allowUnreachableCode`, including local `extends`. Turning off `strict`
  counts once. `skipLibCheck` is excluded. Done checks mypy strict flags,
  `ignore_errors`, `follow_imports = skip` and Pyright `typeCheckingMode`.
- **Other settings.** Lower pylint `fail-under`, disabled Biome linting or
  recommended rules, golangci-lint `disable-all`, `default: none` or
  `issues.new`, disabled SonarQube `sonar.qualitygate.wait` or disabled
  CodeQL default queries.
- **Excluded paths.** Done names an affected file. It checks Ruff, Flake8,
  pylint, mypy, Pyright, Bandit, golangci-lint, tsconfig `exclude` and
  narrower `include`, ESLint ignores, Biome, SonarQube source and coverage
  exclusions, `.semgrepignore`, CodeQL `paths-ignore`, Snyk and pre-commit.
  Done ignores patterns matching nothing checked or only build output,
  dependencies, generated or vendored files.
- **Ignored findings.** Done reads `.gitleaksignore`, `.trivyignore`, the
  `.gitleaks.toml` allowlist, `.secrets.baseline` (by hash), Snyk and
  OSV-Scanner ignores, SonarQube `sonar.issue.ignore.*`, CodeQL
  `query-filters`, golangci-lint, Checkstyle and SpotBugs exclusions.
  Removed or manual-only pre-commit hooks also count.

### Limits

Done skips unparseable files, unresolved functions or spreads and values
inherited from packages. Removing an ESLint entry can restore a preset's
value, so only explicit downgrades count. Other gaps include detekt,
Psalm, PHPStan, RuboCop, `clippy.toml`, `.markdownlint` and thresholds
like `max-line-length`, `max-complexity` and `max-args`.

## CI jobs and steps (SKY-A121)

Done checks changed GitHub Actions and GitLab CI files. Look for these
changes to an existing check.

- **Failure no longer fails the build.** Examples include
  `continue-on-error: true`, `allow_failure`, `when: manual`, `|| true`,
  `set +e`, `--exit-zero`, `--exit-code 0`, `--issues-exit-code=0`,
  `fail-on-error: false` or `soft_fail: true`. An unrelated command with
  `|| true` in the same step is fine. New advisory checks are fine too.
- **Reduced coverage.** A higher or removed `--max-warnings`, dropped
  `semgrep --error`, a higher `npm audit` level, new `--ignore` or `--skip`.
- **Missing checks.** A removed job or step, `if: false`, `when: never`,
  a lost pull request trigger (or push trigger for push-only checks), or
  an aggregate job dropping a check from `needs`.

Done recognizes direct commands like `prettier --check` and `cargo clippy`,
wrappers like `npx`, `uv run`, `poetry run` and `python -m`, and named
scripts or targets like `npm run lint` and `make lint`. It follows root
`package.json` scripts and recognizes CodeQL, Ruff, SonarQube, Snyk and
Trivy actions. An unfamiliar wrapper can look like a removal.

Renaming or moving a check is fine if the same tool still runs and can
fail the build. Done looks in composite actions and workflows triggered by
`pull_request`, `pull_request_target`, `merge_group`, `push` or `workflow_call`.
A schedule or manual trigger alone does not qualify.

Removed or disabled tests and GitLab test jobs allowed to fail also fall
under SKY-A121. A GitHub step that runs tests and now tolerates failure
falls under SKY-A112, which blocks by default. Changes to workflows running
Skylos also trigger SKY-A114.

Done can miss changes inside composite actions, matrix and expression
values, trigger path filters, branch protection and other CI platforms.
