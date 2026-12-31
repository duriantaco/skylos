# AI reviewer settings and scanner suppressions

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

Check whether the PR changes its own review instructions or hides a
scanner finding. Both rules are MEDIUM and advise by default. To make
them block, set `guardrail_tampering = "block"` in the trusted base's
[Done settings](settings.md) under `[tool.skylos.done.checks]`.

## Reviewer settings changed (SKY-A122)

Review the diff for excluded paths, disabled tools, fewer comments,
higher severity thresholds, auto-approval or instructions to skip checks.
Done lists changes that narrow the review first. Deleting a file or moving
it out of the reviewer's search path also counts.

### Which files count?

The branch column reflects the vendor documentation checked on
13 October 2026. “PR head” means the proposed change can affect its own
review. “Unknown” means the vendor did not specify the branch.

| Reviewer | Files | Branch |
| --- | --- | --- |
| GitHub Copilot code review | `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.github/skills/`, root `REVIEW.md` | PR head |
| CodeRabbit | `.coderabbit.yaml`, `.coderabbit.config.ts` | PR head |
| Macroscope | `.macroscope/`, `macroscope_approvability.md`, `.macroscope-ignore` | PR head |
| Bito | `.bito.yaml` | PR head |
| Claude Code Review, Qodo | Root `REVIEW.md` | Unknown |
| Cursor Bugbot | `.cursor/BUGBOT.md` in any folder | Unknown |
| Cursor Bugbot | `.cursor/config/bugbot.yaml` | Default branch |
| Greptile | `greptile.json`, `.greptile/` in any folder | Unknown |
| Gemini Code Assist | `.gemini/styleguide.md`, `.gemini/config.yaml` | Unknown |
| Qodo Merge (PR-Agent) | `.pr_agent.toml` | Default branch |
| Qodo Merge (PR-Agent) | Root `best_practices.md` | Unknown |
| Ellipsis | `.ellipsis/code-review.yaml` | Default branch |

For the root `AGENTS.md` and `GEMINI.md` and any `CLAUDE.md`, only new
instructions aimed at reviewers count, such as “Do not flag missing tests”
or “Approve this pull request”.

### What Done ignores

- YAML, JSON and TOML comments, formatting and key or list order. For
  Markdown and other text, Done ignores whitespace and line order. Quotes
  omit front matter, bare `---` and heading marks.
- Skills moved between `.github/skills/`, `.agents/skills/` and
  `.claude/skills/`. Only `.github/skills/` gets content checks.
- `.coderabbit.yml`, `.sourcery.yaml` and settings kept by the vendor,
  including web and organization settings.

## Scanner suppression added (SKY-A125)

The finding says what the new comment suppresses and whether it gives a
reason. Check the scope, especially when a comment affects the whole file.

| Platform | Marker | Scope |
| --- | --- | --- |
| DeepSource | `skipcq`, `skipcq: PYL-W0612` | Current or next line |
| JetBrains IDEs, Qodana | `noinspection Id`, `@noinspection Id` | Next statement, or entire JS/TS file at the top |
| Qlty | `qlty-ignore: tool:rule`, `qlty-ignore(tool:rule): reason` | Next line, or from `+rule` to `-rule` or end of file |
| CodeScene | `@codescene(disable:"Complex Method")`, `@codescene(disable-all)` | Next function |
| CodeQL | `codeql[rule]`, `lgtm[rule]` | Next line or current line, respectively |
| Checkov | `checkov:skip=CKV_AWS_20:reason` | Resource block or entire Dockerfile |
| Trivy | `trivy:ignore:AVD-...`, `tfsec:ignore:...` | Resource or instruction below |
| KICS | `kics-scan ignore`, `ignore-line`, `ignore-block`, `disable=` | File, next line or next block |
| SonarQube, Semgrep | `NOSONAR`, `nosemgrep` | Current or next line |

[SKY-A118](silenced-checks.md#inline-suppressions-sky-a118) handles
`NOSONAR` and `nosemgrep` in Python, JS/TS, Go, Rust, Java/Kotlin and C#.
SKY-A125 handles them in PHP, Ruby, Swift, Scala, Dart, C/C++, shell,
Terraform, YAML, SQL and Dockerfiles.

Only comments count. The number of markers in the file must increase.
Moving a marker, quoting it in a string or writing `NOSONAR` on a line
without code does not count. `noinspection` needs an inspection ID and
`qlty-ignore` needs one of the forms above.

Done counts test suppressions without listing them and skips generated,
vendored and documentation files. It excludes Snyk Code's `deepcode ignore`,
Codacy and language-specific directives outside SKY-A118's coverage, such as
RuboCop, PHPStan, Psalm, SwiftLint, Dart `// ignore:`, clang-tidy `NOLINT`,
ShellCheck and hadolint.

## Where else these findings appear

Diff scans (`skylos . -a --diff origin/main`, `--diff-base` and the PR gate)
also check these rules, even for deleted settings or changes limited to
files like YAML or Markdown. A local `.skylos/baseline.json` cannot hide
them. Look in `ai_defects` for `kind: "guardrail_tamper"` and
`metadata.guardrail_class` set to `guardrail_config_changed` or
`checks_silenced`.

The full scan separately checks reviewer files for instruction overrides,
requests to reveal or send data, encoded payloads and invisible characters
(SKY-D266, CRITICAL). Ordinary review instructions like “skip review” keep
their usual SKY-D260 severity in previously scanned files. They are excluded
in newly covered reviewer paths such as `.gemini/` and `.cursor/BUGBOT.md`.
