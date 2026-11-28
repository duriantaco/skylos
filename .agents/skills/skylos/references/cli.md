# Skylos CLI Reference

Use this reference when running Skylos or interpreting CLI output.

## Install And Verify

```bash
pip install -e .
pip install -e ".[llm]"
pip install -e ".[all]"
skylos --version
skylos doctor
```

Use `pip install skylos` for a released install. Do not run `python -m skylos`;
the package exposes the `skylos` console script.

If the CLI crashes with `module 'skylos.cli' has no attribute 'inquirer'`, the
environment is incomplete. Reinstall from the repo root with `pip install -e .`.

## Common Scans

```bash
skylos .
skylos . -a
skylos . -a --format json
skylos path/to/pkg --format json
skylos . --diff origin/main --format json
skylos . --gate
```

Default scan behavior focuses on dead code. `-a` / `--all` enables danger,
secrets, quality, AI-defect, and SCA checks.

Individual check flags:

- `--danger`: security and dangerous flows.
- `--secrets`: leaked secret patterns.
- `--quality`: maintainability and repo quality checks.
- `--ai-defects`: evidence-backed AI-code failure modes.
- `--sca`: dependency CVEs through OSV.dev.

## Output Formats

| Need | Flag | Notes |
| :-- | :-- | :-- |
| Human terminal report | `--format rich` or no flag | Full rich report |
| Compact review | `--format pretty` | File grouped; finding fields cap at 140 characters |
| Agent parsing | `--format json` or `--json` | Preferred for automation |
| LLM fix context | `--format llm` | Markdown with code context |
| File-line output | `--format concise` | Untruncated `file:line  RULE_ID  message`; exits non-zero if findings exist |
| GitHub annotations | `--format github` | Emits workflow annotations |
| SARIF | `--sarif path` | Writes SARIF 2.1.0 |
| Interactive triage | `--tui` | Screen UI; no `--output` |

Write non-TUI output with `--output FILE`.

## JSON Shape

Expect finding arrays such as:

- `unused_functions`
- `unused_imports`
- `unused_variables`
- `unused_classes`
- `unused_parameters`
- `unused_files`
- `danger`
- `ai_defects`
- `secrets`
- `quality`
- `dependency_vulnerabilities`
- `custom_rules`
- `circular_dependencies`

The top level may also include `grade`, `provenance`, and
`analysis_summary`. Empty arrays can be omitted, so use `.get(key, [])`.
With `--gate` (or `--strict` without `--force`), `gate` holds `passed`,
`reasons` (strings), `scope`, `status`, `forced`, the `verdict` (`passed`,
`failed`, `incomplete`), its `exit_code`, and `reason_details` (`message`,
`details`, `hint` per reason).

## Filtering

```bash
skylos . --diff origin/main --format json
skylos . --diff-base origin/main --format json
skylos . --severity high --format json
skylos . --category security,secret --format json
skylos . --select SKY-L012 --format concise
skylos . --select SKY-D211,SKY-D215 --format json
skylos . --file-filter auth/ --format json
skylos . --confidence 80 --format json
skylos . --limit 50 --format json
```

Use `--diff REF` for findings on changed lines. Use `--diff-base REF` for
findings in changed files. Use `--baseline` after `skylos baseline .` to show
only new findings.

Full scans skip generated/vendored files (Django migrations, `static/**/lib`,
`*.min.js`, library banners). The count is in
`analysis_summary.generated_files`; add `--include-generated` to scan them.

Use `--select` for exact, case-insensitive rule IDs. Repeat it or separate IDs
with commas. Skylos enables the matching analyzer family automatically and
filters every scan output format; analysis errors remain visible.

## Gating

- `skylos . --gate`: apply `[tool.skylos.gate]` thresholds. Any critical
  AI-code issue fails by default; set `block_ai_defect_severities = []` to
  turn that off. Any critical security issue and any secret always fail:
  `max_critical`/`max_secrets` above 0 and `fail_on_critical = false` only
  print a warning. `rules = [...]` accepts any rule ID, multi-part
  `SKY-SCA-*` ones included; an entry that is not a rule ID prints a warning.
  `[tool.skylos.gate.agent] require_defend`/`min_defend_score` are not
  supported and fail the agent gate; gate AI defense with
  `skylos defend . --min-score N --fail-on critical`.
- `--strict`: fail on any finding.
- `--force` / `-f`: bypass gate exit failure.
- Every gate run ends with a verdict line and its reasons: `Quality Gate:
  PASSED`, `Quality Gate: FAILED` (exit 1), or `Quality Gate: INCOMPLETE —
  could not decide (exit 2)` when required analysis did not finish (the reason
  names the check, the counts, and the fix; `--force` does not override it).
  Concise, LLM, GitHub, and GitLab output print it on stderr.
- `--format concise`: exits non-zero when findings exist.

## Useful Subcommands

- `skylos commands`: list commands.
- `skylos tour`: walkthrough.
- `skylos init`: write project config.
- `skylos suite .`: full local analysis bundle.
- `skylos discover .`: map LLM/AI integrations.
- `skylos defend .`: OWASP LLM guardrail checks.
- `skylos agent scan|verify|remediate|audit .`: LLM review, requiring `[llm]`
  extras and provider config. `agent verify` is the LLM review of unused-code
  findings; `skylos verify` is the separate check for AI-code mistakes and
  uses no LLM. `skylos agent pre-commit .` is the staged local hook.
- `skylos rules init|validate|list`: local YAML rule packs. `init` writes
  `.skylos/rules/local.yml`; `--quality`/`-a` scans apply packs in
  `.skylos/rules/` up to the repository root (base-branch copy in PR CI).
- `skylos cicd init`: generate CI workflow.
- `skylos baseline .`: save current findings baseline.
- `skylos clean`: interactively remove or comment dead code.
- `skylos lint [path]`: check import cycles and configured layers in Python,
  TypeScript, and JavaScript, plus sibling-package cycles in Python.
- `skylos cache stats|clear`: manage cache data.
- `skylos doctor`: installation health check.
