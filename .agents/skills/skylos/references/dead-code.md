# Skylos Dead-Code Reference

Use this reference for unused-code findings, false-positive reduction, liveness
analysis, framework entrypoints, traces, and benchmark comparisons.

## Default Commands

```bash
skylos . --format json
skylos . --confidence 80 --format json
skylos . --diff origin/main --format json
python scripts/dead_code_benchmark.py
python scripts/dead_code_compare_scanners.py
```

Use `--confidence` to tune dead-code reporting. Higher confidence reduces
candidate volume. Lower confidence surfaces riskier candidates.

## False-Positive Reduction Ladder

Prefer evidence in this order:

1. Static symbol references and imports.
2. Framework entrypoints and decorators.
3. Package entrypoints and configuration files.
4. Tests and fixtures that legitimately call the symbol.
5. Runtime traces, only when executing the target code is acceptable.
6. Suppressions, whitelist, or baseline for intentionally dynamic patterns.

Do not treat absence of a simple text reference as proof of dead code when the
framework commonly resolves names dynamically.

## Framework Areas

Skylos has framework-aware behavior for patterns such as:

- FastAPI, Flask, and Django routes.
- pytest tests, fixtures, and hooks.
- SQLAlchemy models and metadata.
- Next.js and React entrypoints.
- package entrypoints and plugin hooks.

When adding support, include a minimal positive fixture and a negative fixture
so the analyzer does not simply whitelist too much.

## Trace Mode Caution

`skylos . --trace` and coverage-style checks can execute project code. Only use
them on trusted repositories or when the user explicitly asks for runtime
evidence. Do not use trace mode as the default answer for untrusted PR review.

## Suppression Options

- `# skylos: ignore`: suppress a finding on one line;
  `# skylos: ignore[SKY-D211] reason` suppresses only that rule.
- A bare `# noqa` hides dead-code, quality and LOW/MEDIUM findings, but
  not HIGH/CRITICAL security findings (`SKY-D*`, `SKY-S*`); those stay
  reported with `bare_noqa_ignored: true`. `# noqa: <ruff code>` never
  hides Skylos security/quality findings (F401/F841 only mark the
  matching unused import/variable).
- `# skylos: ignore-start` / `# skylos: ignore-end`: suppress a block.
- `ignore = ["SKY-XXX"]` in `[tool.skylos]`: suppress a rule project-wide.
- `skylos whitelist <pattern>`: manage whitelisted symbols.
  `[tool.skylos.whitelist.temporary]` entries take `expires = "YYYY-MM-DD"`
  (a TOML date works too); once expired, or with an unreadable date, they
  hide nothing and the scan prints a warning naming the entry.
- `skylos baseline .`: store current findings as accepted baseline.

Prefer analyzer improvements or precise suppressions over broad project-wide
ignores.

## Benchmark Expectations

Never use synthetic tests or self-authored toy suites to claim accuracy
improvements or thorough validation. Keep core UAT tests green (minimal
fixtures in `corpus/` are exclusively non-scored CI regression guards), and
prove every analyzer change with real-world blind benchmarks:

1. Diagnose gaps on a dev set of real open-source repositories, comparing
   against independent baselines (e.g. Ruff `F401` on imports, Vulture / Go
   `deadcode` on symbols).
2. Select fresh, untouched real repositories with no prior exposure in
   `benchmarks/` history, establish ground-truth labels independently from
   source inspection, and freeze those labels (verified UTC timestamp, valid
   40-char git SHAs, SHA-256) before running any scanner or baseline.
3. Freeze the fix with an immutable candidate identifier (commit SHA or package
   tree digest), then run isolated old-vs-new evaluation (`HEAD` and release
   baseline vs candidate, plus independent baselines) on the pre-locked cohort.
4. Record complete per-label predictions and finding-level diffs, manually
   inspect every added and dropped finding, preserve every attempt (never
   replace an initial run with a post-fix rerun), and report exact real-world
   TPs, FPs, misses, regressions, and zero-delta repos honestly.
5. Once a repository is inspected to design a fix, or code changes after
   scoring it, it is a dev/regression set and never blind evidence again.

Useful files:

- `benchmarks/`
- `corpus/fixtures/`
- `scripts/dead_code_benchmark.py`
- `scripts/dead_code_compare_scanners.py`
- `test/test_dead_code*.py`
- `test/test_framework_aware.py`
