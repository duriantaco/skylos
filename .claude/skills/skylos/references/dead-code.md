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
candidate volume. Lower confidence surfaces riskier candidates. Confidence is
capped by the weakest evidence (`skylos/deadcode/confidence.py`, table in
`docs/cli-output.md`): imports/private symbols 100, public Python names 90,
exported-but-unimported 85, public methods/class attributes and unimported
files 80, files imported only by unused files 65, default exports 60,
unused parameters 50 (hidden by default; `--confidence 50`), Rust
(experimental) 40, so parameters and Rust are hidden at the default threshold.
One parameter shape is not capped: a private, undecorated Python function that
is defined once and only ever called directly has no caller that can require
the parameter, so it is listed by default.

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

A same-named attribute read is not always a use. A Python module or class
variable stays alive through `x.NAME` only when `x` could be its owner (the
module or class, a related class's `self`, Django `settings`, or an unknown
receiver the module object can reach). `self.NAME` on an unrelated class and
`other_module.NAME` do not keep it, so `RETRY_LIMIT = 3` read only as
`self.RETRY_LIMIT` elsewhere is reported. Java, Kotlin, Rust and Dart symbols
with the same name in different files are separate findings; a reference
reaches the ones in its file, package, imports or crate. Overloads in one file
share liveness.

## Framework Areas

Skylos has framework-aware behavior for patterns such as:

- FastAPI, Flask, and Django routes.
- pytest tests, fixtures, and hooks.
- SQLAlchemy models and metadata.
- Next.js and React entrypoints, including metadata routes (`robots`,
  `sitemap`, `opengraph-image`, ...) gated on a detected Next.js project.
- Tool config files (`next.config.*`, `postcss.config.*`, any
  `<tool>.config.*` next to a `package.json`, `turbo/generators/config.*`) and
  their exports.
- Expo Router routes, React Email templates, Jest `__mocks__`, esbuild entry
  points (including build scripts under excluded folders).
- Blade template references, FQN class strings in PHP, Laravel seeders.
- Flask app factories, call-registered callbacks and their signatures;
  SQLAlchemy/SQLModel declarative fields.
- Django/Wagtail (`skylos/analysis/documented_conventions.py`): `*Field(...)`
  and relation attributes, `Meta`, Wagtail Page/viewset/task attributes and
  hook signatures, CBV/system-check/admin hook signatures, models in `models`
  modules, `register*` class decorators, format files. Template lookups stay
  proof-based (`django_template_liveness.py`); do not add name-only matching.
- Laravel convention classes, each with the evidence Laravel's discovery
  needs (`Command` base, typed listener event, existing model for factories
  and policies), plus Livewire and Blade components, migrations,
  `DatabaseSeeder` and `laravel-vite-plugin` inputs.
- PHP type-position and PHPDoc references to imported classes.
- Kotlin (lexical, private declarations and imports only): any identifier in
  code is a use, including type positions, `::foo`, trailing-lambda and infix
  calls, string templates, KDoc links to imports and import paths of private
  enums; named-argument labels and text in comments or string literals are not.
  `private operator fun`, operator-convention imports (`getValue`, `plus`,
  `component1`), companion objects, and functions annotated `@JvmStatic`,
  `@Preview`, `@Composable`, Spring/JUnit lifecycle or Hilt `@Provides` are live.
- C# constructors: only a private constructor with parameters that nothing
  calls is an unused-function finding (Roslyn IDE0051); controller and
  dependency-injection constructors are framework-called, and the class itself
  is the dead-code unit.
- package entrypoints and plugin hooks.
- Python library public API (`skylos/deadcode/public_api.py`): attribute
  docstrings and `#:` comments, Sphinx/MyST directives and roles, mkdocstrings
  `:::`, `.pyi` stubs and PEP 562/`lazy_loader` export tables. `__all__`
  always wins; private, test and script code is never rescued, and a
  documented class does not rescue its undocumented methods.

The full convention table is in `dictionary.md` under "Framework entrypoints"
and "Library public API (Python)".

When adding support, include a minimal positive fixture and a negative fixture
so the analyzer does not simply whitelist too much.

## Trace Mode Caution

`skylos . --trace` and coverage-style checks can execute project code. Only use
them on trusted repositories or when the user explicitly asks for runtime
evidence. Do not use trace mode as the default answer for untrusted PR review.

## Suppression Options

- `# skylos: ignore`: suppress a finding on one line;
  `# skylos: ignore[SKY-D211] reason` suppresses only that rule. Dead code
  uses its own IDs: `SKY-U001` functions/methods, `SKY-U002` imports,
  `SKY-U003` variables, `SKY-U004` classes, `SKY-U006` parameters. The same
  markers work in a `//` (or one-line `/* */`) comment in Go, Java, Kotlin,
  C#, PHP, Dart, Rust, C/C++ and TS/JS, and in a `#` comment in Shell and PHP;
  a marker inside a string literal never counts.
- A bare `# noqa` hides dead-code, quality and LOW/MEDIUM findings, but
  not HIGH/CRITICAL security findings (`SKY-D*`, `SKY-S*`); those stay
  reported with `bare_noqa_ignored: true`. `# noqa: <ruff code>` never
  hides Skylos security/quality findings (F401/F841 only mark the
  matching unused import/variable).
- `# skylos: ignore-start` / `# skylos: ignore-end`: suppress a block.
- `ignore = ["SKY-XXX"]` in `[tool.skylos]`: suppress a rule project-wide
  (`SKY-U001` hides unused functions only; unreachable code is `SKY-UC001`).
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
