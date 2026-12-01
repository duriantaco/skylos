# Contributing To Skylos

Skylos is a local-first static analysis tool and PR gate. Good contributions
make the scanner more correct, easier to run, or easier to trust in CI.

Start with the smallest change that proves the behavior. A narrow rule with a
strong regression test is better than a broad heuristic that creates false
positives. If you are unsure, please refer to `ROADMAP.md`

Looking for something to work on? [REQUESTS.md](./REQUESTS.md) lists what we
need and which files to start in.

## Ways To Contribute

Useful contributions include:

- Bug reports with a minimal reproduction and the exact `skylos` command used.
- False-positive or false-negative reports with a small code sample.
- New security, secrets, quality, or dead-code rules with focused tests.
- Framework-awareness improvements for real entrypoints, callbacks, decorators,
  and generated code patterns.
- CI/CD and PR review improvements that make findings easier to understand.
- Documentation that helps users configure Skylos or understand a rule.
- Benchmark and corpus cases that protect a confirmed behavior.

Before starting large work, open an issue or draft PR so maintainers can confirm
the scope.

## Development Setup

Skylos supports Python 3.11 and newer.

```bash
git clone https://github.com/YOUR_USERNAME/skylos.git
cd skylos
python -m venv .venv
. .venv/bin/activate
pip install -e ".[test,llm]"
```

If you do not need LLM-related tests, `pip install -e ".[test]"` is enough for
most static-analysis work.

Run the CLI from the checkout:

```bash
skylos --help
skylos . --no-provenance
skylos . -a
```

## Choosing The Right Files

Use this map to keep changes in the right part of the repo.

| Contribution | Main Files | Common Tests |
|:---|:---|:---|
| CLI command parsing or dispatch | `skylos/cli.py`, `skylos/commands/*.py` | `test/test_cli*.py`, command-specific tests |
| GitHub Actions workflow generation | `skylos/cicd/workflow.py`, `action.yml` | `test/test_cicd_workflow.py` |
| PR review comments and summaries | `skylos/cicd/review.py` | `test/test_cicd_review.py`, `test/test_regression.py` |
| CI gate behavior | `skylos/core/gatekeeper.py`, `skylos/cicd/*`, `scripts/skylos_gate.py` | `test/test_cicd_gate.py`, `test/test_gatekeeper.py` |
| Python dead-code precision | `skylos/analyzer.py`, `skylos/deadcode/*.py`, `skylos/visitors/*.py` | `test/test_dead_code*.py`, `test/test_framework_aware.py`, corpus tests |
| TypeScript/JavaScript support | `skylos/visitors/languages/typescript/*.py` | `test/test_typescript*.py`, relevant language tests |
| Java support | `skylos/visitors/languages/java/*.py` | `test/test_java*.py` |
| Go support | `skylos/visitors/languages/go/*.py`, `skylos/engines/go_*.py` | `test/test_go*.py` |
| PHP support | `skylos/visitors/languages/php/*.py` | `test/test_php*.py` |
| Rust support | `skylos/visitors/languages/rust/*.py` | `test/test_rust*.py` |
| Python security rules | `skylos/rules/danger/**/*.py` | `test/test_*flow.py`, `test/test_security*.py` |
| Secrets rules | `skylos/rules/secrets.py`, `skylos/rules/secret_*.py` | `test/test_secrets.py`, `test/test_secret_*.py` |
| Quality rules | `skylos/rules/quality/*.py`, `skylos/core/linter.py` | `test/test_complexity.py`, `test/test_*quality*.py` |
| Technical debt reports | `skylos/debt/*.py`, `skylos/commands/debt_cmd.py` | `test/test_debt.py` |
| AI defense checks | `skylos/defend/*.py`, `skylos/commands/defend_cmd.py` | `test/test_defend*.py` |
| Agent and verifier workflows | `skylos/llm/*.py`, `skylos/agents/*.py` | `test/test_agent*.py`, `test/test_*verifier.py` |
| VS Code extension | `editors/vscode/src/*.ts`, `editors/vscode/package.json` | extension build/lint commands |
| MCP server | `skylos_mcp/*.py` | MCP-related tests |
| Benchmarks | `benchmarks/**`, `scripts/*benchmark*.py` | benchmark scripts and focused unit tests |
| Corpus precision fixtures | `corpus/fixtures/**`, `corpus/manifest.json` | `python scripts/corpus_ci.py --manifest corpus/manifest.json` |

If you are unsure where a change belongs, open the issue first and describe the
rule or behavior you want to change.

## Rule Contributions

For new rules, include:

- A short rule name and stable rule ID if the rule emits user-facing findings.
- A positive test that proves Skylos catches the risky pattern.
- A negative test that proves Skylos does not flag the safe pattern.
- A clear message and suggested fix when possible.
- A narrow scope. Do not flag every similar-looking pattern unless the rule can
  distinguish safe from unsafe usage.

For security rules, prefer structured parsing, data-flow checks, or framework
contracts over string-only matching. If a heuristic is unavoidable, keep severity
and confidence conservative.

## Precision Policy

Treat false positives as serious regressions. A scanner that users cannot trust
will be ignored.

- If you fix a confirmed false positive, add a minimal fixture under
  `corpus/fixtures/` when the case describes a reusable framework or language
  contract.
- Register corpus fixtures in `corpus/manifest.json` with narrow expectations.
- Keep fixtures small and pattern-focused.
- Prefer explicit contracts over broad suppression.
- Do not relax or remove an existing corpus expectation unless the original
  expectation was invalid or the upstream contract changed.

Run the corpus gate when changing dead-code precision:

```bash
python scripts/corpus_ci.py --manifest corpus/manifest.json
```

## Tests And Checks

Run the narrowest relevant test first, then a broader check before opening a PR.

```bash
pytest -q test/test_file_you_changed.py
pytest -q
python -m pip install ruff
python -m ruff check skylos test
```

For PR review, CI, or gate changes, also run the relevant command-level tests:

```bash
pytest -q test/test_cicd_review.py test/test_cicd_gate.py test/test_cicd_workflow.py
```

For benchmark-sensitive work:

```bash
python scripts/dead_code_benchmark.py
python scripts/security_benchmark.py
python scripts/quality_benchmark.py
python scripts/agent_review_benchmark.py
```

Only run benchmark scripts that are relevant to your change. If a benchmark
result changes, explain why in the PR.

### Release smoke tests and differential fuzzing

Run these commands from the repository root in the development environment
described above.

#### Smoke-test the installed release wheel

Use a fresh output directory such as `dist-smoke` and the Go toolchain pinned
for releases. Smoke supports the x86-64 and arm64 wheels on Linux, macOS, and
Windows. It installs runtime dependencies from your Python package index.
[Release Go version](tools/release/go-version.txt)

```bash
python -m pip install "build>=1.2.2" "packaging>=24.2"
python tools/release/build_dist.py build --out dist-smoke
unset SKYLOS_GO_BIN
python tools/release/build_dist.py smoke --dist dist-smoke
```

`build` produces and verifies the source distribution, pure wheel, and platform
wheels. To verify an existing release directory, run
`python tools/release/build_dist.py verify --dist dist-smoke`.

`smoke` installs the wheel for your machine into a temporary venv, confirms the
Go engine comes from that wheel, and scans outside the checkout. It expects
dead-code findings in Python, Go, and TypeScript, the Python `SKY-D211` finding,
and parsed definitions from Java, PHP, and Rust. The scan must complete with
zero analysis errors. The inner `skylos --gate` command must return `1` and
report a failed gate verdict. The outer `smoke` command returns `0` when all
checks pass and fails if a check breaks. The CI workflow runs the smoke check
on Linux, macOS, and Windows for packaging changes. [dist-check workflow](.github/workflows/dist-check.yml)

#### Check dead-code findings against generated call graphs

The oracle uses the selected Skylos CLI to scan small generated projects in
Python, TypeScript, JavaScript, Go, Java, Rust, PHP, and Ruby. Use an installed
CLI with the project dependencies and, for Go, a working `skylos-go` engine.
Run `skylos doctor --format json` to check the engine. Use `--skylos` to select
another installed Skylos executable by path.

```bash
python scripts/diff_fuzz_languages.py --language all --mode fp --trials 25 --seed 42
```

`--mode fp` finds reachable functions reported as unused. `--mode fn` finds
unreachable functions missing from the unused-function report. `--mode both`
checks both directions. Use a language name in place of `all` to focus a run.
The scanner confidence defaults to `40` and can be set with `--confidence`.
Exit `0` means the selected trials agreed with the oracle, `1` means at least
one mismatch, and `2` means a scan failed or returned incomplete or unusable
output.

On a mismatch the script prints a reduced project and the expected and actual
unused functions. The shrinker tries individual deletions within a fixed
evaluation budget while keeping an original mismatch. Save the printed files
and record the scanner revision, language, mode, seed, trial count, and
confidence to investigate or add a regression test. The oracle measures
reachability in these generated projects.

#### Compare two Skylos builds

Install the base and candidate in separate venvs. From the checkout containing
the harness, pass the absolute path to each Skylos executable. Clear
`PYTHONPATH` and `PYTHONHOME` so each executable loads its own installation.
The example uses the script's CLI adapter for both builds at confidence `40`.

```bash
unset PYTHONPATH PYTHONHOME
python - /path/to/base/bin/skylos /path/to/candidate/bin/skylos <<'PY'
import sys

from scripts.diff_fuzz_languages import (
    ScanError,
    _cli_scan_unused_functions,
    fuzz_language_differential,
)

base = _cli_scan_unused_functions([sys.argv[1]], 40)
candidate = _cli_scan_unused_functions([sys.argv[2]], 40)
try:
    failure = fuzz_language_differential("python", base, candidate, trials=25, seed=42)
except ScanError as error:
    print(error, file=sys.stderr)
    raise SystemExit(2)
if failure is None:
    print("The builds agreed on the generated projects.")
else:
    print(failure.summary)
    for path, source in sorted(failure.rendered_files.items()):
        print(f"--- {path} ---\n{source}")
    raise SystemExit(1)
PY
```

The comparison reports where the builds disagree. Inspect the reduced source
and both reports to decide which result is correct.

#### Compare the native extension and Python fallback

Install a Rust toolchain to build `skylos_fast`, then run the native parity
fuzzer. It compares cycle detection, coupling metrics, and file discovery.

```bash
python -m pip install ./rust
python scripts/diff_fuzz_rust_vs_python.py --trials 200 --seed 42
python -m pytest -q test/test_fast_parity.py test/test_rust_python_differential.py
```

The fuzzer exits `0` when both implementations agree, `1` on a mismatch, and
`2` when the native extension cannot be imported. With `--allow-missing-rust`
it prints `SKIP` and exits `0` if the extension is unavailable. The parity
workflow builds the extension before running those tests. [Parity workflow](.github/workflows/parity.yml)

### Maintainer merge checks

In GitHub branch protection for `main`, require the GitHub Actions checks
`test` and `dependency-audit` after both are available in the check picker.
These checks run for every pull request. Keep the existing code-owner review
and conversation resolution requirements.

## Pull Request Checklist

Before opening a PR:

- Keep the PR focused on one behavior or one small feature.
- Add tests for the behavior changed.
- Update docs when commands, config, output, or rule behavior changes.
- Include before/after output when fixing CLI behavior or PR comments.
- Explain false-positive and false-negative risks for scanner changes.
- Mention any benchmark or corpus result that changed.

A useful PR description answers:

- What problem does this solve?
- What changed?
- Why did the bug or gap exist?
- What files or lines are important?
- What was tested?
- What risks remain?

## AI Use

Contributors are expected to understand and own their submitted work.

- Do not submit code, tests, issue reports, or review summaries that you cannot
  explain.
- If AI tools materially helped produce the contribution, disclose that in the
  PR.
- Maintainers may ask for an explanation, reproduction, or test evidence before
  reviewing generated-looking changes.

Assistive use for spelling, formatting, or research is fine. The quality bar is
correctness and demonstrated understanding.

## Reporting Security Issues

Do not open a public issue for a vulnerability in Skylos itself. Follow
`SECURITY.md` for responsible disclosure.

For scanner rule gaps, open a normal issue if the report does not expose a live
secret, private exploit path, or sensitive user code.

## Getting Help

Use GitHub issues for bugs, questions, feature proposals, and rule requests.
Include the command you ran, the expected behavior, the actual behavior, and a
minimal reproduction whenever possible.
