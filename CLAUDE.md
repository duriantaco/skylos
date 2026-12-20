# CLAUDE.md

Guidance for Claude Code when working in this repository.

## What this repo is

**Skylos** — a local-first static analysis CLI for Python, TS/JS, Java, Go,
PHP, Rust, and Dart. It detects dead code, security flaws, secrets, dependency
CVEs, quality regressions, and AI-generated-code mistakes. The CLI entry point
is `skylos.cli:main`, exposed as the `skylos` command.

## Install

Skylos is not installed by default — only the source is present. Install it
editable from the repo root:

```bash
pip install -e .            # core CLI + dependencies
pip install -e ".[llm]"     # also enables `skylos agent` / `skylos defend`
pip install -e ".[dart]"    # Dart parsing (needs a C compiler); test_dart*.py skip without it
```

Then verify with `skylos --version` and `skylos doctor`.

Notes:
- Do **not** run `python -m skylos` — the package has no `__main__`. Use the
  `skylos` command.
- A `module 'skylos.cli' has no attribute 'inquirer'` error means the install
  is incomplete; rerun `pip install -e .`.
- Never add bare `# skylos: ignore[...]`, `# noqa`, or `# type: ignore`
  suppressions without a concrete safety invariant; never suppress `SKY-Q301`,
  `SKY-Q306`, `SKY-C304`, or `SKY-Q502` on new code instead of decomposing it.
- Do not add narration comments (`# Phase N`, commented-out code, restating the
  next line) or comments that excuse weakened tests or "temporary" loopholes.

## Real-World Blind Validation Only

Never tune Skylos for one repository, one benchmark or one score, and never use
synthetic tests or self-authored toy benchmarks to claim accuracy improvements
or thorough validation. This applies to every rule, language and agent,
including subagents.

- Fix the cause, stated as a fact about the language, framework or tool. If the
  fix needs a repository, project, author, file or symbol name, or a word list
  taken from a studied repository, it is not a fix.
- Do not write synthetic test matrices or self-written toy suites as evidence
  that detection improved. Passing tests you authored yourself is not proof.
  Minimal fixtures in `corpus/` are permitted exclusively as non-scored CI
  regression guards, never as accuracy or blind-validation evidence.
- For blind validation, select fresh, untouched real repositories that have
  never appeared in `benchmarks/` history. Use separate fresh sessions for
  labeling, prediction and scoring. Restrict file access to each role and
  exclude inherited chat, personal memory and auto-loaded project notes.
  A worker exposed to protected material cannot work blind on that set.
  1. Give labelers only the source and rubric. Lock all labels before running
     any scanner or baseline on the set. Record each full 40-character Git
     commit ID, the verified UTC lock time and the SHA-256 of the labels.
  2. Freeze the candidate by commit ID or package tree digest. Give predictors
     only the inputs and frozen scanner configuration. Compare the candidate
     with `HEAD`, the applicable release and independent baselines such as
     Ruff `F401` on Python imports, Vulture or Go `deadcode` on symbols, and
     Bandit or Semgrep where applicable.
  3. Seal complete predictions before the scorer compares them with the locked
     labels. Record each label's prediction and every finding that changed.
     Review all additions and losses by hand. Preserve every attempt, including
     the first run and any reruns. Check for new false positives and lost
     findings. Neither is acceptable.
- A benchmark score never decides whether a fix stays. Once a repository is
  studied to design a fix, or once code changes after running on it, that
  repository is permanently a regression set and is never blind again. Validate
  generalization on fresh, untouched real repositories and report all FPs,
  misses, regressions, and zero-delta results honestly.

## Use

```bash
skylos .                 # dead-code scan of the current directory
skylos . -a              # all checks: security, secrets, quality, deps
skylos . -a --format json   # machine-readable output (best for automation)
skylos . --diff origin/main # only findings on changed lines (PR review)
skylos . --gate          # quality gate; non-zero exit blocks on failure
```

Run `skylos commands` for the full command list and `skylos <cmd> --help` for
details on any subcommand.

## Skill For Using Skylos

A detailed agent skill for installing, running, and interpreting Skylos lives
at:

```
.claude/skills/skylos/SKILL.md
```

It is auto-discovered by Claude Code. Consult it for output formats, JSON
result keys, filtering flags, gating/exit codes, suppression syntax, security
guardrails, CI behavior, dead-code false-positive triage, and repo workflow.

Keep Claude skill files under `.claude/skills/`. Do not put them under
`skylos/agents` or `skylos/llm`; those are Skylos runtime modules.

For security investigations and hardening, use:

```
.claude/skills/skylos-security/SKILL.md
```

Use it for scanner bypasses, LLM evidence filters, CI/cloud policy trust
boundaries, and severity classification.

## Reference docs

- `README.md` — short pitch, quick start and links only. Put details in
  `docs/` or the docs site, not the README.
- `docs/cli-output.md` — output modes and TUI keys.
- `dictionary.md` — every rule ID and product term.
- `CONTRIBUTING.md` / `QUALITY.md` — repo workflow and quality-gate expectations.
- Full docs: https://docs.skylos.dev
