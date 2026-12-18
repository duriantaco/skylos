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

## Every Fix Must Be Generic

Never tune Skylos for one repository, one benchmark or one score. This applies
to every rule, language and agent, including subagents.

- Fix the cause, stated as a fact about the language, framework or tool. If the
  fix needs a repository, project, author, file or symbol name, or a word list
  taken from a studied repository, it is not a fix.
- Write tests with your own made-up code: one case that must be reported, and a
  close twin that must not.
- Before keeping a fix, compare old and new output on real projects it was not
  made from and read every finding that changed. Finding more counts only when
  the new findings are right: no new false positive, no finding lost.
- Passing tests are not proof, because the author of a fix writes them. Let
  someone else try to break a dead-code fix with small programs that really run.
  Code that ran but is reported is a false positive: close the cause for every
  program, or drop the fix.
- A benchmark score never decides whether a fix stays. A repository someone
  studied is never blind again.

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
