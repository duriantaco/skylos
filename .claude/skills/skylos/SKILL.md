---
name: skylos
description: >-
  Run, interpret, or modify Skylos safely. Use when the user asks to scan code
  with Skylos, explain SKY-* findings, triage dead-code false positives, audit
  security/secrets/SCA/LLM behavior, update Skylos rules/docs/CI, benchmark
  analyzer behavior, or change this repository safely.
metadata:
  # Repo-maintainer skill: hidden from `npx skills add duriantaco/skylos`
  # (set INSTALL_INTERNAL_SKILLS=1 to install it anyway).
  internal: true
---

# Skylos

Use this skill to work with Skylos without rediscovering the CLI, output shape,
test surface, and security guardrails.

## Choose The Reference

- Running Skylos, choosing output formats, parsing JSON, filtering, gates, and
  install troubleshooting: read `references/cli.md`.
- Changing Skylos code, adding rules, updating docs, selecting focused tests,
  or preserving repo hygiene: read `references/repo-workflow.md`.
- Basic security scan usage, secrets, and SCA: read `references/security.md`.
  For scanner bypasses, LLM evidence filters, cloud/CI policy, or severity
  classification, use `/skylos-security`.
- Dead-code false positives, framework liveness, runtime tracing, Vulture
  comparisons, and benchmark work: read `references/dead-code.md`.
- Pre-deployment agent verification (`skylos discover` / `skylos defend`),
  evidence reports, attestation digests, and OWASP LLM/Agentic coverage: see
  the defend entry in `references/cli.md` and `docs/agent-verification.md`.
- GitHub Actions and other CI platforms, SARIF, repo map Pages, CI gates, docs
  deploy, and generated workflows: read `references/ci.md`.

Read only the reference needed for the current task.

## Defaults

- Prefer `skylos . -a --format json` for agent-readable scans.
- Use `skylos . --diff origin/main --format json` for PR-focused review.
- Use `skylos done map --base origin/main --format json` to see what a change
  touches (callers, removed checks) and its `review` buckets before reading
  its diff: read `read_first` and `read`, skim `skim`, and trust `skip` only as
  proven same logic.
- Use `skylos graph impact NAME --format json` before changing a function's
  signature or behaviour, and `skylos graph changes --format json` after, to
  see which changed functions kept the same logic.
- A person's flow is two commands: `skylos setup` once per repository (agent
  instructions, MCP config, PR check, code map) and `skylos open` every day
  (diagram, changes, Pipeline, Check this change). Tutorial: `docs/workflow.md`.
- Parse JSON arrays with `.get(key, [])`; empty arrays may be omitted.
- Use focused tests before full suites.
- Keep changes narrow and preserve unrelated user edits.

## Safety Rules

- Every fix must be generic. Never tune for one repository, benchmark or score:
  no repository, project or symbol names in a fix. Test with made-up code, both
  what must be reported and a close twin that must not, then compare old and new
  on real projects the fix was not made from. No new false positive, no finding
  lost.
- Treat target repositories as untrusted input.
- Do not run trace, coverage, tests, dependency install scripts, package scripts,
  or generated fix commands on untrusted code unless the user explicitly asked
  for execution.
- Do not open or close PRs, issues, or GitHub comments unless the user
  explicitly asks for that action.
- Do not use `git add .`; stage exact paths.
- Do not place Claude skill files under `skylos/agents` or `skylos/llm`; those
  are Skylos runtime modules.

## Invocation

Invoke explicitly with `/skylos`, or rely on automatic selection when the task
mentions Skylos scans, `SKY-*` findings, static analysis, security hardening,
dead-code false positives, benchmarks, or this repo's analyzer internals.
