<div align="center">
    <img src="assets/DOG_1.png" alt="Skylos" width="160">
    <h1>Skylos</h1>
    <p><strong>Checks what your coding agent did before you merge.</strong></p>

[![PyPI version](https://img.shields.io/pypi/v/skylos)](https://pypi.org/project/skylos/)
![PyPI - Python Version](https://img.shields.io/pypi/pyversions/skylos)
![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)
[![codecov](https://codecov.io/gh/duriantaco/skylos/branch/main/graph/badge.svg)](https://codecov.io/gh/duriantaco/skylos)
![VS Code Marketplace](https://img.shields.io/visual-studio-marketplace/v/oha.skylos-vscode-extension)
[![MCP Toplist](https://mcptoplist.com/badge/io.github.duriantaco%2Fskylos.svg)](https://mcptoplist.com/server/io.github.duriantaco%2Fskylos)

[Command Groups](#command-groups) · [Quick Start](#quick-start) · [Skylos Cloud](#skylos-cloud) · [Docs & Guides](./docs/README.md) · [Website](https://skylos.dev) · [VS Code](./editors/vscode/README.md) · [Discord](https://discord.gg/Ftn9t9tErf)

**English** | [Deutsch](./docs/i18n/README.de.md) | [简体中文](./docs/i18n/README.zh-CN.md)

</div>

## What is Skylos?

Skylos is a free, open-source (Apache-2.0) checker for projects where coding agents such as Claude Code, Codex and Cursor write some of the code. It does three jobs:

- **Is the agent really done?** `skylos done` runs your tests itself and fails the branch if tests were deleted or skipped, or if code was written only to pass them.
- **Dead code.** `skylos .` finds functions, classes, imports and variables that nothing uses. It knows most of what frameworks such as Django, FastAPI, Flask and pytest call on their own.
- **Security.** `skylos . -a` also looks for injection bugs, hard-coded secrets, vulnerable dependencies and packages that don't exist.

It runs on your machine, inside your agent's loop and as a pull request check. You don't need an account, an API key or an LLM.

## Quick start

```bash
pip install skylos
skylos . -a          # run every check; your code stays on your machine
```

---

## Command groups

Skylos has commands for local scanning, coding-agent guardrails, CI gates, release checks, and Skylos Cloud. Everything is split into **8 groups** so you always know where to look:

| # | Group | What it is used for | Key commands | Guide |
|---:|---|---|---|---|
| **1** | [**Start Here & Daily Workflow**](#1-start-here--daily-workflow) | Set up a repository once and open one local page for your codebase map, changes, and check runs every day. | `skylos setup`, `skylos open`, `skylos doctor`, `skylos commands`, `skylos tour` | [Tutorial](./docs/workflow.md) |
| **2** | [**Code Scanning, Cleanup & Reports**](#2-code-scanning-cleanup--reports) | Scan code locally for dead code, security flaws, secrets, vulnerable packages, quality issues, import cycles, and tech debt. | `skylos .`, `skylos . -a`, `skylos lint`, `skylos debt`, `skylos report`, `skylos explain`, `skylos graph`, `skylos secrets-history`, `skylos sbom`, `skylos clean`, `skylos cleanup`, `skylos review`, `skylos suite` | [All commands](./docs/commands.md#2-code-scanning-cleanup--reports) |
| **3** | [**Coding Agent Guardrails**](#3-coding-agent-guardrails) | Check Claude Code, Codex, and Cursor while they work, block fake package installs and secret reads, and verify when they say "done". | `skylos agent install-hooks`, `skylos done`, `skylos verify`, `skylos stack`, `skylos hook`, `skylos agent harden`, `skylos agent recap`, `skylos mcp`, `skylos contract`, `skylos provenance` | [Agent hooks](./docs/agent-hooks.md) · [Done gate](./docs/done-gate.md) |
| **4** | [**AI Review & AI App Safety**](#4-ai-review--ai-app-safety) | Run optional LLM audits and dead-code reviews, or check guardrails and runtime behavior of AI/LLM apps you build. | `skylos discover`, `skylos defend`, `skylos agent init`, `skylos agent test`, `skylos agent scan`, `skylos agent verify`, `skylos agent audit`, `skylos agent remediate`, `skylos key` | [AI review](./docs/ai-review.md) · [AI app safety](./docs/agent-verification.md) |
| **5** | [**CI/CD & Pull Request Gates**](#5-cicd--pull-request-gates) | Block failing PRs, post inline review comments, require human approval on risky edits, and check Postgres migrations in CI. | `skylos cicd init`, `skylos cicd gate`, `skylos cicd review`, `skylos cicd annotate`, `skylos cicd risk-review`, `skylos cicd postgres-check` | [First gated PR](./docs/first-gated-pr.md) · [CI platforms](./docs/ci-platforms.md) |
| **6** | [**Release, Containers & External Scanners**](#6-release-containers--external-scanners) | Check built GPU artifacts, scan pinned container images, verify signed Cloud verdicts before deploy, and compare other scanners. | `skylos preflight`, `skylos image scan`, `skylos verify-verdict`, `skylos ingest`, `skylos compare` | [Release commands](./docs/commands.md#6-release-containers--external-scanners) |
| **7** | [**Config, Baselines & Utilities**](#7-config-baselines--utilities) | Set up config files, freeze existing debt in a baseline, whitelist symbols, manage rules and cache, or migrate from Sonar. | `skylos init`, `skylos baseline`, `skylos whitelist`, `skylos rules`, `skylos cache`, `skylos badge`, `skylos sonar import`, `skylos feedback` | [All commands](./docs/commands.md#7-config-baselines--utilities) |
| **8** | [**Skylos Cloud (Optional)**](#skylos-cloud) | View scans in a team web dashboard, enforce shared PR gates and policies, track decisions, and generate compliance reports. | `skylos cloud`, `skylos login`, `skylos whoami`, `skylos project`, `skylos sync`, `skylos upload --retry`, `skylos credits` | [Cloud guide](./docs/skylos-cloud.md) |

> Need the full command-by-command breakdown? See **[All Commands by Group](./docs/commands.md)** or run `skylos commands`.

---

## See it work

A 20-line Flask app scanned with every check (`skylos . -a --format concise`):

```text
app.py:15  SKY-D211  Possible SQL injection: tainted or string-built query.
app.py:5  SKY-L012  Import from local module 'billing' requests 'issue_refund', but that name is not defined or re-exported there.
app.py:8  SKY-S101  Potential stripe secret detected
requirements.txt:1  SKY-SCA-GHSA-68rp-wp8r-4726  flask@3.1.2: Flask session does not add `Vary: Cookie` header when accessed in some ways
billing.py:1  SKY-U001  unused function: charge_card
```

Every finding names the file, line, and rule ID. Security findings include source-to-sink trace paths; `--format json` outputs the full evidence.

---

## 1. Start Here & Daily Workflow

Use two commands for day-to-day work with or without coding agents:

```bash
skylos setup    # once per repo: connects agent hooks/MCP, tests, PR check, and code map
skylos open     # every day: opens one local page with your code diagram, change map, and check runs
```

Check your installation and active config anytime with `skylos doctor`, or run `skylos tour` for a quick walkthrough. See the [Setup-to-PR Tutorial](./docs/workflow.md).

---

## 2. Code Scanning, Cleanup & Reports

No account or LLM required. Everything runs locally:

```bash
skylos .                         # dead code (fast, default)
skylos . -a                      # every check: security, secrets, dependencies, quality, AI-code mistakes
skylos . -a --diff origin/main   # only findings on changed lines
skylos . --coverage-report coverage.xml --min-new-coverage 80 --diff origin/main --gate
skylos . --duplication --max-new-duplication 3 --diff origin/main --gate
skylos . --gate                  # fail the build when local gate limits are exceeded
skylos . --format pretty         # grouped report with code snippets (also: concise, json, sarif)
skylos . --tui                   # keyboard-driven terminal triage
skylos lint                      # local import cycles and configured architecture layers
skylos debt .                    # technical-debt score and hotspot ranking
skylos report .                  # write a shareable one-page HTML or Markdown report
skylos secrets-history .         # scan local Git commit history for leaked credentials
skylos sbom .                    # export CycloneDX 1.6 or SPDX 2.3 SBOM offline
skylos clean . --dry-run         # preview Python dead-code removal (--apply writes edits)
skylos cleanup . --top 5         # prioritized fix queue for you or a coding agent
```

Step through saved security traces with `skylos explain REPORT.json --interactive`, explore call graphs with `skylos graph`, or record local triage decisions with `skylos review`. Have custom decorators, plugin folders, or repo-specific conventions? See [Configuration & Repo Conventions](./docs/configuration.md) or run `skylos whitelist --suggest`. See [CLI Output Modes](./docs/cli-output.md) and [All Commands — Group 2](./docs/commands.md#2-code-scanning-cleanup--reports).

### What Skylos catches

| Category | Examples |
|---|---|
| AI-code mistakes | Imports of missing functions, invented package APIs, fake/typosquatted packages, impossible versions, unfinished stubs, removed controls |
| Security flaws | SQL injection, XSS, SSRF, path traversal, command injection, unsafe deserialization, ReDoS |
| Secrets | API keys, tokens, private credentials, high-entropy strings, leaked secrets in git history |
| Dependencies | Known CVEs, static reachability (Python, JS/TS, Go, Rust), malicious packages, license policy, offline SBOM |
| Quality | Complexity, deep nesting, duplicate branches, long functions, inconsistent returns, import cycles |
| Test coverage | Overall and refactor-aware new-code line coverage from LCOV, Cobertura, JaCoCo, Go `coverprofile`, and OpenCover ([guide](./docs/test-coverage.md)) |
| Code duplication | Multi-language copy-paste detection with overall and refactor-aware new-code limits ([guide](./docs/code-duplication.md)) |
| Dead code | Unused functions, classes, imports, files, and dependencies (framework-aware: FastAPI, Django, Flask, Next.js, React, Laravel, ...) |
| CI/CD & deployment | Risky GitHub Actions and GitLab CI, Dockerfiles, Docker Compose, systemd, Kubernetes |
| LLM apps | Unsafe tool use, prompt-injection exposure, missing output validation |

Every rule: [Rules Reference](https://docs.skylos.dev/rules-reference) and [Rule Dictionary](./dictionary.md).

---

## 3. Coding Agent Guardrails

Use the [Skylos plugin](./plugins/skylos/README.md) with Claude Code, Codex
or Antigravity to scan a project, review a diff or run the Done check.
Installing the plugin leaves automatic hooks off.

Stop coding agents from breaking things **while they work** and **before they claim "done"**:

### Real-time agent hooks

```bash
skylos agent install-hooks            # Claude Code
skylos agent install-hooks --codex    # Codex
skylos agent install-hooks --cursor   # Cursor
```

- **After each edit:** checks changed lines for security bugs, secrets, and AI-code mistakes.
- **Before a file read:** blocks reading files containing hard-coded secrets.
- **Before a package install** (`pip`, `uv`, `npm`, `pnpm`, `bun`, `go`, ...): blocks fake or typosquatted packages.
- **Before a git command:** blocks `--no-verify` and git-hook bypasses.
- **At stop:** blocks "done" while issues introduced by the agent are still open.

Review what hooks caught with `skylos agent recap`, harden agent permissions with `skylos agent harden`, or expose Skylos tools via `skylos mcp`. See [Agent Hooks](./docs/agent-hooks.md).

### Verify the agent is really done

```bash
skylos done --base main
```

`skylos done` compares your branch against `main`, runs your test suite itself, writes a receipt to `.skylos/receipts/`, and blocks:

- deleted or skipped tests, and tests left with no asserts
- loosened test configs or CI steps
- code that special-cases tests to fake a pass
- code left without callers (advisory)

To run this check alone on every pull request, use the [Skylos Done action](https://github.com/duriantaco/skylos-done).

Settings are read from `main` so a branch cannot weaken its own check. pytest runs automatically; other runners need one line in `pyproject.toml` or `skylos.toml`:

```toml
[tool.skylos.done]
test_command = "npm test"
```

Also in this group: `skylos verify` (static AI-code checks, no LLM), `skylos done replay` (prove a test catches a regression), `skylos stack` (verify stacked PRs), and `skylos contract` (project hallucination contracts). See [Done Gate](./docs/done-gate.md) and [All Commands — Group 3](./docs/commands.md#3-coding-agent-guardrails).

---

## 4. AI Review & AI App Safety

### Check the AI/LLM apps you build (no LLM needed)

```bash
skylos discover .                            # list LLM calls, agent tools, and prompt sites
skylos defend .                              # score guardrails (OWASP LLM & Agentic Top 10)
skylos defend . --fail-on critical           # CI gate
skylos defend . --format md -o evidence.md   # shareable evidence report
skylos agent init && skylos agent test       # runtime behavior contract testing for your agent
```

### Optional LLM-assisted code review (`pip install "skylos[llm]"`)

```bash
skylos key add                 # store your model provider key locally
skylos . -a --ai-review        # AI double-check of unused code and Python security findings
skylos agent scan .            # hybrid static + LLM scan
skylos agent verify .          # LLM (or --dead-code-review jev) review of dead-code candidates
skylos agent security-deep .   # staged deep security audit
skylos agent remediate .       # scan and propose/apply fixes
```

See [Agent Verification](./docs/agent-verification.md), [Agent Behavior Testing](./docs/agent-behavior-testing.md), [AI Review](./docs/ai-review.md), and [Dead-Code Review](./docs/dead-code-review.md).

---

<a id="cicd"></a>

## 5. CI/CD & Pull Request Gates

Block failing pull requests with no account or token needed:

```bash
git checkout -b add-skylos-gate
skylos cicd init --no-upload
git add .github/workflows/skylos.yml
git commit -m "Add Skylos pull request gate"
git push -u origin add-skylos-gate
```

`skylos cicd init` supports GitHub Actions, GitLab CI, Jenkins, Bitbucket Pipelines, Azure Pipelines, and CircleCI ([all CI platforms](./docs/ci-platforms.md)).

- **Default gate:** Always fails on critical security issues, hard-coded secrets, and critical AI-code mistakes; other findings fail above your `[tool.skylos.gate]` limits (read from the base branch so PRs cannot loosen their own gate).
- **Human sign-off on risky PRs:** Add `--risk-review` (`skylos cicd risk-review`) to require a human approval whenever a PR deletes tests, removes auth checks, changes dependencies, touches migrations, or weakens CI ([Risk Review](./docs/risk-review.md)).
- **Other CI commands:** `skylos cicd gate`, `skylos cicd review` (inline PR comments), `skylos cicd annotate`, and `skylos cicd postgres-check`.

Walkthrough: [Your First Gated PR](./docs/first-gated-pr.md).

---

## 6. Release, Containers & External Scanners

Run final checks before shipping artifacts or compare Skylos against existing tools:

```bash
skylos preflight                                           # check a built GPU artifact against .skylos/gpu-targets.yml
skylos image scan IMAGE@sha256:<digest> --platform linux/amd64   # scan a pinned container image with Trivy
skylos verify-verdict bundle.json --require-passed         # verify a signed Skylos Cloud deploy verdict
skylos ingest trivy --input trivy.json                     # import external Trivy or Claude Security reports
skylos compare . --against existing.sarif                  # compare Skylos side-by-side with another scanner
```

See [Verify a Signed Verdict](./docs/verify-verdict.md), [Container Image Reports](./docs/container-image-reports.md), and [Scanner Comparison](./docs/scanner-comparison.md).

---

## 7. Config, Baselines & Utilities

`skylos init` creates a starter config in `pyproject.toml`. Projects without one can use `skylos.toml`:

```toml
# skylos.toml (use [tool.skylos.*] in pyproject.toml)
exclude = ["generated", "dist"]

[dead_code]
# Entrypoints are reachability roots: helpers they call stay live too.
entrypoint_paths = ["plugins/**/*.py"]

[[dead_code.entrypoints]]
decorators = ["my_app.task"]
reason = "registered by internal task runner"

[overrides."tools/cli/**"]
ignore = ["SKY-D212"]
reason = "local developer CLI intentionally runs user-selected tools"

[gate]
max_high = 5
max_quality = 10
max_ai_defects = 10

[done]
test_command = "npm test"
```

### Handling repo-specific false positives (without tons of inline ignores)

| Situation | Recommended fix |
|---|---|
| A worker or external tool loads a symbol that looks unused | Confirm the launch target. Run `skylos whitelist --suggest .` and add the [exact entrypoint](./docs/configuration.md#celery-workers-and-schedulers) to the project config. A single Celery app can get a suggestion. |
| Burst of findings from one folder, decorator, or class | Run `skylos whitelist --suggest` (or `-a`) to generate 1 config rule |
| Custom decorators, base classes, or plugin/demo modules | Declare `dead_code.entrypoints`, `entrypoint_paths`, `entrypoint_modules`, or `non_library_dirs` |
| One folder exempt from a specific rule (e.g. a local CLI) | Add `[tool.skylos.overrides."path/**"]` with `ignore` / `whitelist` and `reason` |
| Legacy findings on an existing codebase | Run `skylos baseline .` then scan with `--baseline` (or `--diff origin/main`) |
| 1–3 one-off symbols or lines | `skylos whitelist <name> --reason "..."` or `# skylos: ignore[SKY-D211] why it is safe` |

Full guide with copy-paste examples: **[Configuration & Repo Conventions](./docs/configuration.md)**.

- **Other utilities:** `skylos whitelist --show|--suggest`, `skylos rules`, `skylos cache stats|clear`, `skylos badge`, `skylos sonar import` (exclusions, coverage paths, `--quality-gate`, `--issues`), and `skylos feedback`.

---

<a id="skylos-cloud"></a>

## 8. Skylos Cloud (Optional)

[Skylos Cloud](https://skylos.dev) is the optional paid web platform for teams (includes a 14-day Workspace trial with no card and a Free tier). It keeps scan history across branches, enforces shared PR gates and policies, tracks team decisions, and generates compliance evidence.

### Set up in 5 steps (no token to copy)

| Step | Run or do | What happens |
|---:|---|---|
| 1 | `skylos cloud` | Opens `skylos.dev` in your browser to sign in and link a project, then scans locally and uploads findings (not your full repo). |
| 2 | Click the printed `Open:` link | Opens your scan, gate verdict, and issue details at [skylos.dev/dashboard](https://skylos.dev/dashboard). |
| 3 | `skylos cicd init` | Writes `.github/workflows/skylos.yml` and prints the git commands and GitHub App link. |
| 4 | Install the GitHub App & merge the PR | Enables verified CI uploads on every PR and push with no secret token to copy. |
| 5 | `skylos setup` | Marks the Skylos check as required on your default branch so failing PRs cannot merge. |

> Laptop uploads (`skylos cloud`) are saved as **report only** and never block merges; only verified CI scans block PRs and update the official project verdict.

### Skylos Cloud components and how to use them

| Component | What it is for | How to use it |
|---|---|---|
| **Home & Projects** | One overview of every repository's gate status, branches, and scan history. | Sign in at [skylos.dev](https://skylos.dev), add repos or run `skylos cloud`, then open any project tab (**Overview**, **Issues**, **Pull requests**, **Scans**). |
| **Pull Requests & Quality Gate** | Block failing PRs automatically and see exactly what caused a failure, including uncovered lines and duplicate blocks. | Connect CI with `skylos cicd init`. On paid plans, Admins/Owners can approve a logged **Merge anyway** override when needed. |
| **Issues & "Not Fixing"** | Track open issues across branches, assign owners, and manage approved exceptions with expiry dates. | Open any issue to inspect its trace and copy a **Fix brief**, or click **Not fixing this** to record a reason and expiry date. |
| **Supply Chain** | Monitor vulnerable dependencies, reachability, license rules, and install risks across repos. | Upload scans via CI or `skylos cloud` and review flagged packages under **Supply chain**. |
| **AI Oversight** (`Coding agents`, `AI app safety`, `Deep scans`) | Review coding-agent check runs, track LLM app guardrails, and run on-demand AI deep security scans. | Upload `skylos done` / `skylos defend` runs from CI or launch a Deep scan from the dashboard (uses credits). |
| **Policy & Governance** | Set workspace-wide or per-project blocking rules, new-issue limits, coverage and duplication limits, custom rules, and fix-by deadlines. | Configure under **Policy** (Admins/Owners), import existing Sonar quality gates, and pull rules into your repo with `skylos sync pull`. |
| **Fixes & Cleanup** | Turn findings into ready-to-paste agent fix briefs, automatic fix PRs, or weekly cleanup PRs. | Copy a **Fix brief** from an issue, or enable automatic fix / weekly cleanup PRs in project settings. |
| **Audit Evidence & Compliance Reports** | Keep an audit log of gate runs, overrides, and policy changes, and export compliance packets (e.g. SOC 2). | View logs in **Audit evidence**, generate packets in **Compliance reports** (uses credits), or verify signed verdicts with `skylos verify-verdict`. |
| **Settings, Integrations & Billing** | Manage team roles (Viewer/Member/Admin/Owner), SSO/2FA, tokens, alerts, plans, and credits. | Connect GitHub, Slack, Discord, Jira, or webhooks under **Settings**; manage plans and credits under **Billing** (or check balance with `skylos credits`). |

**Cloud CLI commands:** `skylos cloud`, `skylos login`, `skylos whoami`, `skylos project`, `skylos sync`, `skylos upload --retry`, `skylos credits`.

Full walkthrough: **[Skylos Cloud User Guide](./docs/skylos-cloud.md)**.

---

## Language Support

| Language | Dead code | Security | Quality |
|---|:---:|:---:|:---:|
| Python | Yes | Yes | Yes |
| TypeScript / JavaScript | Yes | Yes | Yes |
| Java | Yes | Yes | Yes |
| Go | Yes | Partial | Partial |
| PHP | Yes | Yes | No |
| Rust | Experimental | Partial | Partial |
| Ruby | Partial | Partial | No |
| Dart | Yes | Partial | No |
| C# | Partial | Partial | Partial |
| C++ | Partial | Partial | No |
| Kotlin | Partial | Partial | No |
| Swift | Partial | Partial | No |
| Shell | No | Partial | No |
| PostgreSQL | Unused CTE chains and unreachable CASE arms | Routine search paths, grants, login roles | Query filters, counts, index migrations, foreign keys |

- Python has the deepest coverage.
- Go uses the bundled `skylos-go` engine (included in Linux, macOS 12+, and Windows wheels; elsewhere `skylos doctor` prints the build command).
- PostgreSQL `.sql` checks need `pip install "skylos[postgres]"` and `--quality --danger` (see [PostgreSQL guide](./docs/handbook/intro/03-languages.md#checking-postgresql-scripts) and [benchmark](./benchmarks/postgresql/README.md)).
- Dart needs `pip install "skylos[dart]"`.
- Rust dead-code checks are experimental (`skylos . --confidence 40`); Rust security checks (`--danger`) trace SQL, shell, path, HTML, SSRF, TLS, secrets, and crypto flows (see [Rust coverage benchmark](./benchmarks/security/rust_coverage/README.md)).

Full matrix and per-language limits: [Language Support](https://docs.skylos.dev/language-support).

---

## Integrations

| Integration | What it does |
|---|---|
| [GitHub Action](./action.yml) | Pull-request gate and optional container-image gate |
| [GitLab, Bitbucket, Azure, Jenkins, CircleCI](./docs/ci-platforms.md) | Pull-request gate for other CI platforms |
| [Agent hooks](./docs/agent-hooks.md) | Real-time checks for Claude Code, Codex, and Cursor |
| [MCP server](https://docs.skylos.dev/mcp-server) | Exposes Skylos scans as tools for AI assistants |
| [VS Code extension](./editors/vscode/README.md) | Inline findings in your editor |
| [Skylos Cloud](./docs/skylos-cloud.md) | Optional team dashboard, shared gates, policies, and compliance reports |

---

## Install options

```bash
pip install skylos              # core checks
pip install "skylos[llm]"       # optional LLM review commands
pip install "skylos[all]"       # every optional extra
```

Or run via Docker:

```bash
docker run --rm -v "$PWD":/work -w /work ghcr.io/duriantaco/skylos:latest . -a
```

More extras (`verdict`, `dart`, `postgres`) and source installs: [Installation](https://docs.skylos.dev/installation).

---

## What leaves your machine

- **Nothing goes to Skylos Cloud** unless you run `skylos cloud` or pass `--upload`. A saved login never uploads automatically, and there are no analytics.
- **Dependency checks** query OSV.dev and public package registries with package names and versions only — never source code.
- **Optional LLM commands** send code only to the model provider you configure.

Full list of network calls and how to turn them off: [Privacy and network](./docs/privacy-and-network.md).

---

## Results

21 Skylos-assisted dead-code cleanup PRs have been merged into 19 open-source repositories, including [Black](https://github.com/psf/black/pull/5041), [NetworkX](https://github.com/networkx/networkx/pull/8572), [Optuna](https://github.com/optuna/optuna/pull/6547), [mitmproxy](https://github.com/mitmproxy/mitmproxy/pull/8136), and [pypdf](https://github.com/py-pdf/pypdf/pull/3685). See [Real-World Results](./REAL_WORLD_RESULTS.md) and [BENCHMARK.md](./BENCHMARK.md).

---

<a id="common-questions"></a>

## FAQ

**Does Skylos replace Semgrep, CodeQL, Bandit, or Vulture?**
No — it runs alongside them, adding coding-agent guardrails, framework-aware dead code, and one unified gate across security, secrets, dependencies, and quality.

**Does it need an LLM or account?**
No. All core checks run locally with no model and no account. LLM review (`skylos[llm]`) and Skylos Cloud are optional.

**Is it free?**
The CLI is free and open source (Apache-2.0). Skylos Cloud has a free tier and paid plans; see [pricing](https://skylos.dev/pricing).

**Can I scan only what my branch changed?**
Yes: `skylos . -a --diff origin/main`. Removed security controls (like a deleted auth decorator) are still caught.

**What about dynamically called code?**
Use inline ignores, a baseline, or `--trace` to record what runs. See [smart tracing](https://docs.skylos.dev/smart-tracing) and the full [FAQ](https://docs.skylos.dev/faq).

---

## Documentation

Browse every guide grouped by topic in **[Docs & Guides](./docs/README.md)**, or jump straight to:

- **[All Commands by Group](./docs/commands.md)** — every command in all 8 groups
- **[Setup-to-PR Tutorial](./docs/workflow.md)** — `skylos setup` and `skylos open` in practice
- **[Skylos Cloud Guide](./docs/skylos-cloud.md)** — every Cloud component and how to use it
- **[Agent Hooks](./docs/agent-hooks.md)** & **[Done Gate](./docs/done-gate.md)** — coding-agent guardrails
- **[First Gated PR](./docs/first-gated-pr.md)** & **[CI Platforms](./docs/ci-platforms.md)** — pull-request gates
- **[Test Coverage](./docs/test-coverage.md)** & **[Code Duplication](./docs/code-duplication.md)** — refactor-aware coverage and copy-paste gates
- **[CLI Output Modes](./docs/cli-output.md)** — formats, TUI, and exit codes
- **[Rule Dictionary](./dictionary.md)** & **[Rules Reference](https://docs.skylos.dev/rules-reference)** — all `SKY-*` rules
- **[Privacy & Network](./docs/privacy-and-network.md)** — what leaves your machine

---

## Contributing

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- Report bugs with `skylos feedback` (no account needed) or open a GitHub issue.
- Report security issues through [SECURITY.md](./SECURITY.md).
- Analyzer changes are regression-tested with [liveness_primer](https://github.com/mcdigman/liveness_primer) ([guide](./docs/liveness-primer.md)).
- Roadmap & community: [ROADMAP.md](./ROADMAP.md) · [Discord](https://discord.gg/Ftn9t9tErf).

## License

Apache License 2.0. See [LICENSE](./LICENSE).

<!-- mcp-name: io.github.duriantaco/skylos -->
