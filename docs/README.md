# Skylos Docs & Guides

Everything in Skylos is organized into **8 groups** so you can jump straight to the commands and guides you need. The public documentation site is also available at <https://docs.skylos.dev>.

## The 8 groups at a glance

| # | Group | What it is for | Full command list |
|---:|---|---|---|
| 1 | [Start Here & Daily Workflow](#1-start-here--daily-workflow) | Set up a repo once, inspect your install, and view your codebase and check runs every day. | [Commands →](./commands.md#1-start-here--daily-workflow) |
| 2 | [Code Scanning, Cleanup & Reports](#2-code-scanning-cleanup--reports) | Scan code locally for dead code, security flaws, secrets, vulnerable packages, quality, cycles, and debt. | [Commands →](./commands.md#2-code-scanning-cleanup--reports) |
| 3 | [Coding Agent Guardrails](#3-coding-agent-guardrails) | Watch coding agents while they edit code, block bad installs/secret reads, and verify when they say "done". | [Install hooks](./hooks/install.md) · [Commands →](./commands.md#3-coding-agent-guardrails) |
| 4 | [AI Review & AI App Safety](#4-ai-review--ai-app-safety) | Run optional LLM audits and dead-code review, or check guardrails and behavior of AI/LLM apps you build. | [Commands →](./commands.md#4-ai-review--ai-app-safety) |
| 5 | [CI/CD & Pull Request Gates](#5-cicd--pull-request-gates) | Gate pull requests, post inline comments, and require human sign-off on risky edits in any CI. | [Commands →](./commands.md#5-cicd--pull-request-gates) |
| 6 | [Release, Containers & External Scanners](#6-release-containers--external-scanners) | Check built GPU artifacts, scan pinned container images, verify signed verdicts, and compare scanners. | [Commands →](./commands.md#6-release-containers--external-scanners) |
| 7 | [Config, Rules, Privacy & Benchmarks](#7-config-rules-privacy--benchmarks) | Rule IDs, privacy/network controls, baselines, and real-project regression benchmarks. | [Commands →](./commands.md#7-config-baselines--utilities) |
| 8 | [Skylos Cloud (Optional)](#8-skylos-cloud-optional) | Team web dashboard, shared PR gates, policies, triage, fixes, and compliance reports. | [Cloud Guide →](./skylos-cloud.md) |

---

## 1. Start Here & Daily Workflow

| Guide | What it covers |
|---|---|
| [All Commands by Group](./commands.md) | Complete grouped guide to every Skylos CLI command and when to use each one |
| [Setup-to-PR Tutorial](./workflow.md) | End-to-end walkthrough from `skylos setup` and `skylos open` to a checked pull request |
| [Code Map & Graph](./graph.md) | Mapping functions, classes, call relationships, and plain-English descriptions |
| [Change Map](./change-map.md) | How Skylos sorts branch changes into `Read first`, `Read`, `Skim`, and `Skip` |
| [Skylos Repo Map](https://duriantaco.github.io/skylos/repo-map/) | Browse the source tree, symbols and contributor guides. |

GitHub Pages builds the repo map from `main`. To preview your branch, run
`python scripts/build_repo_map.py` from the repository root and open
`docs/repo-map/index.html`. Git ignores the generated page. Run
`python scripts/build_repo_map.py --check` to check whether your local copy is current.

## 2. Code Scanning, Cleanup & Reports

| Guide | What it covers |
|---|---|
| [CLI Output Modes](./cli-output.md) | Output formats (`pretty`, `concise`, `json`, `sarif`), interactive TUI controls, and exit codes |
| [Security Traces](./security-traces.md) | Following source-to-sink security paths and stepping through findings with `skylos explain` |
| [Secret Scanning](./secret-scanning.md) | Detecting hard-coded credentials and scanning git history (`skylos secrets-history`) |
| [Dependency Scanning](./dependency-scanning.md) | Checking vulnerable packages, reachability, malicious packages, and exporting SBOMs (`skylos sbom`) |
| [License Compliance](./license-compliance.md) | Checking dependency licenses and SBOM license lookup |
| [Linting with Skylos](./python-linting.md) | Checking local import cycles and architecture layers (`skylos lint`) |
| [Test Coverage](./test-coverage.md) | Checking overall and refactor-aware new-code test coverage from LCOV, Cobertura, JaCoCo, Go, and OpenCover (`--coverage-report`) |
| [Code Duplication](./code-duplication.md) | Detecting copy-pasted code across languages with overall and refactor-aware new-code limits (`--duplication`) |
| [Cleanup Queue](./cleanup.md) | Turning findings into a prioritized fix queue (`skylos cleanup`) and removing dead code (`skylos clean`) |
| [Type Checking](./type-checking.md) | Running your project's installed type checker alongside Skylos (`--type-check`) |
| [Profiling](./profiling.md) | Timing slow scanner phases and functions (`--profile`) |
| [Dead-Code Language Plan](./dead-code-language-plan.md) | Language coverage and roadmap for dead-code analysis |
| [Robot Framework](./robot-framework.md) | Support details for Robot Framework projects |

## 3. Coding Agent Guardrails

| Guide | What it covers |
|---|---|
| [Agent Hooks](./agent-hooks.md) | Real-time hooks for Claude Code, Codex, and Cursor (`skylos agent install-hooks`) |
| [Done gate](./done-gate.md) | [Set up tests](./done/settings.md) · [Protect fixtures](./done/fixtures.md) · [Look up a rule](./done-gate.md#checks) · [Read a receipt](./done/receipts.md) |
| [Done Gate Benchmark](./done-gate-benchmark.md) | Measured detection rates and known limits of `skylos done` |
| [AI Code Verification](./ai-code-verification.md) | Deterministic AI-code mistake checks with no LLM (`skylos verify`) |
| [AI Hallucination Contracts](./ai-hallucination-contracts.md) | Project-level contracts for validating AI-written code (`skylos contract`) |
| [Agent Standards](./agent-standards.md) | Installing and checking coding standards as native agent skills |
| [Agent Config & Publish Rules](./agent-config-and-publish-rules.md) | Rules that guard agent config files and package publish jobs |
| [Stack Verification](./stack-verification.md) | Pinning and verifying stacked Git branches in CI (`skylos stack`) |
| [Behavior Preservation](./behavior-preservation.md) | Checking whether refactored code kept its original behavior |
| [Regression Replay](./regression-replay-prototype.md) | Replaying a pytest case against earlier code to prove it catches a bug (`skylos done replay`) |

## 4. AI Review & AI App Safety

| Guide | What it covers |
|---|---|
| [AI Review](./ai-review.md) | Optional LLM-assisted code review (`--ai-review`, `skylos agent scan`, `skylos agent audit`) |
| [Dead-Code Review (LLM & Jev)](./dead-code-review.md) | Optional LLM and Jev dead-code verification (`skylos agent verify`), API keys, and limits |
| [Agent Verification (`discover` & `defend`)](./agent-verification.md) | Checking guardrails on LLM calls and tools inside apps you build, with OWASP coverage |
| [Agent Behavior Testing](./agent-behavior-testing.md) | Runtime behavior contracts and deterministic scenario tests for AI agents (`skylos agent test`) |
| [Evals](./evals.md) | Measuring and evaluating AI-assisted review workflows |

## 5. CI/CD & Pull Request Gates

| Guide | What it covers |
|---|---|
| [Your First Gated PR](./first-gated-pr.md) | Step-by-step walkthrough for adding and enforcing your first Skylos PR check |
| [Done in GitHub Actions](./done/ci.md) | Check each PR or [replay the base tests with frozen fixtures](./done/fixtures.md#replay-base-tests-with-frozen-fixtures) |
| [CI Platforms](./ci-platforms.md) | Setup for GitHub Actions, GitLab CI, Jenkins, Bitbucket Pipelines, Azure Pipelines, and CircleCI |
| [Risk Review](./risk-review.md) | Requiring human approval when a PR deletes tests, removes auth, or weakens CI (`skylos cicd risk-review`) |
| [PR Impact Reporting](./pr-impact.md) | Highlighting newly unused definitions caused by a PR outside the changed lines |
| [Required Scan Coverage](./required-scan-coverage.md) | Requiring dependency/scanner coverage and catching incomplete CI inputs |
| [GitLab Code Quality](./gitlab-code-quality.md) | Exporting findings in GitLab Code Quality format |
| [GitLab Managed Uploads](./gitlab-managed-uploads.md) | Uploading verified GitLab CI scans to Skylos Cloud |
| [Bitbucket & Azure Pipelines](./bitbucket-azure-pipelines.md) | Pipeline configuration templates for Bitbucket and Azure DevOps |
| [CI Agent Review](./ci-agent-review.md) | Running Cloud-approved PR reviews in CI (`skylos cicd agent-review`) |

## 6. Release, Containers & External Scanners

| Guide | What it covers |
|---|---|
| [Verify a Signed Verdict](./verify-verdict.md) | Verifying a signed Skylos Cloud check verdict in your deploy gate (`skylos verify-verdict`) |
| [Container Image Reports](./container-image-reports.md) | Scanning pinned images with Trivy and ingesting JSON reports (`skylos image scan`, `skylos ingest`) |
| [Scanner Comparison](./scanner-comparison.md) | Measuring Skylos alongside an existing scanner (`skylos compare`) |

## 7. Config, Rules, Privacy & Benchmarks

| Guide | What it covers |
|---|---|
| [Configuration & Repo Conventions](./configuration.md) | Handling custom hooks, plugin folders, per-path rule overrides, baselines, and `skylos whitelist --suggest` without spamming inline ignores |
| [Rule Dictionary](../dictionary.md) | Rule ID prefixes (`SKY-*`) and product terminology |
| [VulnHunter Rules](./vulnhunter-rules.md) | Security rule reference and detection patterns |
| [Privacy & Network](./privacy-and-network.md) | Every network request the CLI can make, what it sends, and how to turn it off |
| [Liveness Primer](./liveness-primer.md) | Real-project regression testing and PR comparison reports |
| [Benchmarking Agent Code](./benchmark-agent-code.md) | Evaluating AI-code defect checks on benchmark suites |
| [Rule & Cloud Handbook Sources](./handbook/README.md) | How the printable rule and Cloud handbook PDF is built |

## 8. Skylos Cloud (Optional)

| Guide | What it covers |
|---|---|
| [Skylos Cloud Guide](./skylos-cloud.md) | What every Skylos Cloud component is for, 5-step setup, how to use each area, and Cloud CLI commands |
| [Cloud Sync](./cloud-sync.md) | Safely pulling project policies from Skylos Cloud into your repository (`skylos sync`) |
