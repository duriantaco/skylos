# Skylos Docs

This repository keeps lightweight local docs for features that need examples close to the code. The public docs site remains at <https://docs.skylos.dev>.

| Topic | Page |
|:---|:---|
| Official real-project regression testing and PR comparison reports | [liveness_primer](./liveness-primer.md) |
| Installed-wheel smoke tests and generated dead-code comparisons | [Contributor guide](../CONTRIBUTING.md#release-smoke-tests-and-differential-fuzzing) |
| Generated codebase navigator for contributors | [Skylos Repo Map](./repo-map/index.html) |
| CLI output modes, pretty reports, and TUI controls | [CLI Output Modes](./cli-output.md) |
| Required dependency coverage and Actions input failures | [Required Scan Coverage](./required-scan-coverage.md) |
| Newly unused definitions outside changed lines | [PR Impact Reporting](./pr-impact.md) |
| Safe policy pulls and previewing sync changes | [Cloud Sync](./cloud-sync.md) |
| Every network request the CLI can make, what it sends, and how to turn it off | [What Leaves Your Machine](./privacy-and-network.md) |
| Optional Jev and LLM dead-code review modes, API keys, and safety limits | [Dead-code Review](./dead-code-review.md) |
| Local import cycles and architecture layers | [Linting with Skylos](./python-linting.md) |
| Deterministic AI-code verification coverage and language support | [AI Code Verification](./ai-code-verification.md) |
| Local contracts for verifying AI-written code | [AI Hallucination Contracts](./ai-hallucination-contracts.md) |
| Replay a pytest test against a fix and an earlier implementation | [Regression Replay and Test Grading](./regression-replay-prototype.md) |
| Pre-deployment agent verification, evidence reports, and attestation | [Agent Verification](./agent-verification.md) |
| Runtime agent behavior contracts and deterministic scenario testing | [Agent Behavior Testing](./agent-behavior-testing.md) |
| Verifying Skylos Cloud signed check verdicts in a deploy gate | [Verify a Signed Verdict](./verify-verdict.md) |
| Rule ID prefixes and product terminology | [Rule Dictionary](../dictionary.md) |

When GitHub Pages is enabled with the repository's `Repo map pages` workflow,
the public navigator URL is <https://duriantaco.github.io/skylos/repo-map/>.
