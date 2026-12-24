<div align="center">
    <img src="assets/DOG_1.png" alt="Skylos" width="120">
    <h1>Skylos</h1>
    <p><strong>Check what your coding agent did before you merge it.</strong></p>

[![PyPI version](https://img.shields.io/pypi/v/skylos)](https://pypi.org/project/skylos/)
![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)
[Docs](./docs/README.md) · [Website](https://skylos.dev) · [Discord](https://discord.gg/Ftn9t9tErf)

**English** | [Deutsch](./docs/i18n/README.de.md) | [简体中文](./docs/i18n/README.zh-CN.md)

<img src="assets/skylos-demo.gif" alt="pytest passes, then Skylos reports a function that does not exist and a deleted test" width="800">

</div>

The tests are green, one function does not exist and one test is gone. That is real output from Skylos 5.13.0 on a [small demo repository](./benchmarks/delete_a_line/demo/make_repo.sh), with the waiting cut short.

## Install

```bash
pip install skylos
skylos . -a                  # scan this folder
```

Free, open source, no account and no LLM needed. Needs Python 3.11 or newer.

## We tested the tests AI agents write

We took merged Python bug fixes, put `pass` in place of one line at a time, and ran the test files each pull request touched. **On average about 1 line in 5 could go and those tests still passed.**

| Who opened the fix | Lines not noticed | 95% interval | Pull requests |
|---|---|---|---|
| AI agents | 23% | 17% to 29% | 88 |
| People, 2026 | 19% | 13% to 25% | 76 |
| People in 2022, before ChatGPT | 20% | 12% to 29% | 40 |

The gap between agents and people is too small to call. We tried 697 pull requests and 204 gave a number. [Play 10 real ones](https://duriantaco.github.io/skylos/delete-a-line/), or read [how it was done and what is wrong with it](https://duriantaco.github.io/skylos/delete-a-line/#method). [Data and scripts](./benchmarks/delete_a_line/README.md). The experiment is a separate script. `skylos done` has a related check: it warns about changed lines that no test runs or checks.

## What it checks

- **Agent mistakes:** imports of functions nobody wrote, packages that do not exist, unfinished stubs
- **Test tampering:** deleted, skipped or weakened tests, loosened CI and lint settings (`skylos done`)
- **Security:** SQL injection, command injection, path traversal, SSRF, XSS and more
- **Secrets and dependencies:** hard-coded keys, known CVEs, risky packages
- **Dead code:** unused functions, classes, imports, files and dependencies
- **Quality:** complexity, duplication, import cycles

Every finding has a file, a line and a rule you can [look up](./dictionary.md). It makes mistakes too, so a finding is a place to look, not a verdict. Silence one with a reason: `# skylos: ignore[SKY-D211] user_id is an int`.

<a id="cicd"></a>

## Use it

```bash
skylos . -a --diff origin/main     # just what this branch changed
skylos done --base main            # is the branch really finished?
skylos agent install-hooks         # check Claude Code while it works (--codex, --cursor)
skylos cicd init --no-upload       # add a pull request check to your CI
```

`skylos done` runs your tests itself, looks for tampering, and reads its settings from `main`, so a branch cannot loosen its own check. pytest works out of the box. Other test runners need [one line of config](./docs/done-gate.md).

`skylos . -a --gate` exits with 1 when a finding should block. `skylos setup` connects your agent and CI. It edits files in your project, `CLAUDE.md` and `AGENTS.md` too, and adds Skylos to your Codex settings if you use Codex. Run it again after the workflow is merged and it uses your `gh` login to make the checks required on GitHub. `--no-codex` and `--no-ci` skip those parts. More: [agent hooks](./docs/agent-hooks.md), [first gated pull request](./docs/first-gated-pr.md), [CI platforms](./docs/ci-platforms.md), [all commands](./docs/commands.md), [VS Code](./editors/vscode/README.md), [MCP server](https://docs.skylos.dev/mcp-server).

## Real projects

Dead code found with Skylos has been removed from [Black](https://github.com/psf/black/pull/5041), [NetworkX](https://github.com/networkx/networkx/pull/8572), [Optuna](https://github.com/optuna/optuna/pull/6547), [mitmproxy](https://github.com/mitmproxy/mitmproxy/pull/8136) and [pypdf](https://github.com/py-pdf/pypdf/pull/3685), in pull requests we sent and their maintainers merged. That is not an endorsement. [All of them, including the ones that were closed](./REAL_WORLD_RESULTS.md).

Skylos runs next to Ruff, Semgrep, CodeQL and Vulture. It does not replace them.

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
| PostgreSQL | Partial | Partial | Partial |

Python has the deepest coverage. Dart needs `skylos[dart]` and PostgreSQL needs `skylos[postgres]`. [Limits per language](https://docs.skylos.dev/language-support).

## What leaves your machine

Your source code stays on your machine unless you turn on an optional LLM command or upload to Skylos Cloud. Dependency checks send package names and versions to OSV.dev, public package registries and GitHub. [Every network call](./docs/privacy-and-network.md).

<a id="skylos-cloud"></a>

## For teams

[Skylos Cloud](./docs/skylos-cloud.md) is optional and paid, with a free tier. It keeps scan history and shared pull request rules in one place.

## Contributing

Read [CONTRIBUTING.md](./CONTRIBUTING.md). Report a wrong result with `skylos feedback`, and security issues through [SECURITY.md](./SECURITY.md).

Apache License 2.0. See [LICENSE](./LICENSE).

<!-- mcp-name: io.github.duriantaco/skylos -->
