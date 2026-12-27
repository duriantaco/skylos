<div align="center">
    <img src="assets/DOG_1.png" alt="Skylos" width="120">
    <h1>Skylos</h1>
    <p><strong>Your repo has a graveyard. Dig it up.</strong></p>

[![PyPI version](https://img.shields.io/pypi/v/skylos)](https://pypi.org/project/skylos/)
![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)
[Docs](./docs/README.md) · [Website](https://skylos.dev) · [Discord](https://discord.gg/Ftn9t9tErf)

**English** | [Deutsch](./docs/i18n/README.de.md) | [简体中文](./docs/i18n/README.zh-CN.md)

<a href="https://duriantaco.github.io/skylos/graveyard/"><img src="assets/graveyard.gif" alt="Three tombstones for dead code in Locust. One class was last used in 2011 and stayed 15 years." width="800"></a>

</div>

```bash
uv run --no-config https://duriantaco.github.io/skylos/graveyard/graveyard.py
```

Run it inside any Git repository. Skylos finds the functions and classes that nothing uses, and your Git history says when each one died. It only reads your code, and nothing is uploaded. It needs [uv](https://docs.astral.sh/uv/). [Not your repository?](./benchmarks/graveyard/README.md#a-repository-you-do-not-trust)

**Locust last used that error class in 2011. It was still in the code 15 years later.** The GIF is real output on Locust before our clean up, with the waiting cut short. See [all 52 stones from 18 projects](https://duriantaco.github.io/skylos/graveyard/), all from clean ups that maintainers merged. That is not an endorsement, and [two others went badly](https://duriantaco.github.io/skylos/graveyard/#wrong).

It gets some wrong. In our last test on popular Python projects it had not seen, [46 of the 48 stones Claude read held up](./benchmarks/graveyard/README.md#how-often-it-is-right). Code outside the repository may still call them.

## Install

```bash
pip install skylos
skylos .                     # dead code in this folder
skylos . -a                  # security, secrets, dependencies and quality too
```

Free, open source, no account, no LLM. Needs Python 3.11 or newer.

## It checks your coding agent too

<img src="assets/skylos-demo.gif" alt="pytest passes, then Skylos reports a function that does not exist and a deleted test" width="800">

The tests are green, one function does not exist and one test is gone. Real output from Skylos 5.13.0 on a [demo repository](./benchmarks/delete_a_line/demo/make_repo.sh).

We also took 204 merged Python bug fixes and put `pass` in place of one line at a time. On average about 1 line in 5 could go and the tests in that pull request still passed, for agents and for people. The gap between them is too small to call. [Play 10 real ones](https://duriantaco.github.io/skylos/delete-a-line/), or see [the numbers and what is wrong with them](https://duriantaco.github.io/skylos/delete-a-line/#method).

## What it checks

- **Agent mistakes:** imports of functions nobody wrote, packages that do not exist, unfinished stubs
- **Test tampering:** deleted or skipped tests, tests left with no asserts, loosened test and CI settings (`skylos done`)
- **Security:** SQL injection, command injection, path traversal, SSRF, XSS and more
- **Secrets and dependencies:** hard-coded keys, known CVEs, risky packages
- **Dead code:** unused functions, classes, imports, files and dependencies
- **Quality:** complexity, duplication, import cycles

Every finding has a file, a line and a rule you can [look up](./dictionary.md). It makes mistakes, so a finding is a place to look, not a verdict. Silence one with a reason: `# skylos: ignore[SKY-D211] user_id is an int`.

<a id="cicd"></a>

## Use it

```bash
skylos . -a --diff origin/main     # just what this branch changed
skylos done --base main            # is the branch really finished?
skylos agent install-hooks         # check Claude Code while it works (--codex, --cursor)
skylos cicd init --no-upload       # add a pull request check to your CI
```

`skylos done` runs your tests itself, looks for tampering, and reads its settings from `main`, so a branch cannot loosen its own check. pytest works as is. Others need [one line of config](./docs/done-gate.md).

`skylos . -a --gate` exits with 1 when a finding should block. `skylos setup` connects your agent and CI. It edits files in your project, `CLAUDE.md` and `AGENTS.md` too, and adds Skylos to your Codex settings if you use Codex. Run it again after the workflow is merged and it uses your `gh` login to make the checks required on GitHub. `--no-codex` and `--no-ci` skip those parts. More: [agent hooks](./docs/agent-hooks.md), [first gated pull request](./docs/first-gated-pr.md), [CI platforms](./docs/ci-platforms.md), [configuration](./docs/configuration.md), [all commands](./docs/commands.md), [VS Code](./editors/vscode/README.md), [MCP server](https://docs.skylos.dev/mcp-server).

## Real projects

[Every clean up we sent](./REAL_WORLD_RESULTS.md), closed ones too. Skylos runs next to Ruff, Semgrep, CodeQL and Vulture, not instead.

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
