# From setup to the pull request comment

Two commands cover the daily flow: `skylos setup` once per repository, and
`skylos open` whenever you want to see the code and what changed. The pull
request check that setup writes runs the rest.

## `skylos setup`

Run it once at the top of a Git repository. It is safe to run again; it
only changes what is missing or out of date.

1. **Agent instructions.** Writes a Skylos block between
   `<!-- skylos:start -->` and `<!-- skylos:end -->` in `CLAUDE.md` and
   `AGENTS.md`. It tells the coding agent to look up the code map before a
   change, run `skylos done` when it finishes, and list the "Read first"
   items of `skylos done map` in its final message. The rest of each file is
   left alone.
2. **MCP.** Adds Skylos to `.mcp.json` for Claude Code, and runs
   `codex mcp add skylos` when Codex is installed (`--no-codex` skips it,
   and the Codex hooks too).
3. **Agent hooks.** Installs the Skylos hooks in `.claude/settings.json` and
   `.codex/hooks.json`: they check each edit, block reads and commands that
   would show a secret, check installs, and when the agent stops either run
   `skylos done` (once a committed `[tool.skylos.done]` table exists) or
   recheck the edited files.
4. **Tests.** Adds `[tool.skylos.done]` (to `pyproject.toml`, or to an
   existing `skylos.toml`) when it finds pytest, Vitest or Jest, so
   `skylos done` runs them; commit it for the hooks and CI to use it. An
   existing table is left alone.
5. **The pull request check.** Runs `skylos cicd init` for the CI it finds
   (`--ci` picks one, `--no-ci` skips it; `--yes` replaces an existing
   workflow). Cloud upload jobs are added only when this machine is
   connected to Skylos Cloud (a login, `SKYLOS_TOKEN` or a linked project).
6. **Required checks.** On a later run, once the workflow is merged on
   GitHub and `gh` is installed and logged in with admin rights, it creates
   a ruleset named "Skylos" that requires its checks.
7. **Code map.** Builds `.skylos/graph/`.

Steps that are waiting on something (a merge, a login, tests to find) are
shown as pending. Setup exits 1 only when a step failed, and still runs the
others.

## The pull request check

On GitHub, `.github/workflows/skylos.yml` has these jobs:

- **Skylos Quality Gate** scans the changed lines with security, quality,
  AI-code, secret and dependency checks (including `--review-upgrades`),
  applies the gate, and adds annotations.
- **Skylos Done**, when setup found tests, runs `skylos done` against the
  base branch, which runs your tests and checks the change, and writes the
  change map to the job summary.
- **Skylos PR summary** posts one summary comment, edited on every push,
  and up to 25 inline review comments.
- **Skylos Cloud** upload jobs, when the machine was connected to Skylos
  Cloud.

`skylos cicd init --risk-review` adds a risk-review job, which `setup`
does not.

## Protect the answers your tests use

A passing Done receipt records which checks ran and what they found.
If a change updates both a balance calculation and the expected balance
in `data/ledger.json`, the same test can still pass. A business rule
that no test covers, such as how to reverse a payment, needs its own
acceptance test.

To flag changes to test data, add the paths to the trusted base's
`pyproject.toml`. SKY-A114 checks files outside `tests/` too.

```toml
[tool.skylos.done]
extra_protected_paths = ["tests/fixtures/", "data/ledger.json", "golden/"]
```

Leave `protected_paths` unset to inherit current and future hook protections.
An explicit list replaces the defaults. Done adds the extras and then reads
`protected_paths_file`, if set, from the same base commit. All entries share
`max_protected_paths`, which defaults to 10,000. Set it to 1,010,000 for a
million manifest paths plus up to 10,000 inline entries. Invalid or truncated
lists block by default. Upgrade CI first. Skylos 5.14.0 and earlier ignore
`extra_protected_paths`, `max_protected_paths` and `protected_paths_file`.

**To run the original tests with the original answers**, use a separate
CI job alongside Done. Commit a list such as `ci/base-test-paths.txt`
on the trusted base. Include the test directory, helpers, settings and
all data the tests read as expected answers.

```text
tests/
pytest.ini
data/ledger.json
golden/
```

List one tracked path per line, without comments or blank lines. In a
fresh checkout of the proposed code, restore the list and its contents
from the merge base before installing the project and running pytest.
List a whole directory when tests scan it so new files stay out of the
replay. Leave production data you want to test off the list.

## The comment

The first line shows the gate verdict and the results of Done and risk
review when enabled. The comment includes the change size, the count of
issues on changed lines and any test counts recorded by Done.

- **Blocking** explains which checks failed and how to fix them.
- **Read first** points to up to three changes the map prioritized.
- **Not checked by tests** lists changed lines flagged by Done. Files
  outside the change map's language support stay in the full map.
- **Needs a person** lists risks that need human approval.

Expand maintenance suggestions to see examples on changed lines. Expand
**Details** for finding counts and supporting evidence. Empty sections
are omitted. The report button opens the workflow run.

## `skylos open`

`skylos open` builds the code map and opens a page served only to this
computer (127.0.0.1, with a random token). It compares your work with the
branch pull requests merge into (`origin/HEAD`, else `origin/main`,
`origin/master`, `main` or `master`; `--base` to change it; with none, only
uncommitted changes) and has tabs for the code's areas, what changed in
plain English, and the last 30 `skylos done` runs. Its "Check this change" button
runs `skylos done` again. It rebuilds as files change.
