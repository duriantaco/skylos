# Protect fixture files

[Done gate](../done-gate.md) / [Settings](settings.md)

If a test reads the expected balance from `data/ledger.json`, changing
that file can make a wrong result pass. You can **flag edits** with Done
and [replay the original tests and data](#replay-base-tests-with-frozen-fixtures)
in CI.

[Skylos 5.14.0](#skylos-5140) · [`extra_protected_paths`](#add-paths-without-replacing-defaults)

## Skylos 5.14.0

Add this to `pyproject.toml` on the trusted base branch. **`protected_paths`
replaces the defaults.** Keep the first six entries and replace the last
three with your own paths. In a standalone `skylos.toml`, use `[done]`.

```toml
[tool.skylos.done]
protected_paths = [
  ".skylos/", ".claude/settings.json", ".claude/settings.local.json",
  ".codex/hooks.json", ".codex/config.toml", ".cursor/hooks.json",
  "tests/fixtures/", "data/ledger.json", "golden/",
]
```

Use repository-relative filenames, directory prefixes ending in `/` or globs.
Skylos 5.14.0 only applies the first 100 entries. It ignores
`extra_protected_paths`, `max_protected_paths` and `protected_paths_file`.
If several config files exist, [check which settings apply](settings.md#which-settings-apply).

## Add paths without replacing defaults

**Upgrade CI first.** Keep the [5.14.0 settings](#skylos-5140) until
every runner supports the options you use.

```toml
[tool.skylos.done]
extra_protected_paths = ["tests/fixtures/", "data/ledger.json", "golden/"]
```

Leave `protected_paths` unset to inherit current and future defaults.
Setting it, even to `[]`, replaces them. Done reads the defaults or
replacement list first, then `extra_protected_paths`, then the manifest.
It keeps the first occurrence of each normalized path.

`max_protected_paths` limits the **combined** list, including defaults.
It defaults to 10,000 and accepts 1 to 1,010,000. The two inline lists
can include up to 1,000 globs in total.

## Protect a large list of files

Commit a UTF-8 manifest on the trusted base branch. For a million paths,
allow room for the defaults and any extra inline rules too.

```toml
[tool.skylos.done]
protected_paths_file = "ci/protected-paths.txt"
max_protected_paths = 1_010_000
```

For example, `ci/protected-paths.txt` could contain these three lines.

```text
data/ledger.json
golden/
app/[id]/page.tsx
```

Use one repository-relative path per line, with LF or CRLF endings.
A trailing `/` protects a directory. Empty lines are ignored. Spaces
and square brackets are literal. Use forward slashes and keep globs
in the inline lists. Manifest entries containing `*`, `?`, backslashes,
control characters or `..` segments are invalid. Done normalizes `./`
and repeated separators before matching Git paths.

Done reads the manifest from a regular file of up to 128 MiB in the
same commit as the settings. Changes to the manifest itself trigger
`SKY-A114`. Keep it outside Skylos's generated files. The [session
snapshot limits](agent-hooks.md#why-is-the-baseline-incomplete) still
apply to edits.

If a limit is exceeded or Done cannot read or evaluate the requested
protections, `gate_tampering` reports `incomplete`. A protected edit
still reports `fail`. Both block by default. The [JSON receipt](receipts.md)
records which protections were omitted and why. An incomplete policy
has a different digest from a complete policy with the same effective list.

## What SKY-A114 checks

With the default policy, a matching edit blocks the change. Done leaves
the files in place. Review intentional updates to expected answers against
the requirements.

The same check covers edits to `[tool.skylos]` in `pyproject.toml`,
`skylos.toml` and `.skylos.toml` files, and CI workflows that run Skylos.

- An untracked `.skylos/link.json` from `skylos login` is ignored.
- Outside CI, untracked `.skylos/config.yaml` and `.skylos/suppressions.json`
  are ignored while they match the last `skylos sync pull` in this checkout.
  Local edits, staged changes and commits count.
- Generated files under `.skylos/graph/` are excluded. Skylos scans the
  shared `.skylos/graph/notes.json` for secrets. The default `.skylos/`
  entry leaves those notes unprotected. List the file explicitly to
  flag edits with `protected_paths` or `extra_protected_paths`.

## Replay base tests with frozen fixtures

Run this separate job alongside [Done in CI](ci.md) to test the proposed code
against the original tests, inputs and expected answers. Done's
[base rerun](base-failures.md) investigates failures on the original code.
[`skylos done replay`](../regression-replay-prototype.md) checks one test
against selected source changes.

### 1. List the files on the base branch

Commit `ci/base-test-paths.txt` on the trusted base. Include tests, helpers,
settings and data **even outside `tests/`**. List one literal repository-relative
path per line. Use only paths tracked at the merge base. No blank lines,
comments or globs.

```text
tests/
conftest.py
pytest.ini
data/ledger.json
golden/
```

Remove paths your project doesn't have. List a whole directory if tests
discover files by scanning it. Leave out production data you want to test
at the PR revision. To flag edits to the manifest itself, add
`ci/base-test-paths.txt` to the protected list for your version.

### 2. Restore the files before installing

Run this Bash step from a fresh PR head checkout with full history in a
trusted, unprivileged, disposable GitHub Actions job. Adjust the target
branch, install command and pytest config to match your project. Installing
from the original checkout can load PR fixtures even after you change
directories.

```bash
set -euo pipefail
head=$(git rev-parse HEAD)
base=$(git merge-base origin/main "$head")
manifest="$RUNNER_TEMP/base-test-paths.txt"
git show "$base:ci/base-test-paths.txt" > "$manifest"
git worktree add --detach "$RUNNER_TEMP/replay" "$head"
cd "$RUNNER_TEMP/replay"
git --literal-pathspecs restore --source="$base" --staged --worktree \
  --pathspec-from-file="$manifest"
unset PYTHONPATH
python -m venv "$RUNNER_TEMP/replay-venv"
py="$RUNNER_TEMP/replay-venv/bin/python"
"$py" -m pip install -e . pytest
"$py" -m pytest -q -c pytest.ini tests/
```

Git reads the manifest and files from the merge base. In the replay
worktree it restores deleted files and drops tracked files the PR added
inside listed directories. Unlisted files still come from the PR.

- Match `-c pytest.ini` to the restored config so a new `pytest.toml` can't
  take precedence. If the suite needs no `conftest.py` above `tests/`, add
  `--confcutdir=tests` to exclude a new root `conftest.py`.
- Keep [SKY-A112](pytest.md#pytest-settings) enabled to catch changes to
  test selection and reporting. Pin external data separately.
- Save the result alongside the [Done receipt](receipts.md). Run independent
  acceptance tests for any business rules the original suite doesn't cover.
