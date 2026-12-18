# Skylos Release Workflow

This document defines how Skylos releases are prepared, created, and published.

## Scope

- Automated semantic versioning with Release Please
- GitHub release creation
- PyPI package build and publish
- MCP Registry updates after PyPI publication
- Required repo guardrails and ownership responsibilities

## Who Is Involved

- **Contributors**
  - Open PRs with semantic PR titles.
  - Ensure tests and docs are updated.
- **Maintainers/Reviewers**
  - Review and merge contributor PRs.
  - Review and merge Release Please PRs.
  - Maintain branch protection and required checks.
- **GitHub Actions (automation)**
  - Generates release PRs.
  - Creates tags/releases after required checks pass on the current `main` commit.
  - Publishes packages to PyPI from release tags.
  - Publishes the tagged `server.json` to the MCP Registry once PyPI has the package.

## Required Guardrails and Prerequisites

These must be enabled for predictable releases:

1. **Branch protection on `main`**
   - Require pull request before merge.
   - Require status checks to pass.
   - Include PR title validation and core CI checks.
   - Change merge strategy to squash merges for clean release semantics/changelogs.
   - Keep the publish workflow's required release checks in sync with branch
     protection. Release Please waits for these checks, and `publish.yml`
     blocks PyPI/GHCR publish unless `test`,
     `analyzer-speed`, `corpus`, `quality-benchmark`, `scan`, and
     `dependency-audit` have passed for the release commit.

2. **PR title policy enabled**
   - Workflow: `.github/workflows/pr-title.yml`
   - Required format: `<type>(<scope>): <message>`
   - Allowed semantic types:
     - `feat`
     - `fix`
     - `docs`
     - `refactor`
     - `test`
     - `chore`
     - `perf`
     - `style`
     - `ci`
     - `infra`
     - `revert`

3. **Release Please configured**
   - Workflow: `.github/workflows/release-please.yml`
   - Config: `tools/release/release-please-config.json`
   - Manifest: `tools/release/.release-please-manifest.json`

4. **Publishing identities**
   - Configure PyPI Trusted Publishing for `duriantaco/skylos` and the `pypi`
     environment. The top-level workflow is `release-please.yml` for automated
     releases and `publish.yml` for manual releases.
   - The MCP publisher uses GitHub OIDC for `io.github.duriantaco/skylos`.
     Keep `<!-- mcp-name: io.github.duriantaco/skylos -->` in the PyPI
     description. No MCP token is needed.
   - Both publishers need `id-token: write` on their jobs.

5. **GitHub Actions permissions**
   - `contents: write`
   - `issues: write`
   - `pull-requests: write`

6. **Preferred release token**
   - Repo secret preferred: `RELEASE_PLEASE_TOKEN`
   - Fallback: `GITHUB_TOKEN`
   - For repos with required PR checks, a dedicated token/App is preferred so release PR checks can report normally.

## Release Baseline (Bootstrap)

Skylos originally bootstrapped Release Please at version 4.2.1 using
`bootstrap-sha: a498b27b6902b34e469acfddac1068635aae8122`. The manifest
now tracks the latest released version.

This prevents retroactive release generation for older history and starts automation from the established baseline.

`CHANGELOG.md` is preserved and continued from this baseline. Release Please appends new versions after the current changelog state instead of regenerating the changelog from scratch.

## End-to-End Release Flow

1. Contributors merge PRs to `main` with semantic titles.
2. A push to `main` starts the six required CI workflows. Each completion
   triggers `release-please.yml`. Release Please waits for all six checks to
   pass and confirms the commit is still the tip of `main`.
3. Release Please updates or opens a release PR.
4. Maintainer reviews and merges the Release Please PR. CI runs on that merge
   commit, then Release Please creates the GitHub tag/release (`vX.Y.Z`).
5. `release-please.yml` calls `.github/workflows/publish.yml` with the tag.
6. `publish.yml` checks out the generated tag, verifies its provenance,
   version, and required checks, builds wheels and an sdist, validates them
   with `twine check`, and uploads the build artifacts.
7. `release-please.yml` publishes the artifacts to PyPI. For a manual run
   of **Build and publish** from `main`, `publish.yml` handles this step.
8. After PyPI succeeds, the same workflow calls `publish-mcp.yml`. It reads
   `server.json` from the tag, checks the server and package versions against
   the tag, verifies the PyPI version and ownership marker, and publishes
   the listing to the MCP Registry.

## Version Bump Rules

- `feat` -> **minor** bump
- `fix` -> **patch** bump
- Breaking change notes (`BREAKING CHANGE` footer) -> **major** bump
- Other allowed types usually do not trigger a version bump unless accompanied by breaking metadata.

## Manual Validation (Optional)

Before merging a release PR, maintainers can validate packaging locally:

```bash
python -m pip install --upgrade pip
python -m pip install "build>=1.2.2" "twine>=6.1.0"
python -m build --sdist --wheel --outdir dist
python -m twine check dist/*
```

## Recovery Playbook

If automated publish fails:

1. Check the failed job. If `Verify required release checks` reports a pending
   check, wait for that check to complete successfully before rerunning.
2. If the build or PyPI upload failed, fix the cause and rerun the failed job.
   If the release tag exists but the build never ran, run **Build and publish**
   from `main` with the release tag as the `ref` input.
3. If PyPI succeeded and only the MCP update failed, open **Actions** →
   **Publish to MCP Registry** → **Run workflow**. Select `main`, enter the
   existing tag (for example, `v5.12.3`) as `release_tag`, and click **Run workflow**.
   This retries only the registry update. An identical active listing is
   skipped. Investigate any conflicting listing before trying again.
4. Compare [PyPI](https://pypi.org/project/skylos/) with the
   [latest MCP listing](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.duriantaco%2Fskylos/versions/latest).
   Check that `server.version` and `server.packages[0].version` match the
   released PyPI version and the official registry status is `active`.
