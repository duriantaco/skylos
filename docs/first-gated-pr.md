# Your First Skylos-Gated Pull Request

This takes about 8 minutes. At the end, every pull request in your repository
gets two GitHub checks and one Skylos comment, and a pull request that fails
the checks cannot merge:

| Check | What it does |
|:---|:---|
| **Skylos Quality Gate** | Scans the lines the pull request changes for security issues, secrets, quality problems, AI-code mistakes and vulnerable dependencies. Fails on any critical security issue, secret or critical AI-code mistake (such as an import of a package that does not exist), and when other findings pass their limits. |
| **Skylos Done** | Runs your tests and checks that the change is finished: no deleted or skipped tests, no edits to Skylos settings, no added secrets. Added when Skylos can find your tests. |

A third job, **Skylos PR summary**, runs after those checks, whatever their
result, and posts the one Skylos comment on the pull request: the verdicts,
what blocks and how to fix it, what to read first, which changed lines no test
checks and what needs a person, with the full tables under **Details**. It
also posts the inline comments. It is not a required check.

No API key or repository secret is needed for any of them.

`skylos setup` does steps 2 and 5 for you: it writes the workflow, and once
that workflow is merged into your default branch, running it again creates the
ruleset from step 5 (it needs `gh` logged in). The steps below are the manual
path and explain what each piece does.

## Before you start

- A GitHub repository where you can push branches. Step 5 needs admin access.
- Python 3.11 or newer, `git`, and the [GitHub CLI](https://cli.github.com)
  (`gh auth status` should show you logged in). The commands below use `gh`,
  but the GitHub website works too.
- Required checks need a public repository, or a private one on GitHub Pro,
  Team or Enterprise.

## 1. Install Skylos (1 minute)

```bash
pip install skylos
skylos --version
```

Expected: `skylos 4.46.0` or newer.

## 2. Generate the workflow (1 minute)

From your repository, on a new branch:

```bash
git checkout -b add-skylos-gate
skylos cicd init
```

`skylos setup` runs this same command, after adding `[tool.skylos.done]` when
it finds pytest, Vitest or Jest tests.

This guide is for GitHub Actions. For GitLab CI, Jenkins, Bitbucket Pipelines,
Azure Pipelines or CircleCI, see [Skylos on any CI](./ci-platforms.md). A
repository with one of those CI files and no `.github/workflows/` gets that
CI's gate; run `skylos cicd init --ci github` to follow this guide instead.

Expected, for a repository with pytest tests:

```text
Workflow written to .github/workflows/skylos.yml

Pull requests
  Skylos Quality Gate     scans the changed lines; fails when the gate fails
  Skylos Done             runs your tests (pytest project found)
                          installs: python -I -m pip install -e . pytest
                          edit that step in the workflow if your tests need more
Cloud upload: off (not signed in to Skylos Cloud). To add it: skylos cicd init --upload (signs you in in the browser)
```

If this machine is already logged in to Skylos Cloud (`skylos login`,
`SKYLOS_TOKEN` or `.skylos/link.json`), the workflow also gets the upload jobs
and the output lists them instead of the last line:

```text
Pushes to main
  Skylos Cloud upload     full scan to Skylos Cloud with GitHub OIDC; no API key secret
                          needs the Skylos GitHub App on this repository
                          (without Cloud: rerun with --no-upload)
Pull requests to main
  Skylos Cloud PR upload  scans the PR head as data with no credentials; a job that
                          never checks it out uploads it with GitHub OIDC
                          starts with PRs opened or updated after this file is merged
```

Without the upload jobs, "Skylos Quality Gate" also runs on pushes to the
default branch. There it checks only what the push changed, compared with the
commit before the push, so findings already in the repository don't turn the
branch red after you merge the setup pull request. A push with no earlier
commit to compare (the branch's first push) reports without failing.

The install steps add `skylos[dart]`, which builds the Dart parser with a C
compiler, only when the repository has Dart files.

Two choices to make here:

- **Logged in but not using Skylos Cloud for this repository?** Run
  `skylos cicd init --no-upload`. Otherwise the upload job skips its upload
  with a warning until step 7 is done; the pull request gate does not depend
  on it. With upload on, the printed **Next** steps include the link to
  install the Skylos GitHub App before you merge.
- **"Skylos Done: not added"?** Skylos found no pytest tests and no
  `test_command`. For a Vitest or Jest project, the message prints the exact
  `[tool.skylos.done]` settings to add. Continue without it, or see
  [Troubleshooting](#troubleshooting).

Check the `Install project test dependencies` step in the file. Skylos Done
runs your whole test suite with what that step installs.

If `.github/workflows/skylos.yml` already exists and is different, Skylos asks
before replacing it and keeps the old file as `skylos.yml.bak`. Without a
terminal (a script or an agent), it writes nothing unless you add `--force`.

## 3. Open the pull request (1 minute)

```bash
git add .github/workflows/skylos.yml
git commit -m "Add Skylos pull request gate"
git push -u origin add-skylos-gate
gh pr create --fill
```

Keep this pull request to the workflow file. Do not add `skylos init` or
other `[tool.skylos]` changes to it: Skylos Done fails a pull request that
changes Skylos settings.

## 4. Watch the checks (3 to 4 minutes)

```bash
gh pr checks --watch
```

Expected (the exact columns depend on your `gh` version):

```text
✓  Skylos Analysis/Skylos Quality Gate (pull_request)
✓  Skylos Analysis/Skylos Done (pull_request)
✓  Skylos Analysis/Skylos PR summary (pull_request)
```

A workflow with the Cloud upload jobs also lists them as skipped:

```text
-  Skylos Analysis/Skylos Cloud upload (pull_request)
-  Skylos Analysis/Skylos Cloud PR policy (pull_request)
-  Skylos Analysis/Skylos Cloud PR scan (pull_request)
-  Skylos Analysis/Skylos Cloud PR upload (pull_request)
```

`-` means skipped: the upload job runs only on pushes to your default branch,
and the three PR upload jobs only on `pull_request_target` runs. GitHub runs
those from the workflow on your default branch, so they start with the pull
requests opened or updated after this one is merged.
The gate checks only the lines a pull request changes, so findings already in
your code do not fail this first pull request. On the pull request you will
also see:

- one **Skylos** comment with the verdicts, size of the change and issue
  count on changed lines. When Done has test results, the comment shows
  how many passed, failed, skipped or passed on a retry. It calls out
  blockers, incomplete scans and requests for human approval. Expand
  maintenance suggestions to see up to three examples. These suggestions
  stay separate from the gate and inline comments. Later pushes update
  the same comment and show when earlier issues have been fixed.
- the gate table in the gate job's summary and the Done receipt with the full
  change map in the Done job's summary (click the check, then **Summary**, or
  follow the comment's link);
- inline comments and file annotations when a changed line has a finding. A
  finding gets one inline comment: later pushes add comments only for new
  findings, up to `--max-comments` (default 25) per pull request.

If both checks pass, the gate works. Merge the pull request:

```bash
gh pr merge --squash --delete-branch
```

## 5. Make the checks required (1 minute)

The short way: run `skylos setup` again now that the workflow is on your
default branch. It creates a branch ruleset named **Skylos** that requires
exactly the checks the merged workflow has, and leaves an existing ruleset of
that name alone. It needs `gh auth status` to succeed and admin access; when
something is missing, the **Required checks** line says what.

The manual way creates the same ruleset. Skip `"Skylos Done"` if step 2 said
it was not added.

```bash
gh api --method POST "repos/{owner}/{repo}/rulesets" --input - <<'EOF'
{
  "name": "Skylos",
  "target": "branch",
  "enforcement": "active",
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [{
    "type": "required_status_checks",
    "parameters": {
      "strict_required_status_checks_policy": false,
      "required_status_checks": [
        {"context": "Skylos Quality Gate"},
        {"context": "Skylos Done"}
      ]
    }
  }]
}
EOF
```

`gh` fills in `{owner}/{repo}` from the current repository. Expected: JSON
for the new ruleset, including `"enforcement": "active"`. In the browser, the
same setting is **Settings → Rules → Rulesets → New branch ruleset → Require
status checks to pass**.

To accept these checks only from GitHub Actions, add
`"integration_id": 15368` to each entry. Leave it out if you use Skylos Cloud:
its dashboard only counts a "Skylos Quality Gate" requirement that accepts any
source or the Skylos GitHub App.

## 6. See it block a pull request (2 minutes)

Use your default branch name if it is not `main`.

```bash
git checkout main && git pull
git checkout -b try-skylos-gate
printf 'import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n' > skylos_gate_demo.py
git add skylos_gate_demo.py
git commit -m "Try the Skylos gate"
git push -u origin try-skylos-gate
gh pr create --fill
gh pr checks --watch
```

Expected: **Skylos Quality Gate** fails with `1 critical security issue(s)`
(SKY-D212, command injection through `shell=True`), the line gets an inline
comment, and GitHub shows **Merging is blocked**. That is your first
Skylos-gated pull request. Clean up:

```bash
gh pr close --delete-branch
git checkout main
```

To see an AI-code mistake blocked, repeat the steps with this file instead:

```bash
printf 'def handle(payload, signature):\n    if not verify_signature(payload, signature):\n        raise ValueError("bad signature")\n    return payload\n' > skylos_gate_demo.py
```

Expected: **Skylos Quality Gate** fails with
`1 critical AI-code issue (SKY-L012 phantom symbol reference)`, because
`verify_signature` is never defined or imported. Critical AI-code issues fail
the gate by default. To change that, set `block_ai_defect_severities` under
`[tool.skylos.gate]`; see the [gate settings](#gate-settings).

## 7. Optional: connect Skylos Cloud (3 to 5 minutes, needs the browser)

This sends full scans of your default branch, and of pull requests to it, to
the Skylos Cloud dashboard. The checks from steps 4 to 6 do not depend on it.

1. Run `skylos login` in the repository. In the browser, sign in with GitHub
   and choose or create the project for this repository. The CLI sends the
   repository URL from `git remote`.
2. In Skylos Cloud, open the project's settings and install the **Skylos
   GitHub App** on this repository. In an organization, an owner may have to
   approve the install.
3. If your workflow has no upload jobs (step 2 printed `Cloud upload: off`),
   add them: now that this machine is logged in, `skylos setup` writes them
   (it asks before replacing the existing workflow; `skylos setup --yes`
   replaces it without asking, keeping the old file as `skylos.yml.bak`), and
   its **Skylos Cloud** row says whether the workflow uploads. By hand:
   `skylos cicd init --upload --force`. Then open and merge a pull request
   with the new `.github/workflows/skylos.yml`.
4. Push to your default branch (or merge any pull request). The **Skylos Cloud
   upload** job runs `skylos cloud` and should end with the gate for your
   default branch, for example `✓ Quality gate on main: PASSED`, and an
   `Open:` link to it.
5. Open or update a pull request to the default branch. The **Skylos Cloud PR
   upload** job uploads its scan; Skylos Cloud then lists the pull request and
   publishes its own Cloud-verified "Skylos Quality Gate" check on it (paid
   plans also get the PR comment and review brief).

For a local scan with Cloud results, run `skylos cloud` (it runs every
check and uploads; add `--gate` to exit `1` on a failed gate). It prints the
Cloud gate result for the branch, how it changed since the last run, and one
link, for example
`✓ Quality gate on main: PASSED (was FAILED on 21 Oct 14:05 UTC, abc1234)`.
With a committed `[tool.skylos.done]` table and a clean working tree it also
sends this commit's Done receipt (running `skylos done` first when there is
none) and ends with a `Sent:` line naming what reached Skylos Cloud; see
[Skylos Cloud](./skylos-cloud.md).
Follow the link to the branch's gate and results, signing in if asked. The
manual form, `skylos . -a --gate --upload`, uploads the same scan with the
full upload output. Formatted output keeps the link on stderr so
stdout remains machine-readable; JSON also includes it in `upload.url`.
`--gate` without `--upload` stays local.

Uploads from CI use GitHub OIDC, so there is no `SKYLOS_TOKEN` secret to add.
Scans uploaded with your laptop's `skylos login` key are stored as unverified
and do not publish GitHub checks.

On paid plans, installing the GitHub App can open a pull request named
**Add Skylos Quality Gate** or **Update Skylos Quality Gate**. It replaces
`.github/workflows/skylos.yml` with Skylos Cloud's own workflow, which
publishes a Cloud-verified "Skylos Quality Gate" check on pull requests and
has no Skylos Done job. Close it to keep the workflow from this guide. If you
merge it instead, remove "Skylos Done" from the ruleset or add Done back as
described in [Done gate in CI](./done-gate.md#in-ci).

## Troubleshooting

**1. Skylos Done fails or says UNFINISHED.**
Open the check. The first failing line names the problem.

- `ModuleNotFoundError` or a failing import: the
  `Install project test dependencies` step does not install what your tests
  need. Fix that step in the same pull request that adds the workflow; edits
  to a workflow that already runs Skylos are reported as SKY-A114 later.
- `No test command`: Skylos found no pytest project. Add
  `test_command` under `[tool.skylos.done]` in `pyproject.toml` and merge
  that first, because Done reads its settings from the base branch. Then run
  `skylos cicd init --done`. For Vitest or Jest, `skylos cicd init` prints the
  settings: a command that writes JUnit XML and the `junit_xml` path.
- The test run is too slow: raise `test_budget_seconds` in
  `[tool.skylos.done]`, or run `skylos cicd init --no-done` and require only
  Skylos Quality Gate.

Skylos Done is meant to fail a later pull request that edits the workflow,
`.skylos/` or `[tool.skylos]` (SKY-A114). A person should review and merge
those; add yourself to the ruleset's bypass list to do it.

**2. Skylos Cloud upload fails on the default branch.**

- `Skylos Cloud upload skipped` on the `Pull Skylos Cloud Policy` step
  (above it, `404 Client Error` for `/api/sync/whoami`), or
  `No verified GitHub App project is linked to owner/repo`: Skylos Cloud does
  not know this repository yet. Do step 7, or run
  `skylos cicd init --no-upload` and commit the result.
- `Invalid token` (or `Invalid API token`) from the sync step, or `The GitHub Actions identity
  token could not be verified` from the upload: the job lost
  `id-token: write`, or `--upload` was moved into a pull request job. Skylos
  Cloud accepts tokenless uploads only from default-branch pushes and from
  `pull_request_target` runs of `.github/workflows/skylos.yml`.
- `UNVERIFIED_GITHUB_SCAN` from `Skylos Cloud PR upload`: the workflow file is
  not `.github/workflows/skylos.yml`, the pull request does not target the
  default branch, or its head moved while the scan ran (the next push uploads
  again). `GITHUB_APP_PERMISSION_MISSING`: give the Skylos GitHub App
  Actions read access.

**3. A required check stays "Expected — Waiting for status to be reported".**

- The ruleset requires a check the workflow does not have, usually
  "Skylos Done" after step 2 said it was not added. Remove it from the
  ruleset, or add Done and push again.
- The workflow is not on the pull request's branch yet. Rebase or merge the
  default branch into it.
- Actions are disabled for the repository, or a first-time contributor's
  fork pull request is waiting for a maintainer to approve the run.
- The pull request is in a merge queue and the workflow predates the
  `merge_group` trigger. Regenerate it with `skylos cicd init` (see
  [Merge queues and monorepos](#merge-queues-and-monorepos)).
- You added a `paths:` filter to the workflow. GitHub never reports a
  check from a workflow a path filter skipped, so a pull request outside
  those paths waits forever. Remove the filter; see below.

Pull requests from forks get a read-only token, so the summary and inline
comments are skipped there: the **Skylos PR summary** job prints one line
saying it could not comment and does not fail, and the risk review cannot add
or remove its `skylos:needs-human` label (it prints one line and keeps its
verdict). The checks still run and still block.

## Merge queues and monorepos

**Merge queues.** GitHub merges a queued pull request only when its required
checks pass on the commit the queue builds, reported from a `merge_group`
event. The generated workflow has `merge_group: types: [checks_requested]`,
and each required check runs there under the same name:

- **Skylos Quality Gate** scans the merge-group commit against the queue's
  base commit (`merge_group.base_sha`), changed lines only, with policy from
  that base commit.
- **Skylos Done** runs your tests on the merge-group commit against the same
  base.
- **Skylos risk review** checks the risks in the merge group and the
  approvals of the pull requests that added them; see
  [Merge queues](./risk-review.md#merge-queues). On pull requests it also
  adds the label `skylos:needs-human` while it waits for a person and removes
  it once the check passes; merge-group runs leave the label alone.

The PR summary comment, the Cloud upload and the Claude jobs do not run on
merge groups. Turn the queue on in the same ruleset (**Require merge queue**); the
required checks stay the same.

**One required check per job, no path filters.** GitHub does not report a
check from a workflow that a `paths:` filter skipped, so a required check
on a path-filtered workflow blocks every pull request outside those paths.
The generated workflow has no path filter: every job runs on every pull
request and merge group, and scopes itself to the change. With
`--scan-path apps/api`, a pull request that touches only `apps/web/` still
gets a passing **Skylos Quality Gate** with a receipt in the log and job
summary, for example:

```text
Nothing in scope: none of the 3 changed file(s) is under apps/api (e.g. apps/web/page.tsx, apps/web/layout.tsx, apps/web/api.ts). Skylos had nothing to check in this change.
```

The receipt also appears when every changed file is an image, font, media
or extensionless licence file. Markdown, RST and text files are in scope:
Skylos reads them for hidden prompt-injection text (SKY-D260). The receipt
never changes the gate's result.

## What the workflow contains

`skylos cicd init` writes one file, `.github/workflows/skylos.yml`, with
these jobs:

| Job | Runs on | Permissions |
|:---|:---|:---|
| `skylos` (Skylos Quality Gate) | pull requests, merge groups (and default-branch pushes when the workflow has no upload job); saves the scan for the summary job | read code |
| `done` (Skylos Done) | pull requests, checking out the PR head with full history, and merge groups, checking out the merge-group commit; saves the receipt and change map for the summary job | read code |
| `summary` (Skylos PR summary) | pull requests, after the other pull request jobs finish, whatever their result; downloads what they saved and posts the one comment | read code, write PR comments |
| `cloud-upload` (Skylos Cloud upload) | pushes to the default branch | read code, GitHub OIDC token |
| `pr-policy` (Skylos Cloud PR policy) | `pull_request_target` for pull requests to the default branch; no checkout | GitHub OIDC token |
| `pr-scan` (Skylos Cloud PR scan) | after `pr-policy`; installs Skylos, then checks out the PR head into `pr-source` without saved credentials and scans it as data | read code |
| `pr-publish` (Skylos Cloud PR upload) | after `pr-scan`; no checkout, uploads the prepared scan | GitHub OIDC token |

The PR upload jobs are how Skylos Cloud gets pull requests: Cloud accepts a
pull request upload only from a `pull_request_target` run of
`.github/workflows/skylos.yml`, then checks the run and the PR's current head
before it shows the check. `pull_request_target` runs the workflow from the
default branch with its token, so no job that reads PR files has an OIDC token,
a write permission or a secret. `pr-scan` removes every `.skylos` folder from
the checkout, takes `[tool.skylos]` and other Skylos settings from the PR's base
commit and the Cloud policy from `pr-policy`, attaches static PR evaluation
summaries (change map, risk review, risk passport and behavior impact), and
keeps findings that the PR hides with inline ignore comments (except dead code).
Paired with the `done` job, every PR push automatically populates all eight
cards in Skylos Cloud's **Change evaluation** deck (Security, Test Integrity,
Code Quality, Audit Trail, Verification Coverage, Change Impact, Merge Risk
and AI Slop) and its **Commit Flight Recorder**. With uploads on
(`--upload`, or the default when this machine is logged in to Skylos Cloud),
`cicd init` writes them only when the output is
`.github/workflows/skylos.yml`.

Useful options: `--upload` / `--no-upload`, `--done` / `--no-done`, `--default-branch`,
`--scan-path apps/api` for one project in a monorepo, `--advisory-gate` to
report without failing, and `--python-version`. See
`skylos cicd init --help`.

With an advisory gate, a successful job can report that the policy would
fail. The PR comment shows the policy outcome when the scanner supplies it.
If the scan report is unavailable, the comment links to the run so you can
check what happened. Only a completed scan can mark earlier findings fixed.

Under **Details**, the PR comment groups security findings that the scanner
explicitly marked for review only. For example, several writes whose paths
could not be traced to external input can share a single entry. GitHub
annotations show one notice per rule and review reason, and the JSON artifact
contains the individual locations.

## Gate settings

The gate (`skylos . --gate`, `skylos cicd gate`, and the generated workflow)
fails on any critical security issue, any secret, and any critical AI-code
issue, such as an import of a package that does not exist on PyPI (SKY-D222)
or a call to a function that is never defined or imported (SKY-L012). Other
findings fail it only above count limits. Change the limits under
`[tool.skylos.gate]` in `pyproject.toml`, for example:

```toml
[tool.skylos.gate]
max_high = 5          # high-severity security issues allowed
max_quality = 10      # quality issues allowed
max_ai_defects = 10   # AI-code issues allowed (defaults to max_quality)
# AI-code issues at these severities fail the gate whatever max_ai_defects
# allows. Add "HIGH" to block more; [] turns the rule off.
block_ai_defect_severities = ["CRITICAL"]
```

`max_ai_defects` and `block_ai_defect_severities` are separate checks; the
gate fails if either one fails. In a pull request, `skylos cicd gate
--diff-base` reads this policy from the base branch, so a pull request cannot
turn the rule off for itself. `max_critical`, `max_secrets` and
`fail_on_critical = false` cannot loosen the critical-issue and secret rule; a
gate run prints a warning when they try.

A gate policy synced from Skylos Cloud replaces the repository's
`[tool.skylos.gate]` section; see
[Cloud configuration sync](./cloud-sync.md). For the verdict line
(`PASSED`, `FAILED`, `INCOMPLETE`), its exit codes and the JSON `gate` object,
see [Gate verdict](./cli-output.md#gate-verdict); for coverage gaps and
`require_complete`, see
[Exit Codes And Incomplete Analysis](./cli-output.md#exit-codes-and-incomplete-analysis).
