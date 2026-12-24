# Read a scan

A scan is one run of Skylos on one commit. This chapter walks from the
project's Overview to a single issue and the reason it was flagged.

**Who:** every member, including viewers, on every plan. Downloading the
issues needs the Workspace plan.

## The project Overview

Open **Home** and select a repository.

The **Can we ship?** card answers in one line, for the latest trusted scan
of the default branch: "Safe to merge: gate passed" or "Not safe to merge:
4 blocking issues". Under it:

- **Top risks:** the issues to fix first. Select one to open it.
- **Issues in this scan:** the count by type. Select a number to open that
  list. "More advice, not counted" are suggestions that never block.
- **What wasn't checked:** a check that did not finish, for example a
  dependency lookup. The scan is judged on what was checked.

![The top of a project's Overview.](img/cloud/scan-project-overview.png)

The tabs across the top are **Overview**, **Issues**, **Pull requests**,
**Scans**, **Settings** and **More**. The branch menu under the project
name switches between branches and pull requests that have a scan.

## The quality gate result

Every scan page starts with the gate result: **PASS**, **FAIL**,
**OVERRIDDEN** (merged anyway) or **UNVERIFIED**. Next to it are the
project, branch, commit and time, then the **Quality gate conditions**
table. The next chapter explains the result.

When a scan includes test coverage (`--coverage-report`) or code duplication
(`--duplication`), the scan page also shows a **Code health** panel with
overall and new-code percentages, refactor-exemption counts, uncovered lines,
and duplicated blocks. Every plan can view it; enforcing coverage and
duplication thresholds requires the Workspace plan.

## The pull request evaluation deck

On pull request scans (and feature-branch scans uploaded with `skylos cloud`),
the **Change evaluation** deck sits directly below the quality gate result.
It puts all eight pull request signals on one screen without repeating the
header.

When any gate fails, a **Fix first** shortcut at the top of the deck jumps
straight to the highest-priority blocker. Each card also has a **?** button
that explains what it checks in plain English.

### Merge Gates

| Gate | What it checks |
|:--|:--|
| **Security** | New vulnerabilities, exposed secrets, vulnerable dependencies and removed auth or security controls (`SKY-L021`). |
| **Test Integrity** | Runs your tests, reruns failing tests on the base branch to separate agent-introduced regressions from pre-existing failures (`SKY-A113`), and catches deleted, skipped or weakened tests (`SKY-A110`, `SKY-A111`) and test-runner shortcuts (`SKY-A115`, `SKY-A116`, `SKY-A117`). |
| **Code Quality** | New quality issues, AI-code defects, type errors, unknown imports and breaking callers. |
| **Audit Trail** | Trusted CI upload identity, untouched Skylos and CI guardrails (`SKY-A114`, `SKY-A122`), agent attribution and required human approvals. |

### Change Telemetry

| Signal | What it measures |
|:--|:--|
| **Verification Coverage** | How much of the change Skylos actually parsed, executed and verified (higher is better). Capped at 65% without a test run and 70% when any check finished incomplete. |
| **Change Impact** | How strongly the pull request shifts behavior: breaking signatures, removed validation guards, untouched callers and breaking database migrations (lower is calmer). |
| **Merge Risk** | Combined blast radius from removed auth, weakened tests, protected paths, breaking migrations, critical findings and diff size (lower is safer). |
| **AI Slop** | Unused or orphaned code (`SKY-A135`), bare `# noqa` or `@ts-ignore` suppressions (`SKY-A118`), duplicated blocks and silenced checks (`Low`, `Med`, `High`). |

### Commit Flight Recorder and partial scans

When a pull request has multiple commits scanned, the **Commit Flight Recorder**
strip lets you hover or click any earlier run (`Run 1`, `Run 2`, ..., `Latest`)
to scrub every gate ribbon and sparkline in lockstep and see what changed
since the previous commit.

Signals that did not run on a scan are never shown as empty dashed cards.
Instead, only populated cards render, and any missing signals fold into one
line at the bottom telling you how to enable them:

- **Automatic on every pull request:** install the Skylos GitHub App workflow
  (see **Route 2: scan in CI on GitHub**). All eight signals populate on every
  push with no extra flags.
- **From your laptop on a branch:** run `skylos cloud`. When `[tool.skylos.done]`
  is committed, it runs `skylos done`, collects the static PR summaries and
  uploads everything in one command.

Default-branch (`main`) scans stay focused on the Overview's **Can we ship?**,
**Quality gate** and **Gate history** cards without PR-only panels.

## The issue list

Below the result, **All issues** lists what the scan found, grouped by
file.

1. Type in **Search message, file, or rule** to narrow the list.
2. Select a type to filter: **All**, **Security**, **Quality**, **Dead
   code**, **Dependencies**. The number is the count in this scan.
3. Select an issue to open it on the right.

![The issue list. (1) Search. (2) Filter by type. (3) An issue that blocks the merge.](img/cloud/scan-issue-list.png)

Each row shows the rule ID, the severity, the message and the line. A tag
on the right says how the gate treats it:

| Tag | Meaning |
|:--|:--|
| Blocks merge | This issue counts toward a failed condition. |
| NEW | New in this scan, compared with the baseline. |
| FIRST SCAN | Found in the first scan of the branch. Nothing to compare with, so it is not "new". |
| NOT NEW | It was already in the baseline scan. It does not block. |
| NOT FIXING | Someone decided not to fix it. It stays in the list. |

The button at the top right of the list filters by status. **Show all
advice** adds the suggestions that are measured but not counted.

> Selecting a file name folds that file's group. Select the message line to
> open an issue.

## Why an issue was flagged

Select an issue. The right side shows:

- a banner when it **blocks the merge**, with the condition it counts
  toward;
- the severity, rule ID, title, file and line;
- **Why this was flagged:** the rule, what the scanner reported, what the
  rule checks, why it matters, the weakness type (CWE) and the function it
  is in;
- **How to fix it** and what to avoid, for the language of the file.

![An open issue. (1) Fix. (2) Not fixing this. (3) This looks wrong.](img/cloud/scan-finding-why.png)

The buttons at the top:

| Button | What it does |
|:--|:--|
| Similar issues | Other issues from the same rule. |
| Fix | A fix brief, or an AI fix pull request. See "Fix pull requests and cleanup". |
| View flow | The path the data took, for security issues that have one. |
| Not fixing this | Record a decision. See "Decide on issues". |
| This looks wrong | Tell Skylos the scanner is wrong. It does not change the scan. |
| Issue history | Every scan this issue was seen in. |

## Source, evidence and flow steps

For a security issue found by following data through the code, **Security
evidence** names the **Source** (where untrusted input enters), the
**Sink** (where it does harm), the number of steps between them, the guards
the scanner saw and the guards that are missing.

**Source** shows the flagged line with a few lines around it.

1. Select **View flow** to see every step: "Untrusted input", each "Passes
   through", and "Reaches". Each step names the file and line.
2. Select **Show more of this file** to load 30 lines above and below.

![Security evidence and source. (1) View flow. (2) Show more of this file.](img/cloud/scan-finding-evidence.png)

![The flow of a SQL injection: from the request, through two functions, to the query.](img/cloud/scan-flow.png)

**Open in editor** opens the file and line in your own editor. **Open this
line on GitHub** opens it on GitHub.

**Common problems**

- **"Code not shown: Install the Skylos GitHub App on this repository to
  load more of this file."** Skylos stores only the few lines the CLI
  uploaded. More of the file, and the code of flow steps, is read from
  GitHub when you ask. That needs the GitHub App on the repository.
- **No "View flow" button.** The rule matched a pattern on one line. No
  data path was recorded.

## Download or share a scan

**Who:** downloading needs the Workspace plan. Sharing a link needs an
owner or admin.

At the bottom of the scan page, under **Download or share**:

1. Select **Download issues**, then **Download JSON** or **Download CSV**.
2. Or select **Share a read-only link** to make a link that shows this scan
   without signing in.

**Share with your CTO** on the Overview opens a one-page summary of the
project made for sharing.
