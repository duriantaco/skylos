# Skylos Cloud Guide

[Skylos Cloud](https://skylos.dev) is the optional web platform for teams using the Skylos CLI. The CLI finds issues on your machine and in CI; Skylos Cloud keeps your scan history, runs shared pull-request quality gates, tracks team decisions, and produces audit-ready evidence and compliance reports.

Skylos Cloud is optional and paid (with a free plan and a 14-day Workspace trial with no card required). You can use the open-source CLI locally forever without an account.

---

## Skylos Cloud components at a glance

Everything in Skylos Cloud is organized into four areas in the sidebar:

| Area | Component | What it is for | How you use it |
|---|---|---|---|
| **Code** | **Home & Projects** | See which repositories need attention and open any project's overview, branches, and scan history. | Sign in at [skylos.dev](https://skylos.dev), create a workspace, add a repository or run `skylos cloud`, then pick a project from **Home**. |
| **Code** | **Pull requests** | See which pull requests passed or failed the quality gate and why. | Run `skylos cicd init`, install the Skylos GitHub App, and merge the workflow. Every PR gets an automatic check. |
| **Code** | **Issues** | View and triage open security, secret, quality, AI-code, and dead-code issues across repos and branches. | Filter by repo, branch, or severity, inspect the code path and fix brief, assign teammates, or mark decisions. |
| **Code** | **Supply chain** | Track third-party dependencies, known vulnerabilities, license checks, and package-install risks. | Upload scans via CI or `skylos cloud` and open **Supply chain** to review flagged packages. |
| **AI** | **Coding agents** | See what coding agents wrote, which edits or installs were blocked, and check-run verdicts. | Enable Skylos hooks / `skylos done` in your repo and upload from CI or `skylos cloud`. |
| **AI** | **AI app safety** | Check whether LLM features in your own apps have safety guardrails in place. | Run `skylos defend` in CI or view guardrail scores on the **AI app safety** page. |
| **AI** | **Deep scans** | Run an on-demand AI-assisted security review across a repository. | Trigger a deep scan from the **Deep scans** page (uses credits) and review the findings report. |
| **Governance** | **Policy** | Define one shared quality gate and rule set for your workspace or individual projects. | Under **Policy**, choose what always blocks, set limits for new issues, add custom rules, and set fix-by deadlines. |
| **Governance** | **Not fixing** | Track issues your team chose not to fix, with reasons, approvals, and expiry dates. | Click **Not fixing this** on any issue; admins/owners approve or reject requests on the Workspace plan. |
| **Governance** | **Audit evidence** | Keep a record of gate runs, policy edits, overrides, and access reviews. | Open **Audit evidence** to inspect the audit log or export signed check verdicts (`skylos verify-verdict`). |
| **Governance** | **Compliance reports** | Generate downloadable compliance evidence packets (such as SOC 2) from your scan history. | Open **Compliance reports**, choose the scope and period, and download the generated packet (uses credits). |
| **Workspace** | **Fixes & cleanup** | Speed up fixing issues with agent fix briefs, automatic fix PRs, or weekly cleanup PRs. | Copy a **Fix brief** from any issue, or enable automatic fix / weekly cleanup PRs in project settings. |
| **Workspace** | **Settings & Integrations** | Manage team roles, SSO/2FA, tokens, and notifications. | Under **Settings**, invite members, set roles, and connect GitHub, Slack, Discord, Jira, or webhooks. |
| **Workspace** | **Billing & Credits** | Manage your Free or Workspace plan, view credit costs, and buy credit packs. | Open **Billing** in the sidebar (or check your balance in the terminal with `skylos credits`). |

---

## Quick setup (5 steps, no token to copy)

Run these steps from your repository folder:

```mermaid
flowchart TD
    A["pip install skylos"] --> B["1. skylos cloud<br/>sign in, pick your project,<br/>scan and upload"]
    B --> C["2. Open the dashboard link<br/>review the gate and findings"]
    C --> D["3. skylos cicd init<br/>creates .github/workflows/skylos.yml"]
    D --> E["4. Install the Skylos GitHub App<br/>and merge the workflow PR"]
    E --> F["5. skylos setup<br/>makes the Skylos PR check required"]
```

| Step | What to run or do | What happens |
|---:|---|---|
| 1 | `skylos cloud` | Opens your browser to sign in at `skylos.dev` and pick or create the project for this repo. Skylos then runs every check (`-a`) and uploads the findings (not your full repository). |
| 2 | Click the `Open:` link printed in your terminal | Opens the scan in your dashboard showing the gate result and every issue. You can return anytime at [skylos.dev/dashboard](https://skylos.dev/dashboard). |
| 3 | `skylos cicd init` | Writes `.github/workflows/skylos.yml` and prints the git commands to open a PR plus the GitHub App install link. (If you skipped step 1, run `skylos cicd init --upload`.) |
| 4 | Install the Skylos GitHub App, then merge the PR | Lets GitHub Actions upload verified CI scans automatically with no token or secret to manage. |
| 5 | `skylos setup` | Run after merging (uses the GitHub CLI, `gh`). Marks the Skylos check as required so failing PRs cannot merge. |

> **Important:** Scans uploaded from your laptop (`skylos cloud`) are saved as **report only** — they let you inspect results online, but they never block merges or change the official project verdict. Only verified CI scans block pull requests and update the official project status.

---

## How to use each Cloud component

### 1. Workspace, Projects & Roles

- **Create a workspace:** Sign in with GitHub at [skylos.dev](https://skylos.dev), enter your company or team name (used on compliance report covers), and click **Create workspace**.
- **Add projects:** Each repository is a **project**. Add one from the dashboard or by running `skylos cloud` inside the repo.
- **Invite teammates & assign roles:** Go to **Settings → Members & teams** (Owners and Admins). Roles apply across workspace projects:
  - **Viewer:** Read scans, issues, reports, and the audit log.
  - **Member:** Add projects, upload scans, comment/assign issues, request exceptions, spend credits.
  - **Admin:** Approve exceptions, override a failed gate ("Merge anyway"), edit policies and custom rules, configure integrations and tokens, invite/remove members, enable automatic fix PRs.
  - **Owner:** Everything above plus billing, credit purchases, SSO/2FA requirements, and workspace deletion.

### 2. Pull Requests & Quality Gate

- Every PR scanned in CI receives a **PASS** or **FAIL** quality gate status based on your workspace or project policy.
- Click any PR in **Pull requests** (or the GitHub check link) to see exactly which findings caused a failure and whether they are newly introduced.
- **Merge anyway (Workspace plan):** When an urgent change must ship despite a failed gate, an Admin or Owner can click **Merge anyway** and enter a reason. The override and reason are permanently recorded in the audit log.
- **CLI exit code:** `skylos cloud` exits `0` by default even if the Cloud gate fails. Add `--gate` (`skylos cloud --gate`) to exit `1` when the Cloud gate fails. (Compare with `skylos . --gate`, which checks your local `[tool.skylos.gate]` config and uploads nothing.)

### 3. Reading Scans, Issues & Decisions

- Open a project and select **Overview**, **Issues**, **Pull requests**, or **Scans**.
- When a scan includes `--coverage-report` or `--duplication`, the scan page shows a **Code health** panel with overall and new-code percentages, refactor exemptions, uncovered lines, and duplicated blocks.
- Click any finding to see **why it was flagged**, the **code snippet and trace steps** (for security flows), and a ready-to-copy **Fix brief** you can paste into your coding agent.
- **Mark "Not fixing":** If a finding is a false positive or accepted risk, select **Not fixing this**, pick a reason, and set an expiry date. On the Workspace plan, requests go to an Admin/Owner for approval and are tracked in **Not fixing**.
- **Report a wrong finding:** Select **This looks wrong** on any issue to flag a false positive directly.

### 4. Supply Chain & AI Oversight

- **Supply chain:** Shows vulnerable packages, reachability status, license alerts, and risky dependency changes across repositories.
- **Coding agents:** Tracks agent-session checks (`skylos done`) and blocked agent actions so teams can see how often agent edits pass or get caught.
- **AI app safety:** Displays guardrail scores and OWASP LLM / Agentic coverage from `skylos defend` runs.
- **Deep scans:** Lets you launch an on-demand AI security review of a repository using credits and read the resulting findings in the dashboard.

### 5. Policy & Governance

- Open **Policy** to configure rules once for your whole workspace (or override per project under **Project → Settings**):
  - Choose what **always blocks** (for example, critical security issues, secrets, or critical AI-code mistakes).
  - Set rules for **new issues**, **test coverage and code duplication limits** (`min_coverage`, `min_new_coverage`, `max_duplication`, `max_new_duplication`), code-quality limits, coding-agent checks, and supply-chain checks.
  - Use **Import from SonarQube** (Workspace plan) to fill in exclusions and gate limits from `sonar-project.properties`, a Sonar quality gate JSON export, or `skylos sonar import` output before previewing impact and saving.
  - Add **custom rules** and **fix-by deadlines**.
- Every policy change is saved with full version history.
- To pull your Cloud policy into your local repo config, run `skylos sync pull` (see [Cloud Sync](./cloud-sync.md)).

### 6. Fixes & Automated Cleanup

- **Fix brief:** Open any issue and copy its structured fix brief into Claude Code, Codex, or Cursor.
- **Automatic fix PRs & weekly cleanup (Workspace plan):** Admins/Owners can trigger fix PRs or enable scheduled weekly cleanup PRs in project settings so low-risk dead code and straightforward fixes arrive as reviewable pull requests.

### 7. Audit Evidence & Compliance Reports

- **Audit evidence:** Records every scan gate result, policy edit, gate override, exception approval, and access review in one place.
- **Compliance reports:** On the **Compliance reports** page, generate a downloadable evidence report (such as SOC 2 readiness/evidence packets) covering your chosen projects and date range (uses credits).
- **Signed deploy verdicts:** Before deploying an artifact, verify a signed Skylos Cloud check verdict in your deploy pipeline using `skylos verify-verdict` (see [Verify a Signed Verdict](./verify-verdict.md)).

### 8. Integrations, Notifications & Billing

- **Integrations (`Settings → Integrations`):** Connect the GitHub App, Jira issue creation, Slack/Discord alerts, and custom webhooks.
- **Email & digests:** Turn on weekly Monday workspace summaries or adjust notification preferences in **Settings**.
- **Security (`Settings → Security`):** Owners can require 2FA or configure Single Sign-On (SSO), and manage workspace data retention.
- **Plans & credits (`Billing`):**
  - New workspaces start with a **14-day Workspace trial** (up to 10 projects, 500 scans kept per project, full policy/PR comments/approval workflows/integrations, plus 50 starter credits — no card required).
  - After the trial, workspaces move to the **Free plan** (1 project, newest 10 scans kept, core quality gate and GitHub check) unless upgraded.
  - Credits work on every plan for on-demand actions such as compliance reports and deep scans. Check your balance in **Billing** or with `skylos credits`.

---

## Cloud CLI commands

You only need `skylos cloud` day to day. The rest give you finer control:

| Command | What it is for |
|---|---|
| `skylos cloud [PATH]` | Run all checks (`-a`), upload findings, and print this branch's Cloud gate and dashboard link. Add `--gate` to exit `1` on failure, or pass specific checks like `--danger --secrets`. |
| `skylos cicd init` | Write the CI workflow that uploads verified scans and blocks failing PRs. |
| `skylos login` | Sign in or switch which Skylos Cloud project this repo is connected to. |
| `skylos whoami` | Show the signed-in account and linked project for this repo. |
| `skylos project <status\|list\|use\|create\|unlink>` | View, switch, create, or unlink the Skylos Cloud project for this repo. |
| `skylos sync <connect\|pull\|setup\|upgrade>` | Pull your project's Cloud policy into the repository (preview first with `skylos sync pull --dry-run`). |
| `skylos upload --retry` (`--list`) | List or resend uploads interrupted by network errors (stored locally for 7 days, never duplicated). |
| `skylos credits` | Check your workspace credit balance from the terminal. |
| `skylos verify-verdict BUNDLE` | Verify a signed Skylos Cloud verdict before deploying. |
| `skylos . ... --upload` | Manual upload mode: sends only the exact checks you passed on the command line. |

> **Unattended CI (no browser):** In GitHub Actions and GitLab CI, `skylos cicd init` uses built-in CI identity automatically (no token needed). On other CI platforms, set a `SKYLOS_TOKEN` secret from **Project → Settings → Tokens**.

---

## What leaves your machine

- **Nothing is uploaded** unless you run `skylos cloud` or pass `--upload`. A saved `skylos login` never uploads in the background.
- **What an upload sends:** Findings (file paths, rule IDs, and code snippets up to 7 lines — **no snippets for secrets**), branch and commit info, git author email for flagged lines, and a lightweight symbol map (function/class names, lines, and call edges) — **not your full repository**.
- **Done receipts:** If your repo has a committed `[tool.skylos.done]` config and a clean git working tree, `skylos cloud` includes the commit's Done receipt verdict alongside your findings.
- **Test coverage and duplication summaries:** When you pass `--coverage-report` or `--duplication`, uploads include bounded line counts, percentages, refactor-exemption counts, and up to 10 uncovered file paths/line numbers or duplicated block ranges — never source code.

For every network request Skylos can make and how to disable each one, see [Privacy and network](./privacy-and-network.md). For step-by-step CI setup, see [Your first gated PR](./first-gated-pr.md).
