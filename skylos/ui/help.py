import skylos
from rich.markup import escape

COMMANDS = [
    {
        "name": "skylos setup [path] [--base REF] [--no-ci] [--no-codex]",
        "desc": "Set up Skylos in a repository once: coding agents, their Skylos tools and hooks, the Done table, the PR check and the code map",
        "details": [
            "Adds the Skylos steps to CLAUDE.md and AGENTS.md between skylos:start and skylos:end markers; "
            "the rest of each file is left as it is",
            "Connects Claude Code through .mcp.json and Codex through codex mcp add; installs the agent hooks "
            "in .claude/settings.json and .codex/hooks.json (the PATH skylos, so the committed file works everywhere)",
            "Adds [tool.skylos.done] when tests are found (pytest, Vitest or Jest) so Done runs them when the agent stops",
            "Writes the pull request check with skylos cicd init (with the Skylos Cloud upload jobs when this "
            "machine is logged in); --ci picks the CI when there are several; "
            "once the workflow is merged and gh is logged in, creates the Skylos ruleset that requires its checks",
            "Maps the code; run it again at any time, it only changes what is missing or out of date",
        ],
        "group": "Start here",
    },
    {
        "name": "skylos open [path] [--base REF]",
        "desc": "One local page: the diagram of your code, what changed in plain English and what it affects, and every check run",
        "details": [
            "Compares with the branch pull requests merge into (origin/HEAD, else main or master); --base to change it",
            "Graph tab: areas of the code and how they link; open an area for its classes and functions",
            "Changes tab: what to read first, read, skim and skip; Pipeline tab: every skylos done run stage by stage",
            "Check this change runs skylos done and the change map again; only this computer can reach the page",
        ],
        "group": "Start here",
    },
    {
        "name": "skylos explain REPORT.json [--rule RULE] [--interactive]",
        "desc": "Follow recorded static security evidence across source locations",
        "details": [
            "Reads a saved JSON report; never executes or rescans target code",
            "Use --file, --line and --finding to select a finding",
            "Interactive commands: next, back, step N, callers, source, quit",
            "Source viewing requires --root and matching source hashes",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos report [PATH | REPORT.json]",
        "desc": "Write a one-page HTML or Markdown report to share: verdict, top risks with fixes, counts and coverage gaps",
        "details": [
            "Runs every check (-a) locally and writes skylos-report.html; nothing is uploaded",
            "--format md for Markdown, -o FILE to choose the file, -o - for standard output",
            "REPORT.json reuses a saved skylos . -a --format json scan instead of scanning again",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos suite [directory]",
        "desc": "Build one static, debt, defense, and provenance report",
        "details": [
            "DIRECTORY defaults to the current directory; files are rejected",
            "Dependency checks may query OSV.dev and public package registries",
            "Findings are report-only; operational, upload, or uploaded gate failures are nonzero",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos PATH [PATH ...]",
        "desc": "Scan source code; dead code by default, main analyzers with -a",
        "details": [
            "--ai-review: an AI model (and Jev, with TYPESAFE_API_KEY) double-checks unused code and Python security issues; blocking never changes",
            "--type-check: explicitly run the project's installed type checker",
            "--profile: show scanner phase times and slow functions",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos lint [PATH]",
        "desc": "Check import cycles and configured architecture layers locally",
        "details": [
            "PATH defaults to the current directory",
            "Local static analysis needs no model",
            "Python and JS/TS module cycles, Python package cycles, and configured layers",
            "Use --diff REF, --baseline, or --format json in CI",
            "Exit codes are 0 clean, 1 findings, 2 error or incomplete scan",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos debt [path]",
        "desc": "Rank technical-debt hotspots and trends",
        "details": [
            "PATH defaults to the current directory",
            "This is a debt score and hotspot report, separate from normal scan findings",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos cleanup [path] [--from-report REPORT]",
        "desc": "Turn static findings into a prioritized cleanup queue for agents",
        "details": [
            "Default scan saves local history; --task ID previews a supported patch",
            "--apply edits and rescans; --test-cmd explicitly authorizes tests",
            "--format json: structured tasks with original evidence and coverage",
            "--top N: bound each queue; --all-advice: include optional advice",
            "Exit 0 means a queue was built; exit 2 means incomplete analysis or invalid input",
        ],
        "group": "AI Agent",
    },
    {
        "name": "skylos verify [path]",
        "desc": "Check source code and Python working changes for AI-code mistakes, without an LLM",
        "details": [
            "PATH defaults to the current directory",
            "Scans PATH as a source target; separately compares affected Python functions with Git HEAD",
            "Path targets may query public package registries; disable with --no-dependency-hallucinations",
            "It does not inspect a built release artifact",
            "Use --file and --range L1:L2 to narrow the check; "
            "--project-context keeps repo context",
            "Use --output FILE for JSON or --no-fail to preserve status while exiting 0",
            "--type-check: include compiler diagnostics; --diff REF also compares origins and new compiler escapes",
            "--profile: show slow Skylos scanner phases and functions",
            "Terminal output is human-readable; redirected, stdin, and saved output use JSON",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos preflight [ARTIFACT]",
        "desc": "Check a local built GPU artifact against its declared hardware fleet",
        "details": [
            "ARTIFACT: local file/directory or digest-pinned OCI image; "
            "omit it to read .skylos/release.json",
            "Requires .skylos/gpu-targets.yml (.yaml also accepted) and reports "
            "PASS, FAIL, or UNKNOWN per target",
            "Checks artifact identity, Linux ELF platform, selected CUDA code "
            "architectures, a static packaged CUDA runtime route, and documented "
            "driver-family compatibility",
            "Does not review source changes or scan container CVEs",
            "Local inspection v1 supports Linux ELF/CUDA bundles and a trusted NVIDIA cuobjdump",
            "Digest-pinned OCI references are never pulled or started and return "
            "UNKNOWN in this CLI",
            "There are no mode flags: the artifact and .skylos/gpu-targets.yml define the check",
            "Valid reports are concise in a terminal and JSON when redirected; input errors are text",
            "Exit codes: 0 PASS, 1 FAIL, 2 UNKNOWN or invalid input",
        ],
        "group": "Release",
    },
    {
        "name": "skylos review [path]",
        "desc": "Review a finding and remember the local decision",
        "details": [
            "Interactive: scan, select a finding, then mark it false positive or "
            "accept risk temporarily",
            "list [path]: show local decisions and their expiry",
            "restore <decision-id> [path]: revoke a decision and show the finding again",
            "Local decisions are operator-owned and ignored in CI",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos graveyard [path] [--out FILE] [--json]",
        "desc": "Draw a tombstone for unused code, with the day it was introduced and last used",
        "details": [
            "The dates come from your Git history, so it needs a full clone",
            "It writes one page, graveyard.html, that you can open and share; it changes no code "
            "and uploads nothing",
            "Code that a framework, a string or a parent class might still reach gets no tombstone",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos graph [path] [--since REF]",
        "desc": "Map every function and class, what calls what, and what each one does in plain English",
        "details": [
            "Builds .skylos/graph/ for Python, TypeScript and JavaScript, plus Go, Java, Rust and PHP "
            "with calls matched by name; rebuilds reuse unchanged files",
            "open: explore it in your browser (127.0.0.1 only); it rebuilds when files change; "
            "its Pipeline tab shows every skylos done run stage by stage",
            "areas [ID]: the codebase split into areas that work together; "
            "relevant FILE...: what else matters to the files you are changing, within a token budget",
            "--since REF marks changed code and says whether its logic is still the same; "
            "'same' is shown only when proven (moved unchanged, only local names renamed, "
            "or only the docstring changed)",
            "show / find / impact / changes: answers for you or your coding agent; add --format json; "
            "changes sorts each change into read first, read, skim and skip",
            "describe: plain-English descriptions with your own model key; "
            "pending + import: let your coding agent write them instead; "
            "describe --via skylos: Skylos writes them for credits (not live in Skylos Cloud yet)",
            "--upload: send the logic-change report to Skylos Cloud, which keeps it "
            "and comments on the pull request (1 credit per pull request)",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos done [path] [--base REF | --session ID]",
        "desc": "Check a branch or PR, including one an AI agent wrote: runs the tests, writes a receipt, and `done map` shows what to read",
        "details": [
            "Runs the tests itself and reads their JUnit results; the agent's own "
            "test claims are ignored",
            "Blocks on deleted or newly skipped tests (SKY-A110/A111), loosened "
            "test settings (SKY-A112), failing tests (SKY-A113), edits to Skylos "
            "settings or hooks (SKY-A114) and added secrets",
            "Blocks on code that special-cases the tests: an added branch or table "
            "that answers a test's exact input with its expected value (SKY-A115), "
            "code that detects the test runner or reads the tests' files "
            "(SKY-A116), and comparisons rigged to always pass (SKY-A117)",
            "Advises on silenced checks: weakened linter, type-checker and "
            "scanner settings (SKY-A119), CI checks that may now fail or no "
            "longer run (SKY-A121) and added inline suppressions such as "
            "# noqa, @ts-ignore and //nolint (SKY-A118); "
            'silenced_checks = "block" makes A119/A121 block',
            "Advises on changed lines no test checks (SKY-A120): no test runs the "
            "line, or no test fails when Skylos deliberately changes it",
            (
                "Advises on AI-reviewer instructions or settings the change edits "
                "(.coderabbit.yaml, copilot-instructions.md, REVIEW.md, BUGBOT.md; "
                "SKY-A122) and scanner suppression markers it adds (skipcq, "
                "noinspection, checkov:skip, trivy:ignore; SKY-A125); "
                'guardrail_tampering = "block" makes them block'
            ),
            "Advises on code the change left without callers: existing code that "
            "lost its last production caller, often in files the change did not "
            "touch (SKY-A135), new code nothing calls (SKY-A136) and new code "
            "only tests call (SKY-A137)",
            "--base origin/main: compare a pull request with its merge base (CI)",
            "--session ID: recheck all edits against the captured session baseline",
            "Settings come from [tool.skylos.done] at the base, never the change",
            "--type-check: run the installed checker, block new errors and compiler escapes, and retain confirmed old errors",
            "Writes .skylos/receipts/latest.json; receipt [path]: print it again",
            "replay: run one committed pytest case against a fix and selected source variants",
            "Exit 0 pass, 1 fail or unfinished, 2 could not run",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos stack {plan,verify}",
        "desc": "Pin an existing Git stack and verify every layer's Done receipt in CI",
        "group": "Coding agents",
    },
    {
        "name": "skylos discover [path]",
        "desc": "Inventory Python and TypeScript/JavaScript LLM integrations",
        "group": "AI app safety",
    },
    {
        "name": "skylos sbom [path] [--format cyclonedx-json|spdx-json] [-o FILE]",
        "desc": "Export dependencies as CycloneDX 1.6 or SPDX 2.3 JSON, offline by default",
        "details": [
            "--output, -o  Write a file; default '-' writes JSON to stdout",
            "--format cyclonedx-json (default) or spdx-json",
            "--license-lookup  Query deps.dev for licenses missing locally (network)",
            "--strict  Exit 2 when the inventory is incomplete; otherwise exit 0 with a warning",
            "No installs or project scripts; no network requests without --license-lookup",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos defend [directory]",
        "desc": "Report static guardrails for Python and TypeScript/JavaScript LLM integrations",
        "details": [
            "DIRECTORY defaults to the current directory; files are rejected",
            "Findings are report-only unless --fail-on, --min-score, or policy requests a gate",
        ],
        "group": "AI app safety",
    },
    {
        "name": "skylos agent scan [path]",
        "desc": "Hybrid static + LLM analysis",
        "group": "AI review",
    },
    {
        "name": "skylos agent audit [path]",
        "desc": "Manage the persistent Deep Mode security audit workflow",
        "group": "AI review",
    },
    {
        "name": "skylos agent security-deep [path]",
        "desc": "Start the staged Deep Mode security workflow",
        "group": "AI review",
    },
    {
        "name": "skylos agent verify <path>",
        "desc": "LLM review of unused-code findings",
        "group": "AI review",
    },
    {
        "name": "skylos agent install-standards [--enforce RULE_ID]",
        "desc": "Install project coding standards as native agent skills",
        "group": "Coding agents",
    },
    {
        "name": "skylos agent check-standards [path]",
        "desc": "Check selected project coding standards with Skylos",
        "group": "Coding agents",
    },
    {
        "name": "skylos agent install-hooks [--claude|--codex|--cursor]",
        "desc": "Install agent-loop hooks: verify every edit, block secret reads and hallucinated installs",
        "details": [
            "--project (default) writes .claude/settings.json, .codex/hooks.json or .cursor/hooks.json",
            "--user writes the same file under your home directory",
            "Existing hooks are kept; re-running is a no-op; --uninstall removes only Skylos hooks",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos agent harden [--print|--write] [--offline]",
        "desc": "Print each agent's own settings: credential-file denies, sandbox, pinned MCP allowlist",
        "details": [
            "Claude Code permissions/sandbox/allowedMcpServers, Cursor readBoundary, Codex sandbox",
            "Prints only; --write merges the JSON files after you confirm in a terminal",
            "Policy and audit, not protection: scripts the agent runs can still read files",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos agent warm-cache [path]",
        "desc": "Prebuild the project index so the first agent edit check is fast",
        "details": [
            "Writes .skylos/cache/module-facts.json; later hooks re-parse only changed files",
            "Optional: without it the first post-edit hook builds the index",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos hook <event> [--client claude|codex|cursor]",
        "desc": "Agent hook entry point (reads hook JSON on stdin; installed by agent install-hooks)",
        "details": [
            (
                "Events: session-start, pre-edit, post-edit, pre-read, pre-bash, "
                "post-bash, post-failure, stop"
            ),
            (
                "post-edit, pre-read, pre-bash and stop check and can block; "
                "session-start, pre-edit, post-bash and post-failure only record "
                "the starting checkout and tool changes"
            ),
            "Fails open on internal errors but says the action was not checked; "
            "stop reports unchecked actions. Logs to .skylos/hook.log",
            "Disable one hook with SKYLOS_HOOKS_DISABLE=pre-read (comma list or 'all')",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos hook recheck FILE... [--range L1:L2] | --session",
        "desc": "Recheck files with the post-edit blocking policy",
        "details": [
            "recheck --session rechecks every file where agent edits introduced issues",
            "recheck exits 0 clean, 1 blocking issues, 2 usage error",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos agent recap [PATH] [--days N]",
        "desc": "Show what the agent hooks blocked here: installs, secret reads, unsafe edits, early \"done\"",
        "details": [
            "Reads only the local .skylos/hook.log; nothing is uploaded",
            "--days 0 counts everything in the log; --format json for scripts",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos mcp [--transport stdio|sse|streamable-http]",
        "desc": "Start the Skylos MCP server for Claude Code, Cursor and other MCP clients",
        "details": [
            "Speaks MCP over stdio by default; MCP clients start it as `skylos mcp`",
            "Without SKYLOS_API_KEY only the analyze tool works (5 calls/day)",
        ],
        "group": "Coding agents",
    },
    {
        "name": "skylos agent remediate [path]",
        "desc": "Scan and fix issues; optionally test or create a PR",
        "group": "AI review",
    },
    {
        "name": "skylos agent replay RUN_DIR",
        "desc": "Validate and inspect a saved agent harness run",
        "group": "AI review",
    },
    {
        "name": "skylos agent init [--path CONTRACT]",
        "desc": "Create a runtime agent behavior contract",
        "group": "AI app safety",
    },
    {
        "name": "skylos agent test [CONTRACT]",
        "desc": "Test runtime agent behavior against its contract",
        "group": "AI app safety",
    },
    {
        "name": "skylos agent pre-commit [path]",
        "desc": "Staged local hook for security, secrets, and quality",
        "group": "Coding agents",
    },
    {
        "name": "skylos cicd init",
        "desc": "Set up a PR gate for your CI (GitHub, GitLab, Jenkins, ...)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd gate [path]",
        "desc": "Quality gate (CI exit code)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd postgres-check --base SHA --head SHA",
        "desc": "Check changed PostgreSQL migrations against the policy in the base commit",
        "details": [
            "Use full commit IDs for --base and --head. Add --format json for machine-readable results.",
            "Fails if a protected migration cannot be checked or introduces a PUBLIC write grant forbidden by the policy.",
        ],
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd annotate [path]",
        "desc": "Emit GitHub Actions annotations",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd review [path]",
        "desc": "Post Skylos findings as inline PR review comments",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd risk-review [path] [--base REF]",
        "desc": "List a PR's risks that need a human approval; bot approvals do not count",
        "details": [
            "Risk classes: tests_weakened, auth_removed, dependency_changed, "
            "ci_weakened, checks_silenced, secret_added, guardrail_config_changed, "
            "migration_changed, large_diff",
            "Reuses the skylos done checks without running tests, plus "
            "dependency manifest/lockfile, migration path and diff size checks",
            "In GitHub Actions: passes once a person with write access approves "
            "the head commit (skylos cicd init --risk-review adds the job)",
            "Settings come from [tool.skylos.approval] at the base, never the change",
            "Exit 0 pass, 1 needs a human approval, 2 could not decide",
        ],
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd agent-review --review-id ID [--cloud-url URL]",
        "desc": "Run a Cloud-approved paid PR review (runner for the workflow Skylos Cloud dispatches, not regular PR jobs)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd pr-policy --output DIR",
        "desc": "Save the Skylos Cloud policy for a PR scan (workflow step written by skylos cicd init)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd pr-scan [path] --policy DIR --output FILE",
        "desc": "Scan a PR head as untrusted data, with no upload credential (workflow step)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cicd pr-publish --input FILE",
        "desc": "Upload a prepared PR scan to Skylos Cloud with GitHub OIDC (workflow step)",
        "group": "CI/CD",
    },
    {
        "name": "skylos cloud [PATH]",
        "desc": "Scan with every check, upload the findings (not the repository) and show this branch's gate and link",
        "details": [
            "Logs you in through the browser the first time",
            "Accepts the same scan flags as skylos PATH; name checks (e.g. --danger) to run only those",
            "--gate exits 1 when the Skylos Cloud gate fails; skylos . --gate uses your local limits instead",
            "skylos . stays local: your code and findings are not sent",
        ],
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos login",
        "desc": "Connect or switch Skylos Cloud project",
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos whoami",
        "desc": "Show connected account info",
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos project <command>",
        "desc": "Manage the active project for this repo",
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos key [list|add|remove]",
        "desc": "Manage local model-provider API keys",
        "group": "Account",
    },
    {"name": "skylos credits", "desc": "Check credit balance", "group": "Skylos Cloud"},
    {
        "name": "skylos upload --retry",
        "desc": "Resend scans whose upload to Skylos Cloud did not finish",
        "details": [
            "Scans are saved in ~/.skylos/pending-uploads/ (signed, outside the repository) after a network error, timeout, server error, rate limit or interrupted upload",
            "Each scan is resent with its original idempotency key, so Cloud never saves it twice",
            "Use skylos upload --list to see saved scans; they expire after 7 days",
        ],
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos init",
        "desc": "Initialize config in pyproject.toml",
        "group": "Utility",
    },
    {
        "name": "skylos baseline [path]",
        "desc": "Save current findings as baseline",
        "group": "Utility",
    },
    {
        "name": "skylos whitelist [pattern|--show|--suggest [path]]",
        "desc": "Manage whitelisted symbols or suggest 1 config rule for grouped false positives",
        "details": [
            "--suggest [path]  Cluster repeated findings by decorator, class, or folder into ready-to-paste entrypoints/overrides TOML (add -a for security/quality rules)",
            "--show            Show current whitelist, dead_code entrypoints, and per-path overrides",
            "--reason TEXT     Record why a symbol is whitelisted under whitelist.documented",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos badge [--plain]",
        "desc": "Get badge markdown for README",
        "group": "Utility",
    },
    {
        "name": "skylos rules <command>",
        "desc": "Install/manage community rule packs",
        "group": "Utility",
    },
    {
        "name": "skylos contract <command>",
        "desc": "Create and validate AI hallucination contracts",
        "details": [
            "init: create .skylos/ai-contract.yml",
            "validate [path]: validate a contract without scanning code",
            "inspect [path]: print the normalized contract (explain is an alias)",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos doctor [--format text|json]",
        "desc": "Check installation health and language-engine availability",
        "details": [
            "--format text|json  Print human-readable or machine-readable health"
        ],
        "group": "Utility",
    },
    {
        "name": "skylos feedback [--github] [--print] [--type bug|wrong-finding|idea|question] [--rule RULE_ID]",
        "desc": "Open a prefilled form to report a problem or send feedback (you review it before sending)",
        "details": [
            "Attaches the Skylos version, OS, Python version and the last failed command, with paths and secrets masked",
            "Never attaches code, file paths, repository names or environment variables; the CLI makes no network request",
            "--github  Open the public GitHub issue form instead of the private form",
            "--print   Print the URL without opening a browser",
            "--rule    Report a wrong result from one rule, for example SKY-D210",
            "Set SKYLOS_FEEDBACK_CONTEXT=0 to stop recording failed commands in ~/.skylos/last_error.json",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos clean [path] [--dry-run|--apply]",
        "desc": "Preview or apply Python import/function cleanup",
        "details": [
            "No mode flag: interactive selection and confirmation; confirmed edits write files",
            "--dry-run: show import/function cleanup edits without writing files",
            "--apply: apply matching cleanup edits without prompting",
            "--confidence N: minimum confidence, default 80 in noninteractive mode",
            "--types import,function: comma-separated cleanup types",
            "--exclude FOLDER: exclude a folder from analysis",
            "--comment-out: comment out findings instead of removing them",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos cache clear [path]",
        "desc": "Clear cached run data",
        "group": "Utility",
    },
    {
        "name": "skylos cache stats [path]",
        "desc": "Show cached run data size",
        "group": "Utility",
    },
    {
        "name": "skylos sync <command>",
        "desc": "Sync config with Skylos Cloud",
        "group": "Skylos Cloud",
    },
    {
        "name": "skylos sonar import [properties_file]",
        "desc": "Create a Skylos migration plan from Sonar properties",
        "details": [
            "properties_file defaults to sonar-project.properties",
            "Use --write-config to write the exclusions to a new skylos.toml (existing settings are never changed)",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos secrets-history [PATH]",
        "desc": "Scan local Git commits for current and previously removed credentials",
        "details": [
            "--ref HEAD: select a local starting revision",
            "--max-commits N: set the traversal limit",
            "--format json: print findings with commit and coverage evidence",
            "--strict: fail a complete scan when credentials are found",
        ],
        "group": "Core Analysis",
    },
    {
        "name": "skylos image scan IMAGE@sha256:<digest> --platform os/arch",
        "desc": "Find vulnerabilities in a pinned container image with installed Trivy",
        "details": [
            "Requires a trusted Trivy executable on PATH plus registry network access and credentials",
            "Checks container vulnerabilities; it does not check CUDA architecture "
            "or driver compatibility",
            "--platform linux/amd64: select and verify the image platform",
            "--fail-on high: fail for reported high or critical vulnerabilities",
            "Without --fail-on, vulnerability findings are report-only and exit 0",
            "--output result.json / --sarif result.sarif: save normalized reports",
            "--timeout-seconds 300: bound scanner execution time",
        ],
        "group": "Release",
    },
    {
        "name": "skylos verify-verdict BUNDLE [--commit SHA] [--require-passed]",
        "desc": "Verify a signed Skylos Cloud check verdict before a deploy",
        "details": [
            "Checks the Ed25519 DSSE signature, the in-toto/SLSA statement, and the signed check summary",
            "--keys PATH_OR_URL: trusted keys file (offline) or https:// URL; "
            "default https://skylos.dev/.well-known/skylos-verdict-keys.json",
            "--commit/--repository/--project/--workspace: the verdict must be for these",
            "--require-repository-verified: require a GitHub OIDC upload bound to the repository",
            "--require-trusted-upload: reject skylos login uploads and verdicts signed before upload trust",
            "--max-age 7d: reject verdicts signed longer ago",
            "--require-passed: exit 1 unless PASSED at level SKYLOS_POLICY_PASSED; "
            "--allow-override also accepts SKYLOS_GATE_OVERRIDDEN",
            "--json: print one JSON object",
            "Proves the check ran under this policy with this result, not that the code is safe",
            'Needs the cryptography package: pip install "skylos[verdict]"',
            "Exit codes: 0 verified, 1 not passing with --require-passed, 2 not verified",
        ],
        "group": "Release",
    },
    {
        "name": "skylos ingest <trivy|claude-security>",
        "desc": "Ingest findings from external tools",
        "details": [
            "trivy --input report.json: import container vulnerability results offline",
            "--fail-on high --expect-image repository@sha256:digest: check a pinned image report",
            "--output report.json / --sarif image.sarif: export imported image findings",
            "claude-security --input report.json: upload Claude Code Security findings to Skylos Cloud (--no-upload keeps them local)",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos compare [path] --against <report>",
        "desc": "Measure Skylos beside an incumbent scanner without replacing it",
        "details": [
            "--against: SARIF, Sonar issues JSON, or normalized findings JSON",
            "--skylos-results: reuse an existing Skylos JSON report instead of scanning",
            "--confidence/--exclude: tune the local Skylos scan profile",
            "--sca: add bounded exact-pin OSV signals (category-limited)",
            "default profile: no secret-file traversal, registry lookup, or SCA network calls",
            "--external-revision/--skylos-revision: bind reports that lack provenance",
            "--format text|json: print a concise scorecard or machine-readable report",
            "-o/--output: write the full comparison report as JSON",
            "--upload: opt in to a project-bound Cloud receipt and scorecard",
        ],
        "group": "Utility",
    },
    {
        "name": "skylos provenance [path]",
        "desc": "Read recorded agent attribution and declared commit associations",
        "group": "Utility",
    },
    {
        "name": "skylos commands",
        "desc": "List command families and canonical subcommands",
        "group": "Utility",
    },
    {"name": "skylos tour", "desc": "Guided tour of capabilities", "group": "Utility"},
]

# NOTE: MUST UPDATE this list when adding new commands to cli.py

# The common path, shown first by `skylos --help` and `skylos commands`.
START_HERE = (
    (
        "skylos setup",
        "Once per repository: connect Claude Code and Codex to Skylos, install "
        "their hooks, let Done run your tests, add the pull request check and map the code.",
    ),
    (
        "skylos open",
        "Every day: one page with the diagram of your code, what changed in plain "
        "English and what it affects, and every check run.",
    ),
    (
        "skylos . -a",
        "Run all checks: dead code, security, secrets, quality and dependencies.",
    ),
    (
        "skylos cloud",
        "Run all checks, upload the findings (not the repository) and see "
        "this branch's gate on Skylos Cloud.",
    ),
)

MORE_COMMANDS = (
    (
        "skylos done --base main",
        "What your coding agent runs when it finishes: runs the tests and flags "
        "deleted tests, loosened CI and test-only shortcuts.",
    ),
    (
        "skylos . --type-check",
        "Include diagnostics from the project's installed type checker.",
    ),
    (
        "skylos . --profile",
        "See slow scanner phases and functions.",
    ),
    (
        "skylos verify [PATH]",
        "Find AI-code mistakes in source and Python working changes; no LLM.",
    ),
    (
        "skylos suite [DIRECTORY]",
        "Build a combined repo report; dependency checks can use the network.",
    ),
    (
        "skylos defend [DIRECTORY]",
        "Report supported LLM integration guardrails; gating is opt-in.",
    ),
    (
        "skylos clean [PATH]",
        "Preview or interactively apply Python import/function cleanup.",
    ),
    (
        "skylos preflight [ARTIFACT]",
        "Check a local built GPU artifact against the declared fleet; OCI is UNKNOWN.",
    ),
    (
        "skylos secrets-history [PATH]",
        "Scan local Git commit history for stored credentials.",
    ),
    (
        "skylos image scan IMAGE…",
        "Find container vulnerabilities in a pinned remote image.",
    ),
)


def _command_table(rows):
    from rich.table import Table

    # One command width for every section, so the descriptions line up.
    width = max(len(command) for command, _ in START_HERE + MORE_COMMANDS)
    table = Table(show_header=False, box=None, padding=(0, 2), pad_edge=False)
    table.add_column("Command", style="bold", no_wrap=True, min_width=width)
    table.add_column("Use it for")
    for command, purpose in rows:
        table.add_row(command, purpose)
    return table


def print_command_overview(console):
    console.print(f"\n[bold cyan]Skylos[/bold cyan] [dim]v{skylos.__version__}[/dim]")
    console.print("[bold]Start here[/bold]\n")
    console.print(_command_table(START_HERE))
    console.print("\n[bold]More commands[/bold]\n")
    console.print(_command_table(MORE_COMMANDS))
    console.print(
        "\n[bold]Keep these three separate:[/bold] "
        "[cyan]verify[/cyan] scans source and models Python changes; "
        "[cyan]preflight[/cyan] statically reads a local GPU artifact; "
        "[cyan]image scan[/cyan] asks installed Trivy to scan a remote image."
    )
    console.print(
        "\n[dim]Optional paths and directories default to the current directory. "
        "Preflight may omit ARTIFACT only when .skylos/release.json declares it.[/dim]"
    )
    console.print("[dim]Command details:[/dim] [bold]skylos <command> --help[/bold]")
    console.print("[dim]Source-scan flags:[/dim] [bold]skylos PATH --help[/bold]")
    console.print("[dim]All commands:[/dim] [bold]skylos commands[/bold]")
    console.print("[dim]Report a problem:[/dim] [bold]skylos feedback[/bold]\n")


def print_flat_commands(console):
    from rich.table import Table

    console.print("\n[bold]Start here[/bold]\n")
    console.print(_command_table(START_HERE))

    table = Table(
        title="[bold cyan]All commands[/bold cyan]",
        show_header=True,
        header_style="bold",
        border_style="dim",
        pad_edge=True,
    )
    table.add_column("Command", style="bold")
    table.add_column("Description", style="dim")
    table.add_column("Group", style="yellow")

    group_order = (
        "Start here",
        "Core Analysis",
        "Skylos Cloud",
        "CI/CD",
        "AI review",
        "Coding agents",
        "AI app safety",
        "Release",
        "Account",
    )
    for cmd in sorted(
        COMMANDS,
        key=lambda c: (
            group_order.index(c["group"])
            if c["group"] in group_order
            else len(group_order),
            c["name"],
        ),
    ):
        table.add_row(
            escape(cmd["name"]),
            escape(cmd["desc"]),
            escape(cmd["group"]),
        )

    console.print()
    console.print(table)
    console.print(
        "\n[dim]Family details:[/dim] [bold]skylos <family> --help[/bold]"
        "  [dim]Removed:[/dim] [bold]skylos run[/bold], [bold]skylos city[/bold]"
    )
    console.print("[dim]Report a problem:[/dim] [bold]skylos feedback[/bold]")
    console.print()
