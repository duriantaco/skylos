# What leaves your machine

Skylos scans run on your machine. This page lists every network request the
CLI and the MCP server can make, what triggers each one, what it sends, and how
to turn it off. Skylos has no analytics, usage tracking or heartbeat. Its one
version lookup reads the public PyPI record and sends nothing about you or
your project; it is listed under [Other hosts](#other-hosts).

## The rule

**Skylos sends nothing to Skylos Cloud unless the command or flag you ran says
it talks to Skylos Cloud.** Those are `skylos cloud`, `--upload`, `skylos login`,
`skylos whoami`, `skylos project`, `skylos sync`, `skylos credits`,
`skylos upload`, `skylos ingest claude-security`, `skylos verify-verdict`,
`skylos feedback` (a form it opens in your browser), and the `--verify` scan
option.

A token on its own is not consent. `SKYLOS_TOKEN`, a saved `skylos login` or a
CI OIDC token never makes a command upload a scan, findings or a run summary.

`--ai-review` and `--verify-security` never send anything to Skylos Cloud by
themselves; they talk to your own model provider, and `--ai-review` also to
Jev when `TYPESAFE_API_KEY` is set (see [Other hosts](#other-hosts)). The
verdicts reach Skylos Cloud only with `--upload` or `skylos cloud`.

Three things contact Skylos Cloud without one of those commands or flags. None
of them sends source code, file paths or findings:

| What | Request | Sends | Turn it off |
|:---|:---|:---|:---|
| A scan (`skylos .`, `skylos agent scan --changed`, `skylos agent audit`) while a token can be found | `GET /api/sync/rules`: downloads your project's Cloud custom rules | your token | set `SKYLOS_CUSTOM_RULES='[]'` (or to your rules as JSON), or remove the token (see below). `--no-upload` does not stop it |
| `skylos doctor` in text mode while a token can be found | `GET /api/credits/balance` | your token | `skylos doctor --format json` |
| The MCP server started with `SKYLOS_API_KEY` | `GET /api/sync/whoami` at start and every 15 minutes; `POST /api/credits/deduct` with the tool's credit key for each call of the scan tools (`analyze`, `security_scan`, `quality_check`, `architecture_check`, `health_score`, `secrets_scan`, `provenance_scan`), which cost 0 credits, and for each `remediate` run right before its first model call (0 credits; not sent for dry runs, refused calls or runs with nothing to fix) | your API key, the credit key | start the server without `SKYLOS_API_KEY` (local-only mode). It uses `SKYLOS_CLOUD_URL`, not `SKYLOS_API_URL` |

"A token can be found" means `SKYLOS_TOKEN`, a saved login in
`~/.skylos/credentials.json`, or, in a CI job that grants an OIDC token (for
example GitHub Actions with `id-token: write`), an OIDC token Skylos first
requests from the CI provider. The workflow `skylos cicd init` writes grants
`id-token: write` only to its upload job.

## Agent-run summaries

`skylos agent scan`, `skylos agent verify`, `skylos agent remediate` and
`skylos agent remediate --standards` (cleanup) send a run summary to Skylos
Cloud **only when you add `--upload`** to that command. Without `--upload`
they make no request to Skylos Cloud, even when a token is present.

With `--upload`, Skylos sends one `POST /api/agent-runs` request with your
token in the `Authorization` header and this JSON body. Nothing else: no
source code, file paths, finding text, prompts or model output.

| Field | Value |
|:---|:---|
| `command` | `scan`, `verify`, `remediate` or `cleanup` |
| `summary` | counts for that command (below) |
| `model` | the model name you chose, e.g. `openai/gpt-4.1` |
| `provider` | the model provider, e.g. `openai` |
| `duration_seconds` | how long the run took |
| `commit_hash` | `SKYLOS_COMMIT`, else the checked-out commit, else the CI commit, else `unknown` |
| `branch` | `SKYLOS_BRANCH`, else the CI branch, else the checked-out branch, else `unknown` |
| `actor` | `SKYLOS_ACTOR`, else the user your CI system reports (e.g. `GITHUB_ACTOR`), else the author name on the `HEAD` commit, else `null`. Never your operating-system user name |
| `status` | `completed` |

`summary` holds only these counts:

| Command | `summary` keys |
|:---|:---|
| `agent scan` | `total`, `reviewed`, `static_only`, `llm_only`, `both` |
| `agent verify` | `total_findings`, `verified_true_positive`, `verified_false_positive`, `entry_points_discovered`, `llm_calls`, `elapsed_seconds` |
| `agent remediate` | `total_findings`, `fixed`, `failed`, `skipped`, `pr_url` (the pull request URL when `--auto-pr` opened one, else `null`) |
| `agent remediate --standards` | `total_items`, `applied`, `reverted`, `skipped`, `total_analyzed_files` |

`skylos agent scan --upload` also uploads the scan report when it has
findings, the same way `skylos . --upload` does.

## Skylos Cloud commands and flags

`SKYLOS_API_URL` changes the Skylos Cloud address for all of these (the MCP
server uses `SKYLOS_CLOUD_URL`).

| Command or flag | Requests | Sends |
|:---|:---|:---|
| `skylos login` | opens skylos.dev in your browser, receives the token on a `127.0.0.1` callback, then `GET /api/sync/whoami` | your token |
| `skylos feedback` | none from the CLI. It opens `https://skylos.dev/feedback` in your browser (with `--github`, GitHub's new-issue form); `--print` only prints the address | the page address carries the Skylos version, OS, Python version, the rule ID given with `--rule` and, if a command failed in the last 24 hours, that command with paths and secrets masked and its exit code, so loading the page sends them to skylos.dev (or GitHub). Your message is sent only when you press Send. `SKYLOS_FEEDBACK_CONTEXT=0` stops recording failed commands |
| `skylos whoami`, `skylos project use`, `skylos project status` | `GET /api/sync/whoami` | your token |
| `skylos sync connect`, `status`, `pull`, `setup`, `upgrade` | `GET /api/sync/whoami`, `/api/sync/config`, `/api/sync/suppressions` | your token |
| `skylos credits` | `GET /api/credits/balance` | your token |
| `skylos . --upload`, `skylos upload --retry`, `skylos debt --upload`, `skylos suite --upload`, `skylos defend --upload` | `GET /api/sync/whoami`; `GET /api/report/contract` (no token; `SKYLOS_UPLOAD_CONTRACT_CHECK=0` skips it); `POST /api/report`, or `/api/report/init`, an upload to the signed storage URL Cloud returns, and `/api/report/complete` | the scan report. With `--sca` (or `-a`) the report also carries the dependency inventory (ecosystem, package name, version, direct/dev, repository-relative manifest path; at most 10,000 packages) and the supply-chain posture (check ids, pass/fail status, short details, repository-relative paths), which Skylos Cloud uses to alert you when a package you use is later reported as malware. `--no-upload` overrides `--upload` |
| `skylos . --upload` with no token in an interactive terminal | starts `skylos login` first | as `skylos login` |
| `skylos cloud` | as `skylos . -a --upload`. With no token it starts `skylos login` before the scan in an interactive terminal, and outside CI without a terminal it stops before the scan | the scan report; `-a` also makes the OSV dependency lookups below |
| `skylos compare --upload` | `POST /api/shadow/reports` | the comparison report |
| `skylos agent scan --upload` | the report upload above (when there are findings), then `POST /api/agent-runs` | the scan report; the run summary above |
| `skylos agent verify --upload`, `skylos agent remediate --upload`, `skylos agent remediate --standards --upload` | `POST /api/agent-runs` | the run summary above |
| `skylos . --verify` | `POST /api/verify` (Skylos Cloud decides what your plan allows; Free has a daily limit) | the scan findings to verify |
| `skylos ingest claude-security` | `POST /api/report` **by default** | the normalized Claude Code Security findings. `--no-upload` keeps them local |
| `skylos verify-verdict` without `--keys` | `GET https://skylos.dev/.well-known/skylos-verdict-keys.json` | nothing (public keys, no token). `--keys <file>` works offline |
| The workflow from `skylos cicd init` | its upload job runs `skylos sync pull` and `skylos cloud` (`skylos . --upload` when only dead code is checked) on pushes to the default branch. On pull requests to the default branch, `skylos cicd pr-policy` reads `GET /api/sync/config` and `/api/sync/rules`, and `skylos cicd pr-publish` makes the report upload above | the scan report. `skylos cicd init --no-upload` leaves these jobs out |

The opt-in [Cloud regression replay preview](./regression-replay-prototype.md#replay-on-a-pull-request-in-skylos-cloud)
attaches the selected test ID, source paths, commit and workflow identifiers,
digests, attempt outcomes and assertion line numbers to the PR scan. Cloud
keeps that bounded summary. Running `skylos done replay` locally prints its
report to your terminal.

When an explicit upload (`--upload` or `skylos cloud`) runs with
`--coverage-report` or `--duplication`, it also attaches bounded, source-code-free
`test_coverage` and `duplication` summaries (line counts, percentages, base
commit when `--code-health-base` or `--diff` is set, refactor-exemption counts,
and at most 10 uncovered file line lists or duplicate block ranges). Nothing is
sent without an explicit upload.

## Other hosts

Explicit scan uploads can also include up to 20 valid cleanup outcome receipts
from local cleanup history at the Git root and selected upload root. These carry
task/rule/attempt IDs, repository-relative paths, source hashes, scanner/config
digests, recorded revisions, test counts/status and rescan/rollback limits.
They exclude test commands, stdout, arbitrary errors, source excerpts and stored
model advice. Loading or uploading an old receipt never binds it to a later
commit. `skylos cleanup` itself does not upload a report; `--no-state` prevents
that cleanup operation from persisting a receipt. See [Cleanup](cleanup.md).

| Host | When | Sends | Turn it off |
|:---|:---|:---|:---|
| OSV (`api.osv.dev`) | dependency checks: `--sca`, `-a`, `--select SKY-SCA-*`, `--scan-publisher-changes`, config `sca_enabled` or required `sca` coverage, `skylos suite`, `skylos baseline --sca`, `skylos compare --sca` | package names and versions from your lockfiles and manifests | don't enable dependency checks |
| Public npm registry (`registry.npmjs.org`) | dependency checks with explicit `supply_chain.npm_registry_mirrors` policy; matches eligible lockfile integrity against public version metadata before OSV | eligible package names and versions; no mirror URLs, source code or registry credentials. Internal package patterns are excluded. Only the public endpoint is contacted, never the mirror | leave `npm_registry_mirrors` unset or empty; offline SBOM collection never makes these requests |
| FIRST EPSS (`api.first.org`), CISA KEV (`www.cisa.gov`), through ca9 | explicit `--sca-threat-intel` enrichment; dated observations are cached outside the scanned project | public CVE identifiers to FIRST; a public catalog request to CISA. No source code, package names, or credentials | leave out `--sca-threat-intel`; ordinary `--sca` does not enable these lookups |
| OSV (`api.osv.dev`), npm registry, PyPI, through Skylos and the `ca9` engine | the agent hook on package-install and lockfile-install commands (malware, release age, npm provenance); never for packages from a trusted or private registry or in `hooks_allow_packages` | the names and versions the command would install, or the public packages in the lockfile it reads | `SKYLOS_HOOKS_DISABLE=pre-bash`, or remove the hook |
| OSV (`api.osv.dev`), npm registry, PyPI, through Skylos and the `ca9` engine | the agent hook when the agent adds an MCP server (`claude`/`codex`/`gemini mcp add`, edits to MCP config files); `session-start` re-checking the MCP servers in this project's and your user agent configs, at most once per session or hour; `skylos agent harden` without `--offline` | the package name and version (or range) each server launches | `SKYLOS_HOOKS_DISABLE=pre-bash,pre-edit,session-start`; `skylos agent harden --offline` |
| GitHub API (`api.github.com`), through the `ca9` reachability library | during dependency checks, when a Python vulnerability names a GitHub fix commit | the commit URL, and your `GITHUB_TOKEN` if that variable is set. Responses are cached in `~/.cache/ca9` | don't enable dependency checks, or unset `GITHUB_TOKEN` for the scan |
| npm registry | `--scan-publisher-changes`, `--select SKY-SCA-NPM-PUB001` | package names | don't use those options |
| None: a local file | dependency checks save OSV's last good answers to `osv-answers.json` in `$XDG_CACHE_HOME/skylos` or `~/.cache/skylos`, used only when OSV cannot be reached | nothing leaves the machine; the file lists package names, versions and public advisories | delete the file, or run without `--sca` |
| None: a local file | explicit npm mirror verification caches public names, versions, integrity and verification timestamps for up to seven days in `npm-mirror-identities.json` under the same cache directory; repository-owned cache paths are refused | nothing leaves the machine; no private source URLs or credentials are stored | delete the file; leave `npm_registry_mirrors` empty to disable verification |
| deps.dev | `skylos sbom --license-lookup` | package names and versions | leave out `--license-lookup` |
| PyPI (`pypi.org`, `files.pythonhosted.org`), npm registry, Go module proxy, JSR | checks for packages that don't exist and made-up package APIs: `--ai-defects`, `-a`, config `ai_defects_enabled`; always in `skylos agent scan`, `skylos agent pre-commit`, `skylos baseline`, `skylos suite`, `skylos review` and `skylos verify` on a path; `skylos done` (the `unknown_imports` check, on by default as advice); the agent hook on package-install commands; MCP `validate_code_change` | package names (and ranged reads of public wheel files) | `skylos verify --no-dependency-hallucinations`; `unknown_imports = "off"` under `[tool.skylos.done.checks]`; MCP `check_dependencies=false`; remove the hook |
| PyPI (`pypi.org`) | the upgrade notice: `skylos doctor` in text mode, and a scan printed to a terminal, at most once a day (the answer is kept under `~/.cache/skylos`); never in CI, with JSON or other machine output, or when output is piped | an anonymous `GET /pypi/skylos/json`: no token, no project data, no installed version | `SKYLOS_NO_TELEMETRY=1` |
| The model provider you configure (default OpenAI) | `skylos agent ...` commands, `skylos cleanup --review`, `skylos . --ai-review`, `skylos . --verify-security`, `skylos debt --with-agent`, MCP remediation and verification tools | code excerpts and prompts; cleanup review also includes bounded task and static graph context. `--ai-review` and `--verify-security` send the flagged file (comments removed) and the rule's message, with your key | don't run LLM commands; `--base-url` on agent and cleanup review commands points them at a local model |
| `api.typesafe.ai` | `skylos agent verify --dead-code-review jev` or `jev-llm`, `--jev-precheck`, `--jev-judge`, `skylos agent scan --dead-code-review jev-llm`, `skylos . --ai-review`, with `TYPESAFE_API_KEY` set | the dead-code candidates to judge, and a bounded copy of your first-party source (at most 64 KB) | unset `TYPESAFE_API_KEY` |
| Your agent endpoint | `skylos agent test` | test scenarios. Only loopback addresses unless `--allow-remote` | — |
| `raw.githubusercontent.com` or the URL you give | `skylos rules install <pack or URL>` | nothing | — |
| Your container registry and the Trivy database | `skylos image scan` | registry credentials Trivy already has | — |
| GitHub, through `gh` and `git` | `skylos cicd review` (lists, creates and edits PR comments; reads `/user`); `skylos cicd risk-review` in a GitHub pull request job (reads PR reviews; adds or removes the `skylos:needs-human` label on the PR, creating that label in the repository once); `skylos agent remediate --auto-pr` (`git push`, `gh pr create`); the gate's push prompt after two confirmations | PR comments with findings; your branch | don't run those commands |
