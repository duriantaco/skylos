# Read a Done receipt

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

```bash
skylos done receipt
```

Start with the verdict, the command that ran and any skipped checks.
A pass confirms the configured blocking checks. For business acceptance,
test the requirements independently. If the suite never checks a reversal,
even [replaying the original fixtures](fixtures.md) leaves that rule untested.

## When a check fails

- **FAIL** — Read the findings and the suggested fix. For failing tests,
  [check which failures also happened on the base](base-failures.md).
- **UNFINISHED** — If the test command produced no results, read the last
  output line on the receipt. A missing plugin or dependency can prevent
  collection. [Check the command and JUnit settings](settings.md#test-results).
- **Review the diff** — `skylos done map --base origin/main` shows changed
  functions, their callers and removed security checks. Add `--map` to a
  Done run to [show the map](../change-map.md) after the verdict.

## Security and package findings

- **SKY-S101** checks added lines for [secrets](../secret-scanning.md).
  A suppression in the same change won't hide a secret. Public keys,
  certificates, named digests, contract addresses, share links, URL slugs
  and references to secrets stored elsewhere are excluded.
- **SKY-L021** flags [removed security controls](../../dictionary.md#logic-and-ai-code-mistakes-sky-l).
  Check whether the affected code still enforces the same protection.
- **SKY-D222, SKY-D223 and SKY-D225** check [added imports and dependencies](../../dictionary.md#ai-defects).
  Verify the package name, version and declaration. An import that can't
  be tied to a declared package stays advisory.

## Where to find a result

| Location | Contents |
|---|---|
| `.skylos/receipts/latest.json` | Most recent result |
| `.skylos/receipts/<head>-<base>.json` | Last result for this comparison |
| `.skylos/receipts/history/` | Last 50 runs, including earlier failures on the same commit |
| `skylos open` → **Pipeline** | Last 30 runs by stage |
| GitHub Actions job summary | Markdown receipt with the same fixes as the text output |

Git ignores the receipt directory. The [generated workflow](ci.md)
also posts failing and unfinished blocking checks, their findings and
fixes, and changed lines without tests in the PR comment.

The receipt names the client from `--agent CLIENT` when set. Otherwise
it reports `claude-code`, `codex`, `check-button` for **Check this change**
in `skylos open`, or `unknown`.

For failing tests, `failure_origins` records the base, whether the rerun
happened, any reason it couldn't run, its duration and whether
`allow_preexisting_failures` applied. It includes counts and each test's
label and reason or base failure message. Readers of the v1 contract and
Skylos Cloud currently ignore this field.

## Check protected path coverage

The JSON `protected_paths` section names the trusted `manifest_file`, if any,
and the combined `limit` and `glob_limit`. It counts the distinct valid
paths Done could read, including defaults. `requested` equals `effective`
plus `omitted`. Invalid entries count separately under `invalid`. When a
file cannot be read, its entries cannot be counted. Check `complete` and
`reasons` even if `omitted` is zero.

`omitted_paths` lists up to 100 omitted entries. An entry longer than 512
characters is left out of the sample. `omitted_truncated` counts all unlisted
omissions. To reproduce `omitted_digest`, hash every omitted normalized
path in policy order with SHA-256, encoding each path as UTF-8 followed by
one zero byte. The digest is null if there are no omissions.

## Upload to Skylos Cloud

On a clean branch with committed Done settings, `skylos cloud` attaches the
receipt for the current commit or runs Done first. The [GitHub App workflow](../skylos-cloud.md)
pairs the receipt with static PR summaries in **Change evaluation**.

To attach a specific receipt to a scan of the same commit, run both commands
from a clean checkout.

```bash
skylos done --base origin/main
skylos . --upload --done-receipt .skylos/receipts/latest.json
```

Upload rejects a different commit, uncommitted changes or a checkout that
changed after the receipt was written. The CLI checks again when preparing
the upload. It uses the checked-out commit ahead of the CI event SHA,
which can name a merge commit. The event SHA stays in CI metadata. An
explicit `SKYLOS_COMMIT` takes priority and must match the receipt.

A receipt includes summaries and finding locations. The attached scan may
also contain source snippets. Cloud signatures authenticate the stored
report and uploader. GitHub OIDC identifies the workflow. Neither proves
that the reported tests ran.
