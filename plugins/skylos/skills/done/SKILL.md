---
name: done
description: Run Skylos Done to check whether a change is ready to ship, including running tests, detecting weakened checks and reviewing the resulting receipt.
---

# Check a change before handoff

Skylos Done executes project tests. Use it only in a trusted checkout or
when the user has authorized running that project's code. For a request to
read the last run, use `skylos done receipt` and identify it as historical.

From the repository root, run the local CLI.

```sh
skylos done --format json
```

With pending edits this checks the working tree against HEAD. With a clean
tree it compares branch commits to the target branch. For a PR, pass
`--base` with the actual target ref to include the full change.

Report the base, test command, results and any blocked or unfinished checks.
Read the individual checks too. Advisory failures can accompany a pass.
Exit 0 means pass, 1 means a check failed or remained unfinished, and 2 means
the check could not run. Include the receipt path when available. Never
substitute an earlier receipt for a fresh result or skip tests to pass.
