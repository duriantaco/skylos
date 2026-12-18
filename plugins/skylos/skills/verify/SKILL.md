---
name: verify
description: Check a Git diff with Skylos for broken imports and invalid calls to local APIs. Use for edits or a branch review without running project tests.
---

# Verify changed lines

For staged, unstaged and untracked work, run the local CLI from the Git root.

```sh
skylos verify . --diff HEAD --format json
```

For a branch review, use the merge base with the requested target in place
of `HEAD`. Check that the base exists and that the diff covers the requested
work. If there are no changes, say so.

Dependency checks may query public package registries. For offline work or
private package names, add `--no-dependency-hallucinations` and mention the
reduced coverage.

Report the base, verdict and concrete findings with file and line numbers.
Distinguish a failed check from an incomplete comparison. Check the reported
coverage before making claims about behavior or external APIs. A clean
static check does not establish that the test suite passed.
