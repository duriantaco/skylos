---
name: scan
description: Scan a project or folder with Skylos for dead code, security issues and exposed secrets. Use for a static scan or to triage Skylos findings.
---

# Scan with Skylos

Run from the project root with the installed Skylos CLI. Replace the dot with
the requested path when the user wants a narrower scan.

```sh
skylos . --danger --secrets --format json --no-upload
```

For dead code alone, omit `--danger --secrets`. Keep the scan static. Avoid
tracing, auto-fixes and running project code as part of this scan.

If worker startup fails despite free disk space, retry the same command
with `SKYLOS_JOBS=1` set for that invocation.

Read the JSON even on exit 0, which can include findings. Note any skipped
files or incomplete analysis. Report the highest
priority findings first, with the rule, file, line and evidence. Redact
secret values. Before recommending removal, check callers, exports, framework
registration and dynamic references. Leave uncertain candidates for review.
