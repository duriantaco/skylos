# Code left without callers

[Done gate](../done-gate.md) / [Checks](../done-gate.md#checks)

Done compares production callers before and after the change. A helper
can lose its last caller even if the PR never touches the helper's file.
Check the call site before deleting anything. A framework or an external
consumer may still use the code.

| Rule | What changed | Where to look |
| --- | --- | --- |
| SKY-A135 (MEDIUM) | Existing code lost its last production caller. | The removed call or import, such as `return price_label(total)` in `app/checkout.py`. |
| SKY-A136 (LOW) | New code has no callers, or all its callers are unused. | Where the new helper should have been called. |
| SKY-A137 (LOW) | Only tests call the new code. | The test named in the finding and the production path it should exercise. |

These rules cover functions, methods, classes and JS/TS files. An existing
function that now has only test callers gets SKY-A135.

## Choose which rules block

All three rules **advise by default**. To block SKY-A135 and SKY-A136, use
these [settings](settings.md) on the trusted base.

```toml
[tool.skylos.done]
branch_orphans_block_rules = ["SKY-A135", "SKY-A136"]

[tool.skylos.done.checks]
branch_orphans = "block"
```

The list shows the default. Add `"SKY-A137"` to include new code used
only by tests. Uncertain findings always stay advisory.

## Find the edit that removed a caller

SKY-A135 gives the line number in the current file and quotes the old line.
It names deleted files and says “lost its last import” for an import alone.
If the remaining callers themselves became unused, there may be no removed
line to quote.

Done uses Python's syntax tree for references in the base file. In other
languages it looks for the name on removed lines and skips comments,
strings and declarations of that name.

A definition counts as new if its declaration line is new, its name occurs
on no removed line and less than 80% of its body comes from unchanged
lines or lines removed elsewhere. Done compares moved definitions with
the same name on the base when possible.

## Why a symbol was skipped or marked uncertain

- **Already unused** code is outside the check. For files unused on both
  sides, Done still checks individual symbols.
- **Excluded** definitions include tests, fixtures, generated code, framework
  roots, entry points and exported APIs recognized by `skylos .`.
- **Not judged** means the name occurs in an unparsed file or in a possible
  caller outside the analysis, such as a template, configuration file or
  build script. A decorator like `@app.route(...)` or `@receiver(signal)`
  may also register the symbol. Plain wrappers like `@login_required` or
  annotations like `@Override` do not trigger this exception. The summary
  names symbols that lost callers but could not be judged.
- **Uncertain** SKY-A135 advice can appear when a removed line used a
  symbol the analyzer would normally leave undecided, such as a helper
  with a common name. Done omits uncertain new code.

Done can miss a definition renamed just as it lost its last caller. Java
overloads share one identity. A call to any overload keeps it live.
Module-level constants, variables and imports are outside this check.
Rust `#[cfg(test)]` modules inside source files still count as callers.

## Coverage and cost

Done runs the `skylos .` dead-code engine at confidence 75 or higher on
private copies of the base and working tree, including uncommitted and
untracked changes. It excludes test files and executes no project code.
A final grep check removes candidates with a use and any candidates they
reference. A recursive call or doctest inside a definition does not count.

- Java covers private and package-private members, Kotlin private members
  and Go unexported functions. Without `skylos-go` the check is unfinished
  when the change touches Go files.
- Done skips repositories above 20,000 files or 128 MB of source after
  default exclusions. Files above 2 MB, symlinks and submodules are excluded
  on both sides. Done lists up to 200 findings.
- Advice and shadow runs can reuse `.skylos/cache/done-orphans/` by base
  commit and Skylos version. Local writers can change this cache. Blocking
  runs always rebuild the base from Git objects and refresh the cache.
- The receipt records `base_seconds`, `head_seconds`, `base_cached` and
  `files_analyzed`.
