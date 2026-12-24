# Change map (`skylos done map`)

A coding agent can write a pull request faster than a person can read it. The
change map shows what the change touches, so you know where to look first.

For every changed Python or TypeScript/JavaScript function, method and class it
lists:

- the old and new code
- the calls it added and removed, and calls that only moved into a helper
- who calls it, with the line, and whether that caller was updated in the same change
- removed security checks: auth calls, auth decorators, and inline 401/403 responses
- signature changes, marked breaking or compatible, checked against each
  untouched caller's actual arguments
- changed class settings and module values, and the code that reads them
- functions moved to another file or class, so a move doesn't look like new code

For Go, the map shows changes to functions, receiver methods, structs and
interfaces. It follows direct calls in the package and uses `go.mod` for
imports. Callers in `*_test.go` appear separately from production callers.
Signature checks use argument counts. Build constraints, type checking,
interface dispatch and changes to expected answers in Go tests are outside
the map's scope.

Then it sorts every change into four sections: read first, read, skim, and
skip. Skip holds only changes whose logic Skylos can prove is the same.

The map is computed from the code, not written by a model: the same commit
always gives the same map. It reads Git objects locally, runs none of the
project's code and makes no network requests.

```bash
skylos done map                          # uncommitted changes, compared with HEAD
skylos done map --base origin/main       # a pull request, compared with its merge base
skylos done map --format markdown        # for a PR comment or job summary
skylos done map --format json            # for a review agent or script
skylos done map --check-doc-links        # check relative document and asset links offline
skylos done --base origin/main --map     # the done verdict, then the map
```

Exit codes: `0` the map was shown, `2` it could not be built (for example,
the base ref does not exist or the path is not a Git repository). A map never
fails a build: it has no verdict.

## Documentation and assets

Tracked changes in directories excluded by the change map still appear in
`coverage.excluded`. The summary shows the count and sample paths. These
files do not enter the symbol graph. Untracked files in excluded directories
stay outside the inventory.

The map lists Markdown, reStructuredText and AsciiDoc separately from source
files. PDFs, images and fonts appear as assets. The terminal, Markdown report
and PR comment identify the files and whether each was added, modified or
deleted. The comment folds the list. A PDF entry records a file change only.
It says nothing about the PDF's contents or whether it matches another file.

For Markdown, Skylos maps changed lines on both sides of the Git diff to the
nearest preceding top-level CommonMark heading. Both ATX and setext headings
work. Headings inside examples, quotes or lists do not start sections. Edits
above the first heading have level zero. This includes an opening YAML mapping
between `---` lines, as used by [MyST](https://mystmd.org/guide/frontmatter)
and [Jekyll](https://jekyllrb.com/docs/front-matter/). Base line numbers identify sections
visible only on the old side. Matching titles are folded for display. The JSON
keeps both sets of coordinates. A new title does not prove a rename.

Section mapping reads up to 100 changed Markdown files in path order, up to
1,000,000 bytes per side. An unavailable section map has a warning. Each side
lists up to 200 touched sections and the record indicates truncation. Compact
views show up to ten files and five section entries per file.

Use `--check-doc-links` to check relative CommonMark links and images in the
current version of each changed Markdown file, including unchanged paragraphs.
The check compares distinct document and asset targets with the Git inventory,
including untracked, non-ignored paths. It resolves relative paths and URL
escapes locally. It does not fetch URLs, follow links, check fragments, parse
HTML or resolve site routes. A missing path can be a build output. JSON includes
the number checked and up to 50 missing targets per file with the start of the
containing block. This check has no gate verdict.

Git's current `linguist-generated` attribute adds a label, including for
deleted paths. An unset attribute or a value of `false` or `0` removes the
label. A lookup failure produces a warning. The label can overlap any category
and never removes a file from analysis or test coverage. A generated source file
that fails to parse still appears under `unparsed`.

## Example

A change drops the login check from `charge` and adds a required `currency`
parameter, while `checkout` in another file still calls `charge(user, 10)`:

```text
$ skylos done map
Skylos change map
base 0980af2b → working tree · 1 production symbol(s) changed · 0 test symbol(s) · 1 flagged
Review: 1 to read first. 3 of 3 changed lines need reading.
Coverage: Python only; callers up to 3 levels; dynamic calls not modeled; tests not run.

READ FIRST
  1. charge  modified  FLAGGED  app/billing.py:4
     Why: stopped calling app.auth.require_login; breaking signature change, 1 caller(s) not in this change; reached by 1 caller(s)
     Removed security checks: app.auth.require_login
     Signature: (user, amount) → (user, amount, currency)
     Stopped calling: app.auth.require_login
     Called by: checkout app/api.py:5
```

`--format markdown` prints the same map with the before and after code of each
"read first" symbol in a collapsed block, sized for a pull-request comment
(at most 60,000 characters).

## Sections

The first line under the header counts what a person has to read, for
example `Review: 3 to read first, 2 to read, 4 to skim, 2 to skip (same logic,
proven). 8 of 24 changed lines need reading.` Changed lines are counted inside functions and classes, and a
move is counted once.

| Section | What is in it |
|:--|:--|
| Read first | Every flagged change, plus the three highest-risk other changes that need reading. Risk counts removed security checks, risky new calls, callers not updated, breaking signatures and how many callers reach the symbol. |
| Flagged | A mark on a "read first" entry. See [What gets flagged](#what-gets-flagged). |
| Module values changed | Changed module-level constants and the functions that use them. |
| Read | Every other change in logic and all new code, one line each: calls added and removed and the caller count. Code whose tests had their expected answers changed in the same change is always here or in read first, with the changed answers. |
| Skim | The same edit made in three or more places (the first one is under read, the rest point to it), code removed with nothing in the repository still calling it, code moved unchanged to another file or class, and docstring-only changes whose docstring may be shown while the program runs: decorated functions (CLI help, API docs), doctests, and classes with a base class or their methods. |
| Skip: same logic, proven | Python code where only the docstring changed or only local variable names changed; code whose text is unchanged and whose only difference is that functions it calls moved, unchanged, to another module. A class counts when only its own docstring changed and none of its methods need reading. |
| Tests | Changed test functions, by name. |

## When skip is allowed

Skylos skips a change only when it can prove the logic is the same, and errs
toward "read". It does not skip when:

- the change also edited the expected answers of that function's tests;
- the function reads its own local names while it runs (`locals()`, `vars()`,
  `eval`, `exec`, `sys._getframe`, `inspect.currentframe`, `f_locals`), or the
  rename touches a nested function, class or lambda;
- the file reads docstrings while it runs (`__doc__`, `getdoc(`, PLY or
  docopt imports), or the function is named like a PLY rule (`p_...`, `t_...`);
  these go to read;
- the code moved: even unchanged code changes its import path when it moves, which can rename an API schema, a task or a pickled class, or break a `mock.patch` target, so moves go to skim (counted once, at the new place; moved code that also changed is read there);
- the change removes a special method Python calls on its own, such as `__aenter__` or `__eq__` (these go to read);
- moved code reads a name (a constant, a helper) that its new module does not define or import: the move goes to read with that reason, and code calling it is not skipped either;
- the change is flagged.

A docstring read by code in another file (for example a plugin registry that
calls `inspect.getdoc`) is not detected.

## What gets flagged

A flag means a person should read the change before it merges. A production
symbol is flagged when the change:

- removes a security check (a call or decorator named for auth, permission,
  login, CSRF and the like, or an inline 401/403 response), or replaces an
  inline access check with a different one
- adds a risky call: shell commands (`subprocess`, `os.system`,
  `child_process`), code evaluation (`eval`, `exec`, `new Function`, `vm`),
  file deletion, unsafe deserialization (`pickle`, `yaml.load`), network
  requests, environment reads, or `dangerouslySetInnerHTML`
- deletes a function that other code still calls
- leaves a function's text unchanged while its calls now resolve to different
  functions (for example, an imported auth check replaced by a local function
  with the same name)
- changes a signature so a caller outside the change breaks, or adds an
  optional parameter that callers outside the change now silently default
- changes a security setting on a class (`permission_classes`,
  `authentication_classes` and similar)
- removes a validation rejection (`raise ValueError(...)`,
  `throw new ValidationError(...)` and similar)

Moved code and test code are never flagged.

## JSON

`--format json` and the MCP tool return the same object (`schema_version` 1):

| Key | Meaning |
|:--|:--|
| `base_commit` | The commit compared against. The other side is the working tree, including uncommitted and untracked files. |
| `symbols` | One entry per changed function, method or class, riskiest first. |
| `read_first` | Symbol ids to read first, in order. Same as `review.buckets.read_first`. |
| `review` | `buckets` (`read_first`, `read`, `skim`, `skip`: symbol ids), `counts` and `lines` per bucket, `total`, `total_lines`, and `test_edits` (expected answers the change edited, by function name). |
| `flagged` | Symbol ids that are flagged. |
| `groups` | Same-shape changes: `status`, `calls_added`, `calls_removed`, `members`. |
| `module_changes` | Changed module values with `file`, `line` and `used_by`. |
| `coverage` | Each tracked change appears once in `mapped`, `unparsed`, `documentation`, `assets`, `excluded` or `not_mapped` (other paths, including unsupported source and configuration). `generated` is a separate annotation. Also includes `attribute_warning`, `languages`, `caller_depth`, `reach_is_lower_bound` and `notes`. |
| `file_review` | Documentation and asset records with `file`, `kind`, `status`, optional `sections.before` and `sections.after` with heading line, level and title, optional `links`, and any `warning`. |

Each symbol has:

- identity and status: `id` (`file::name`), `file`, `name`, `full_name`,
  `kind`, `status` (`added`, `modified` or `deleted`), `is_test`
- code: `before` and `after`, each with `start`, `end`, `signature`, `code`
  (up to 400 lines) and `truncated`
- moves: `moved_from`, `moved_to`
- calls: `calls_added`, `calls_removed`, `calls_moved`, `calls_retargeted`,
  `security_removed`, `guards_replaced_by`, `risky_calls_added`, `rejections_removed`
- signatures: `signature_changed`, `signature_change` (`breaking` or
  `compatible`), `new_optional_params`
- callers: `callers` (each with `name`, `file`, `line`, `in_change`, `is_test`),
  `possible_callers`, `callers_not_updated`, `test_callers_not_updated`,
  `breaking_callers`, `still_referenced_by`
- values: `values_changed`
- risk: `binding_changed`, `reach`, `lines_changed`, `risk`, `reasons`
- review: `verdict` (`new`, `removed`, `changed`, `changed_binding`,
  `same_moved`, `same_docs`, `same_renamed`, `same_callee_moved`),
  `verdict_text`, `same_logic`,
  `review` (the bucket; `null` for test code), `review_why`, `test_evidence`

`possible_callers` are calls to a method with the same name on an object
whose type Skylos could not prove. They are a guess: they never count toward
a flag.

## In the agent loop

The MCP server exposes the map as the `change_map` tool (`path`, `base`). A
review agent can read it before it reads the diff. It needs no Skylos API key,
has no daily limit and costs no credits: the map is built on your machine and
nothing is sent to Skylos Cloud.

`skylos done --map` prints the map after the done verdict in text and
markdown output. It never changes the verdict, the receipt or the exit code.
For JSON, run `skylos done map --format json` separately.

## On the pull request

The workflow from `skylos cicd init` saves the map in the Skylos Done job.
The PR comment shows up to three **Read first** entries as
`file:line · symbol · why`. It omits the section when the map has no entries
to prioritize. The full map in the Done job summary lists files it could
not map or parse. Only test evidence can put a line under **Not checked by
tests**.

## Not yet

- Languages: Python, Go and TypeScript/JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`,
  `.mjs`, `.cjs`, `.mts`, `.cts`). The map lists Markdown and assets separately.
  Unsupported file types appear under `coverage.not_mapped`.
- Callers are searched in files that mention a changed name, up to 3 levels.
  Dynamic calls, callbacks, registries and injected dependencies are not
  followed.
- Tests are not run. Tests are matched to changed code only by function name,
  to spot expected answers that changed. To check that tests cover the
  changed lines, use `skylos done` (SKY-A120).
- React props: a renamed or removed destructured prop is not compared with
  the JSX that passes it.
- A deleted filter or check whose names say nothing about security (for
  example, a `where` clause that hid other users' rows) is listed but not
  flagged.
- A breaking change to a public function is not flagged when every caller
  inside the repository was updated in the same change.
- Logic errors inside a function are not detected: the map shows the change,
  it does not judge it.
