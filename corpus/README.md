# Corpus Guard

This corpus checks that Skylos keeps valid framework code quiet and still
reports real findings beside it.

The fixtures are intentionally small and local, but each case is traced back to a reputable upstream project and a real framework pattern. That keeps CI fast and stable while still grounding expectations in real-world usage.

Acceptance rules:

- A corpus case must encode a stable semantic truth, not a style preference.
- The source pattern must come from an official project, official docs, or another highly trusted upstream library.
- The fixture must be minimal and isolate one runtime contract or one closely related pattern.
- If liveness depends on framework registration, the fixture must show real registration or real runtime use.
- Expectations must be explicit and binary, such as "`home` must not appear in `unused_functions`."
- Pair quiet controls with actual findings from the same pattern. An empty
  detector result must fail the real-finding side of the pair.
- Keep reporting policy separate from source liveness. `whitelisted` and
  `dead_code_abstentions` are evidence categories, not reported unused symbols.
- Avoid whole-project assertions and avoid gating on total finding counts.
- Prefer cases that protect common frameworks, must-not-miss hooks, and critical static-analysis edge cases.

## Current coverage

The [manifest](manifest.json) has 114 cases with 273 absence checks and 219
presence checks. These regression checks do not measure precision or recall
on unseen repositories.

### Framework cases

Each link opens a fixture. The manifest records the source and expected
findings. The [framework tests](../test/test_corpus_ci_framework_controls.py)
also check that the guard fails if a required finding disappears.

| Framework and example | Keep live | Still report |
| --- | --- | --- |
| Gunicorn [class paths](fixtures/gunicorn_worker_class/) and [aliases](fixtures/gunicorn_worker_alias/) | Selected worker, logger and request handler | Spare worker and unselected logger |
| Gunicorn [selection](fixtures/gunicorn_worker_selection/) and [thread override](fixtures/gunicorn_worker_override/) | Config settings and both possible logger branches | Overwritten or unselected classes, a hook-local path and a worker replaced by Gunicorn |
| Gunicorn [conditional settings](fixtures/gunicorn_worker_condition/) | Logger selected by a constant comparison | Other logger, unselected worker and synchronous worker replaced after parsing a quoted thread count |
| Django [private fields](fixtures/django_private_form_field/) and [lookalikes](fixtures/django_field_lookalike/) | A field instance declared on a form | Helpers returning text, a constructor returning text and attributes on a plain class |
| Django [name binding](fixtures/django_field_binding/) | An imported field subclass used on an inherited form | A replaced field and a call after rebinding the constructor |
| Django [form factory](fixtures/django_field_factory/) | Stable constructor and field decorated with `typing.final` | String attributes from a rebound constructor and a decorator that replaces a field class |
| Django [model lookup](fixtures/django_model_lookup/) | The method called on the retrieved object and its helper | Uncalled helper |
| Django [middleware](fixtures/django_registered_mixin/) | Hooks called by the inherited dispatcher | Bypassed hooks and unregistered middleware |
| Django REST framework [router](fixtures/drf_router/) | Mounted action and its helper | Uncalled helper |
| FastAPI [dependencies](fixtures/fastapi_dependency_alias/) | Imported dependency and injected parameter | Unread ordinary parameter |
| FastAPI [router loop](fixtures/fastapi_router_loop/) | Routes on included routers and the helper they call | Handler and helper on an imported but unmounted router |
| Celery [application imports](fixtures/celery_app_imports/) | Applications selected by launch commands | Unselected application bindings |

Run the two selection checks from [#1464](https://github.com/duriantaco/skylos/issues/1464)
with their unused controls.

```bash
python scripts/corpus_ci.py --case gunicorn-worker-class --case gunicorn-worker-selection \
  --case django-private-form-field --case django-field-lookalike
```

All 46 original absence-only cases now include real unused-symbol controls.
The always-false loop has a separate reachable-loop partner. A model/settings
case checks used classes beside unreferenced classes with the same framework
bases. Each fixture scans from its own temporary copy, including metadata inside
its declared directory, so neighbouring fixtures and regression tests cannot
keep its symbols alive. Fixture programs and frameworks are never executed.

The four model fixtures explicitly construct/read/serialize their models.
The serializer fixture uses a wrap serializer that delegates to normal field
serialization, so its field and model hooks both have a source-visible use path.
Uncalled methods inside an unused class are checked as grouped under the class;
separate constructed owners test standalone unused-method findings.

Two unreferenced helper functions remain in `dead_code_abstentions`, and a helper
in a test file remains `whitelisted`. Their source is still unreferenced; the
manifest records those existing reporting policies separately and also includes
actual unused-symbol findings. None is counted as a detector fix.

Two Python quality pairs cover blocking HTTP inside an async function
(`SKY-Q401`) and mutation of a shared mutable default (`SKY-L001`). Their
counterparts await an asynchronous request and allocate a fresh list per call.
They use the existing corpus runner and CI; all earlier cases and expected
answers are retained. Existing exception-handler cases remain in the
[quality benchmark](../benchmarks/quality/manifest.json).

These pairs use a location expectation such as:

```json
{"rule_id": "SKY-L001", "file": "app.py", "start_line": 1, "end_line": 1}
```

Place it in a category list under `expect.present` or `expect.absent`, alongside
existing symbol strings if needed. One finding must match all four fields.
The file is a canonical POSIX path relative to the case directory, and the
inclusive line range must exist in that source. Single-file cases can check
only that selected file. Unknown rule IDs, mistyped fields and invalid ranges
are rejected. Quality location checks also require enabled, recorded quality
analysis and positive language coverage. Malformed mapped finding locations
are unscored failures rather than passing absence checks.

Four additional Python test-quality pairs cover literal-true assertions, empty
test bodies, adjacent repeated checks over known plain values, and fixed sleeps
before an Event completion check (`SKY-L040`–`SKY-L043`). Controls retain runtime
assertions, asserting helpers, distinct checks and explicit bounded waits.
The corpus establishes detector behavior for these independently authored
examples; it does not measure AI authorship, repair correctness or broad
real-project accuracy. The standard cleanup command is also exercised against
these pairs in `test/test_cleanup_test_quality.py`, including default visibility,
source evidence, source integrity and refusal of unsupported automatic edits.

Nine cleanup audit cases protect loop reachability, collection metadata,
debug f-string labels, shell-launched TypeScript entrypoints, source loaded as
data, and finite native dependency probes. Reachable assertions, ordinary
f-string fields, untouched sibling files/functions and an unrelated dependency
remain positive controls. The earlier 62 case objects and expected answers are
retained. Actual edit preservation, change-exercise evidence and rollback are
tested separately in the cleanup tests; the corpus executes no target code.

Eight Python liveness pairs cover routes in a top-level package named `src`,
project decorators that apply a registration, third-party decorator factories
called with a key, string forward references, dotted-path registries resolved
with `import_module`, function-local imports that rebind a parameter, members a
documented base class reads by name, and module namespaces handed to `exec`.
Each pairs the live shape with lookalikes that must still be reported: wrap-only
and standard-library decorators, prose strings, an unused registry, an
overwritten import, the same member on a plain class, and `exec` with a fresh
namespace. The earlier 71 case objects and expected answers are retained.

## Validity and execution

Parse failures, incomplete analysis, invalid report data and zero analyzed
source files are `UNSCORED` failures. They satisfy no expectations and make the
command exit nonzero. Valid files with no symbols remain eligible; symbol counts
are not used as a completeness test. Unknown requested case IDs are rejected.

```bash
python scripts/corpus_ci.py --manifest corpus/manifest.json --json
pytest -q test/test_corpus_ci.py test/test_corpus_ci_completeness.py \
  test/test_corpus_ci_framework_controls.py test/test_corpus_ci_language_controls.py
```

How this complements [liveness_primer](../docs/liveness-primer.md):

- The primer compares two Skylos revisions on the same pinned upstream projects. It shows real-project changes without requiring every existing finding to be labeled.
- Corpus Guard checks small, explicit expectations like "this symbol must not be reported as dead code." Those expectations let CI distinguish a regression from an intended change.
- When primer review uncovers a bug, reduce it to a regression test or corpus fixture here. Keep both checks: broad change detection and precise correctness checks.

How to add a case:

1. Add a new fixture directory under `corpus/fixtures/`.
2. Add a manifest entry in `corpus/manifest.json` with upstream repo, license, and expectation metadata.
3. Include both a valid use and a real finding, or link separate companion cases
   with `paired_with`. Show real registration or use; inheritance alone does not
   prove that a class has a consumer.
4. Add or update a unit test in `test/test_corpus_ci.py` if the runner contract changes.

Five additional source contracts cover npm declaration and script usage, local
and private-package enum members, Vue/Svelte/Astro import graphs, and PHP Blade
helper consumers. All retain live and unused controls. Generated routes and
automatic component providers that cannot be resolved from source are reported
as incomplete; unsupported bodies do not earn quiet-result credit.

Four TypeScript export contracts cover unused exported types, duplicate
exports, unread namespace members and unused enum members: an unrequested
exported type beside requested, signature, declaration-merged and `@public`
types (SKY-E004); one binding exported twice beside `@alias` and reassigned
bindings (SKY-E005); unread namespace members beside value, type and body
reads and an enumerated namespace (SKY-U008); and enum members of an internal
module in a published package with a relative import that matches no file,
beside the package entry's enum (SKY-U007). The earlier 84 case objects and
expected answers are retained.
