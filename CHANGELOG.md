## Changelog

## Unreleased

### Features

* **done:** `skylos done` now checks top-level Go tests, fuzz tests and runnable examples in `*_test.go` files. It reports deleted Go tests as advice. An existing test that loses all countable assertions (SKY-A110) or gains an unconditional skip (SKY-A111) blocks by default. The separate JUnit comparison still checks for tests that stopped running.
* **done:** `skylos done` now recognizes when a Go test was deleted together with the code it tested. It names the function, type, method or field that the change removed, and leaves the test out of the count of deleted Go tests to review.
* **done:** `skylos done` now looks inside Go tests. A new unconditional skip in an existing subtest blocks by default (SKY-A111), including the subtest that a loop runs for each table row. A test that lost subtests or rows of a literal table is advice (SKY-A110).
* **done:** `skylos done` advises when Go tests gain conditional skips, build constraints or command filters. It also flags a `TestMain` that stops running tests and lost or skipped Testify suite methods. (#1391)

### Bug Fixes

* **dead code:** Skylos follows dotted worker and logger class paths selected by Gunicorn settings. It also recognizes fields declared with private Django form field subclasses. ([#1464](https://github.com/duriantaco/skylos/issues/1464))
* **setup:** `skylos setup` keeps the line endings of `AGENTS.md`, `CLAUDE.md`, `.gitignore` and `pyproject.toml` when it edits them, instead of rewriting every line to the host platform's default line endings.
* **security:** On Windows with Python 3.12 or later, project source checks no longer treat unchanged files as modified. This prevents false TLS verification findings (SKY-D210) on safe code. ([#1443](https://github.com/duriantaco/skylos/issues/1443))
* **mcp:** On Windows, the stdio server no longer lets child processes inherit the client's stdin pipe. Git and the graph build's process-pool workers used to block in their startup while the transport had a read pending on that pipe, so tool calls such as `change_map` and `graph_find` never returned.
* **cloud:** On Windows with Python 3.12 or earlier, `skylos sync setup` and `skylos sync upgrade` no longer crash when writing the pre-push hook or workflow. Python 3.13 added Windows support for `os.fchmod`.
* **graph:** Graph builds, the viewer and `skylos graph show` now handle lone surrogates such as `\ud800` in source literals. (#1435)
* **dead code:** Skylos no longer counts unrelated Python literals against the limit for tracing factory calls. This prevents false unused-method warnings in projects with large data tables. (#1407)
* **init:** `skylos init` preserves line endings and a leading UTF-8 byte-order mark in `pyproject.toml`. It appends new settings without rewriting the file. Resetting handles arrays of tables and leaves other tools’ settings intact.
* **typescript:** match tsconfig `include` and `exclude` patterns against source files on Windows, so package exports that publish only declarations (`types`) keep their proof and exported types are no longer reported as unused there.
* **whitelist:** Preserve existing line endings and a leading UTF-8 byte-order mark when adding entries to `pyproject.toml`. Skylos now reads local TOML settings with that mark, so `skylos whitelist --show` lists the saved entries.
* **cleanup:** Preserve a leading UTF-8 byte-order mark in Python previews and edits. Cleanup now builds anchors and context, checks changed lines and rescans these files. It refuses edits that would introduce a conflicting encoding declaration.
* **clean:** Keep a leading UTF-8 byte-order mark when removing or commenting out Python dead code. `skylos clean` and `skylos -i` now refuse edits that would turn a comment into a conflicting encoding declaration.
* **deadcode:** Keep `process_view`, `process_exception` and `process_template_response` on plain classes listed in Django's `MIDDLEWARE` setting. `process_request` and `process_response` still need `MiddlewareMixin`, which is what calls them.
* **deadcode:** Follow IPython display and pretty-print calls and inline `start_ipython(user_ns={...})` dictionaries. Treat compatible notebook hooks on classes exported through `__all__` and objects returned directly by their public accessors as possible external uses. Ordinary `print()` calls alone do not activate hooks.
* **deadcode:** Keep a private method such as `_load` when a subclass calls it through `self` and another base class has a method with the same name. ([#1449](https://github.com/duriantaco/skylos/issues/1449))
* **deadcode:** Follow Python callbacks on function-local HTML parsers and HTTP handlers when the enclosing function feeds the parser or registers the handler with a server.
* **deadcode:** Keep TypeScript exports referenced by optional tuple elements, mapped types and JavaScript namespace imports in top-level JSDoc annotations.
* **deadcode:** Distinguish Rust field reads from calls to methods with the same name in opt-in dead-code scans.
* **analysis:** Keep incomplete security and secrets checks in `analysis_errors` so rule filters cannot hide them or count them as findings. A failed secrets check now records the failure without copying input text into the error.
* **analysis:** Count matching records across result sections once per occurrence. Preserve repeated findings in a single section and reports with different evidence.
* **clean:** preserve existing Python file line endings when removing or commenting out dead code, instead of rewriting the file to the host platform's default line endings.
* **cli:** keep a file's line endings in the `skylos -i` edits too (removing or commenting out an unused import or function), which still rewrote the file to the host platform's default line endings.
* **fixgen:** preserve a file's own line endings when `skylos agent verify --fix` applies removal patches (`--apply` or `--pr`), instead of rewriting every line to the host platform's default line endings.
* **typescript:** spell package entry points and `index.*` fallbacks with native path separators on Windows, so `MonorepoResolver.resolve` returns the same path as `str(Path)` and the resolver tests pass there.
* **done:** stop reporting lost test cases and assertions when an unchanged Python test is shadowed by a later definition with the same name.
* **typescript:** resolve wildcard `paths` targets on Windows, so a monorepo alias such as `@app/*` → `src/*` no longer leaves imports unresolved.
* **git:** discover non-ASCII changed file names in the `--changed` scopes, so `skylos debt --changed` and agent changed-scope scans no longer skip them.
* **git:** handle Unicode file names and staged text on Windows in `skylos agent pre-commit`, including partially staged files.
* **deadcode:** recognise Sphinx `conf.py` variables and documentation theme files on Windows. Keep reporting unused code in similarly named files and projects nested under documentation folders.
* **danger:** keep prefix aliases in their declaration scope, reject ambiguous separator imports and captured reassignments, and bound tuple and string proof expansion without suppressing unresolved path findings.
* **danger:** resolve compiled filename pattern providers where the pattern was declared, so helper-local imports cannot change whether a pattern is trusted.
* **danger:** stop reporting archive writes that are already safe: yauzl entry names (yauzl rejects `..` and absolute names unless `decodeStrings: false`), `basename()` of the name, `path.resolve`/`path.join` results checked with `startsWith(root + sep)` or `x !== root && !x.startsWith(root + sep)`, checks that reject `..` parts (`split(...).includes('..')`, `parts.some(p => p === '..')`, `path.relative(...)`), and paths returned or asserted by a checking helper defined in the same file.
* **danger:** recognise `import ... from "unzipper"`/`"adm-zip"` in the archive check, stop semicolon-less assignments at the end of their statement, keep an assignment's taint when the line also holds an inline callback, and ignore names that only appear inside string literals.
* **danger:** read archive `startsWith` guards from the syntax tree, so a guard split across lines or a prefix held in a module or outer-function constant no longer reports, while a prefix shadowed by a parameter, loop variable, catch clause, import or reassigned `let` still does, and `startsWith(p) || other` is no longer taken as a guard.
* **deadcode:** stop reporting attributes declared on Protocol classes as unused variables.
* **danger:** reach the graph-query check for compact or multi-line Cypher instead of skipping the whole security scan.
* **danger:** prove a separator prefix the same way for an imported separator, a named tuple of prefixes and a base joined with an empty string, reading each name in the scope that declares it, so a valid containment guard is no longer reported and a vacuous one is no longer trusted.
* **deadcode:** only treat a class as a protocol when it inherits `typing.Protocol` or `typing_extensions.Protocol`, so `asyncio.Protocol` subclasses keep their dead members reported.
* **cicd:** Inline PR review comments name files relative to the scanned repository on every platform. On Windows, or when `skylos cicd review` ran outside that repository, a comment kept the absolute path and GitHub rejected the review.
* **cicd:** read the PR diff as bytes and parse Git's quoted and TAB-terminated paths, so non-ASCII names, non-UTF-8 bytes and bare CRs no longer hide security regressions from the PR review.
* **cicd:** keep changed-line counts and risk evidence scoped to the PR diff in summary-only reviews.
* **sbom:** keep reachable transitive packages out of SPDX root direct-dependency relationships.
* **sbom:** refuse output paths named after supported Bun, Cargo, Composer, RubyGems, Pub, Gradle, NuGet, Maven, and setuptools dependency inputs.
* **scale:** keep parallel danger-rule worker results picklable instead of retrying them in the parent process.
* **sca:** keep the npm mirror identity cache on disk and verify identities on hosts without a home directory.
* **cicd:** only treat a real YAML comment as an inline ignore for D340 and for shell-command findings on a one-line `run:`, so a marker inside a quoted step value no longer hides a publish or exfiltration finding.
* **cicd:** locate each shell-command finding inside its own `run:` value, so repeating the command next to an ignore marker elsewhere in the workflow no longer hides it and identical steps are each reported.
* **clean:** keep decorators, the comments and blank lines above, and comments that end a function body when `--comment-out` replaces an unused function or import, so uncommenting the block restores the original code.
* **clean:** stop leaving a trailing comma when the last name of an import without parentheses is removed or commented out. `from os import getcwd, sep` became invalid Python, and `import os, sys` failed to edit.

## [5.15.0](https://github.com/duriantaco/skylos/compare/v5.14.0...v5.15.0) (2027-01-02)


### Features

* **done:** add extra_protected_paths to keep default protections ([#1459](https://github.com/duriantaco/skylos/issues/1459)) ([ae9043d](https://github.com/duriantaco/skylos/commit/ae9043d48c79d3e72a57490f736986f93bf54f87))


### Bug Fixes

* **ai-defects:** fail closed when package registries are unreachable ([#1470](https://github.com/duriantaco/skylos/issues/1470)) ([25b42ee](https://github.com/duriantaco/skylos/commit/25b42ee502d1bf41849c2513ce1c59ed6b466868))
* **ai-defects:** stop skipping package checks ([#1471](https://github.com/duriantaco/skylos/issues/1471)) ([df8e486](https://github.com/duriantaco/skylos/commit/df8e4864ac0a95edf826bfcbf585b87854ce6eac))
* **deadcode:** follow methods on Django manager get results ([#1456](https://github.com/duriantaco/skylos/issues/1456)) ([e754d42](https://github.com/duriantaco/skylos/commit/e754d42ec5dd7da3d5afc583c7b3a4ac6557bd2c))
* **deadcode:** keep IPython display methods such as _repr_html_ ([#1460](https://github.com/duriantaco/skylos/issues/1460)) ([5152fa0](https://github.com/duriantaco/skylos/commit/5152fa0be5671f106332930924cbc5a45cd3ffd6))
* **deadcode:** keep private methods that a subclass calls through self ([#1451](https://github.com/duriantaco/skylos/issues/1451)) ([3dc909f](https://github.com/duriantaco/skylos/commit/3dc909fa599a739aa7230854fde43b5d6a08cff5))
* **deadcode:** recognize Gunicorn class settings and private Django form fields ([#1467](https://github.com/duriantaco/skylos/issues/1467)) ([33b9fcf](https://github.com/duriantaco/skylos/commit/33b9fcf252d153b6fa51ebb9f46fae1ee843d5ce))
* **done:** support large protected path lists and block incomplete checks ([#1466](https://github.com/duriantaco/skylos/issues/1466)) ([268d695](https://github.com/duriantaco/skylos/commit/268d6953a598fafd9752706756839fb6ffdb3eed))
* **hooks:** support Git config-based hooks ([#1452](https://github.com/duriantaco/skylos/issues/1452)) ([9f3282c](https://github.com/duriantaco/skylos/commit/9f3282c77f476d3db82c3c2a1911850534f63006))
* **scan:** stop reusing stale Python files on Windows ([#1474](https://github.com/duriantaco/skylos/issues/1474)) ([e6bcb6e](https://github.com/duriantaco/skylos/commit/e6bcb6e4c1d0d1d8361e87a29e7d0aadc69c85cd))
* **setup:** preserve the line endings of the files it edits ([#1463](https://github.com/duriantaco/skylos/issues/1463)) ([a23bc07](https://github.com/duriantaco/skylos/commit/a23bc0790211a6899ae07db81b656068c755e0ca))
* **setup:** use shared Git helpers for repo checks ([#1468](https://github.com/duriantaco/skylos/issues/1468)) ([1c2d31c](https://github.com/duriantaco/skylos/commit/1c2d31c32b8867e0cf48176fd5339fc2233a7072))


### Performance Improvements

* **scan:** bound file analysis and speed up cross-file checks ([#1469](https://github.com/duriantaco/skylos/issues/1469)) ([0465a26](https://github.com/duriantaco/skylos/commit/0465a26deb57af337324bfc7dc5f9145902d5232))
* **scan:** reduce repeated work in cross-file liveness checks ([#1472](https://github.com/duriantaco/skylos/issues/1472)) ([0b4712a](https://github.com/duriantaco/skylos/commit/0b4712aecb29e79b9d5bfa1f7e754bc6fafb0e6e))


### Documentation

* **done:** show how to replay base tests with frozen fixtures ([#1458](https://github.com/duriantaco/skylos/issues/1458)) ([ff84cb6](https://github.com/duriantaco/skylos/commit/ff84cb6b980c9fb071689467daed9edf64ee9fb9))
* **done:** split the Done gate docs into smaller guides ([#1461](https://github.com/duriantaco/skylos/issues/1461)) ([01aae84](https://github.com/duriantaco/skylos/commit/01aae84f3a838341bd904c60f9fdd7cda9a57b9d))
* **hooks:** split the agent hooks docs into smaller guides ([#1462](https://github.com/duriantaco/skylos/issues/1462)) ([cd6159b](https://github.com/duriantaco/skylos/commit/cd6159b2bf72af7f84d875ce2dd358b272798192))

## [5.14.0](https://github.com/duriantaco/skylos/compare/v5.13.0...v5.14.0) (2026-12-29)


### Features

* **cloud:** attach static PR evaluation receipts on branch and PR uploads ([#1415](https://github.com/duriantaco/skylos/issues/1415)) ([75ecc0c](https://github.com/duriantaco/skylos/commit/75ecc0c51673fb06833665850c0c762287112c70))
* **config:** treat configured entrypoints as roots, add per-path rule overrides, and suggest config rules ([#1420](https://github.com/duriantaco/skylos/issues/1420)) ([d73b954](https://github.com/duriantaco/skylos/commit/d73b954b7d0a89d27cbb1d5c781612dd9a12d081))
* **done:** inventory Go tests so deleted and skipped Go tests are checked ([#1392](https://github.com/duriantaco/skylos/issues/1392)) ([a4acef5](https://github.com/duriantaco/skylos/commit/a4acef549e3582c74e6c342eb73661c41b94bb07))
* **done:** map Go and document changes and report Go test coverage ([#1409](https://github.com/duriantaco/skylos/issues/1409)) ([0f60d0e](https://github.com/duriantaco/skylos/commit/0f60d0e23023a4e023f15687aecbd117266d4df5))
* **done:** notice skipped subtests and missing cases in Go tests ([#1396](https://github.com/duriantaco/skylos/issues/1396)) ([83e6f8c](https://github.com/duriantaco/skylos/commit/83e6f8ca74bfd9ed874ec6c3c88c461318474603))
* **done:** recognize Go tests deleted together with their code ([#1395](https://github.com/duriantaco/skylos/issues/1395)) ([93290fa](https://github.com/duriantaco/skylos/commit/93290facc8c4855ba1bdf86b96e60b3907efa90a))
* **done:** warn when Go test selection changes ([#1391](https://github.com/duriantaco/skylos/issues/1391)) ([#1439](https://github.com/duriantaco/skylos/issues/1439)) ([42107a1](https://github.com/duriantaco/skylos/commit/42107a1682e370847a19c5d164a79aa040d1aaad))
* **terraform:** add AWS IAM, OIDC, EKS, ECS and GitHub Actions rules ([#1384](https://github.com/duriantaco/skylos/issues/1384)) ([5cc9922](https://github.com/duriantaco/skylos/commit/5cc99229e9c9e69146fe23172cd511e68a9aa4f0))


### Bug Fixes

* **cicd:** post PR review comment paths relative to the scanned repository ([#1432](https://github.com/duriantaco/skylos/issues/1432)) ([5ef08b5](https://github.com/duriantaco/skylos/commit/5ef08b5d475815f6f63312e0d38bf385f877acde))
* **ci:** simplify PR summaries and show useful test results ([#1394](https://github.com/duriantaco/skylos/issues/1394)) ([0748d24](https://github.com/duriantaco/skylos/commit/0748d247e6a59cd997b982f47a4ac8b67e3e9974))
* **cleanup:** support Python files with a leading UTF-8 BOM ([#1387](https://github.com/duriantaco/skylos/issues/1387)) ([d2ec0d1](https://github.com/duriantaco/skylos/commit/d2ec0d14c14b0024947cdac3a3aa246291ad6b66))
* **cli:** explain concise exit 1 when display filters hide findings ([#1385](https://github.com/duriantaco/skylos/issues/1385)) ([1fa38b0](https://github.com/duriantaco/skylos/commit/1fa38b03733509eae1cbc63761455aa0b4ca3a2a))
* **cloud:** skip os.fchmod where the platform does not have it ([#1425](https://github.com/duriantaco/skylos/issues/1425)) ([dc3c7c4](https://github.com/duriantaco/skylos/commit/dc3c7c4d612eb9415609434200291f9f03e39f57))
* **deadcode:** catch more TS/JS dead code with fewer FPs ([#1389](https://github.com/duriantaco/skylos/issues/1389)) ([ddf1d97](https://github.com/duriantaco/skylos/commit/ddf1d97d78e33dade49e1cbdd37ad440b607d59d))
* **deadcode:** credit imports read by a nested function written above them ([#1417](https://github.com/duriantaco/skylos/issues/1417)) ([9f1c979](https://github.com/duriantaco/skylos/commit/9f1c97901e65d752fd38f303fa8c35324daa79e8))
* **deadcode:** detect Celery app entrypoints from worker launch commands ([#1429](https://github.com/duriantaco/skylos/issues/1429)) ([f2f07c5](https://github.com/duriantaco/skylos/commit/f2f07c51b327acee057f25b5f0b88ca203f54991))
* **deadcode:** distinguish Python data keys from calls to module functions ([#1408](https://github.com/duriantaco/skylos/issues/1408)) ([8bf2383](https://github.com/duriantaco/skylos/commit/8bf238344c10e959b5e4441586d9bbeecdda9cf5))
* **deadcode:** find unused Python imports and follow calls across files ([#1399](https://github.com/duriantaco/skylos/issues/1399)) ([f1badb1](https://github.com/duriantaco/skylos/commit/f1badb15e83db7d385407508f52d2da02e5ae43a))
* **deadcode:** fix non-Python parse errors, local subclass overrides, and sphinx hooks  ([#1446](https://github.com/duriantaco/skylos/issues/1446)) ([abe9ac6](https://github.com/duriantaco/skylos/commit/abe9ac6da208b5d282c136c1db6295b139636b81))
* **deadcode:** isolate Java grep verification and exact Sphinx role targets ([#1418](https://github.com/duriantaco/skylos/issues/1418)) ([0dd0801](https://github.com/duriantaco/skylos/commit/0dd0801e5506bb9420ec80e3858e4b1836210163))
* **deadcode:** keep Django hooks on plain classes listed in MIDDLEWARE ([#1411](https://github.com/duriantaco/skylos/issues/1411)) ([ee1a530](https://github.com/duriantaco/skylos/commit/ee1a530513bf3cf074176e2c9b978705c5d70ab9))
* **deadcode:** keep helpers called by registered DRF actions and external hooks alive ([#1431](https://github.com/duriantaco/skylos/issues/1431)) ([a27498f](https://github.com/duriantaco/skylos/commit/a27498ff5985d8c87c93ce0c254898ca933512e5))
* **deadcode:** keep nested DRF serializer fields on inherited serializers ([#1416](https://github.com/duriantaco/skylos/issues/1416)) ([488d50e](https://github.com/duriantaco/skylos/commit/488d50e43b625f5f17f5adaa5b8788a9508b23d1))
* **deadcode:** preserve Python factory calls in large python projects  ([#1430](https://github.com/duriantaco/skylos/issues/1430)) ([15847dc](https://github.com/duriantaco/skylos/commit/15847dc7c2bf20b862c1a54003a71edcf6531fc0))
* **deadcode:** preserve Python method calls through untyped parameters ([#1433](https://github.com/duriantaco/skylos/issues/1433)) ([cc3f74b](https://github.com/duriantaco/skylos/commit/cc3f74b12da20ba766ca61713ec615b9d525e6b6))
* **deadcode:** recover Python method calls after the dispatch limit ([#1438](https://github.com/duriantaco/skylos/issues/1438)) ([8cdb2f2](https://github.com/duriantaco/skylos/commit/8cdb2f28ca33c638a39d8d986371f9586b284c5a))
* **deadcode:** stop flagging used fallback imports and conditional __all__ exports ([#1447](https://github.com/duriantaco/skylos/issues/1447)) ([09112bf](https://github.com/duriantaco/skylos/commit/09112bf6983e6c52ed63fe07e44273318aae4442))
* **deadcode:** track method calls on newly constructed Python instances ([#1423](https://github.com/duriantaco/skylos/issues/1423)) ([c03fb48](https://github.com/duriantaco/skylos/commit/c03fb488adf81fccc6b9d16561f3d00fb44b500a))
* **engine:** handle uppercase extensions, isolate local class scopes, and trace subprocess argv lists ([#1419](https://github.com/duriantaco/skylos/issues/1419)) ([aaa7981](https://github.com/duriantaco/skylos/commit/aaa7981a7773f439e691307f8f3ada4529b3176d))
* **graph:** write graph JSON when a value holds a lone surrogate ([#1437](https://github.com/duriantaco/skylos/issues/1437)) ([389a939](https://github.com/duriantaco/skylos/commit/389a939006a79000a088817bddcec14cc58a9d93))
* **init:** preserve pyproject.toml line endings ([#1397](https://github.com/duriantaco/skylos/issues/1397)) ([86e342a](https://github.com/duriantaco/skylos/commit/86e342a3d0bb8d36b5966dafc525b1d4b0e1018e))
* **mcp:** keep the stdio server's stdin pipe away from children ([#1436](https://github.com/duriantaco/skylos/issues/1436)) ([2c85213](https://github.com/duriantaco/skylos/commit/2c85213f7f5c8aeacbce99c7f449a4a63aebda54))
* **paths:** show unresolved CLI paths and support required provenance ([#1441](https://github.com/duriantaco/skylos/issues/1441)) ([a515b36](https://github.com/duriantaco/skylos/commit/a515b3661acdaa810a133bcbad5a31198a9bf5ac))
* **security:** keep Windows source snapshots valid for unchanged files ([#1445](https://github.com/duriantaco/skylos/issues/1445)) ([0ec72a2](https://github.com/duriantaco/skylos/commit/0ec72a2b225cfcaebcdffc3c6a53e73abec1bcf5))
* **typescript:** match tsconfig include and exclude patterns on Windows ([#1398](https://github.com/duriantaco/skylos/issues/1398)) ([5662395](https://github.com/duriantaco/skylos/commit/56623950a2cfe39f40921d4543a679d59c8341fc))
* **whitelist:** preserve pyproject.toml line endings ([#1390](https://github.com/duriantaco/skylos/issues/1390)) ([9365211](https://github.com/duriantaco/skylos/commit/9365211b6aadd6c30d69a7ccf91d54bb228c34f8))


### Performance Improvements

* **scanner:** speed up config parsing, taint checks, and grep lookup ([#1427](https://github.com/duriantaco/skylos/issues/1427)) ([394650a](https://github.com/duriantaco/skylos/commit/394650aef2ef1b2e621575bc4c536b415076a4f3))
* **scanner:** speed up dead-code and security scans ([#1422](https://github.com/duriantaco/skylos/issues/1422)) ([bb8b62a](https://github.com/duriantaco/skylos/commit/bb8b62aedca84683fcfe65baba004226166d307e))
* **scanner:** speed up Python and TS scans ([#1442](https://github.com/duriantaco/skylos/issues/1442)) ([40b0a34](https://github.com/duriantaco/skylos/commit/40b0a34954a36a668d6ed0d5da89c5e1084c55ef))


### Documentation

* **readme:** lead with checking what coding agents changed ([#1421](https://github.com/duriantaco/skylos/issues/1421)) ([201888a](https://github.com/duriantaco/skylos/commit/201888aecfb9cf5732d92251ba80003ecedf2ddc))
* **repo-map:** generate the HTML for Pages and local previews ([#1426](https://github.com/duriantaco/skylos/issues/1426)) ([6a82046](https://github.com/duriantaco/skylos/commit/6a820461940d070cfcefa2da6ab58bf60a36913e))

## [5.13.0](https://github.com/duriantaco/skylos/compare/v5.12.2...v5.13.0) (2026-12-18)


### Features

* **plugins:** add Skylos skills for Claude Code, Codex and Antigravity ([#1381](https://github.com/duriantaco/skylos/issues/1381)) ([2f3cf28](https://github.com/duriantaco/skylos/commit/2f3cf282e91f3110236c54d15584138983bfa998))


### Bug Fixes

* **clean:** preserve a leading UTF-8 BOM when editing Python files ([#1371](https://github.com/duriantaco/skylos/issues/1371)) ([748da9c](https://github.com/duriantaco/skylos/commit/748da9c1396631fa648cdd8c49ec256fa2eaad13))
* **hooks:** stop counting YAML fragment parse errors as secrets ([#1377](https://github.com/duriantaco/skylos/issues/1377)) ([1d1d973](https://github.com/duriantaco/skylos/commit/1d1d9731c5c1845ded27d19eb18a88decee31c2c))
* **hooks:** warn when Claude Code project hooks can block /steward ([#1378](https://github.com/duriantaco/skylos/issues/1378)) ([507255a](https://github.com/duriantaco/skylos/commit/507255a1e758cb300ca618f6d54981d251dd09df))
* **scan:** stop crashing when workers cannot start, fewer Go dead code FPs ([#1376](https://github.com/duriantaco/skylos/issues/1376)) ([0c72cdf](https://github.com/duriantaco/skylos/commit/0c72cdf26a92be6ae90d7276414c55655ed3dc8d))

## [5.12.2](https://github.com/duriantaco/skylos/compare/v5.12.1...v5.12.2) (2026-12-16)


### Bug Fixes

* **scanner:** reduce security FPs for all ([#1369](https://github.com/duriantaco/skylos/issues/1369)) ([15fc779](https://github.com/duriantaco/skylos/commit/15fc7790942dd6fee1a8c9ce7b4f1eef64da2301))

## [5.12.1](https://github.com/duriantaco/skylos/compare/v5.12.0...v5.12.1) (2026-12-15)


### Bug Fixes

* **analyzer:** accept every spelling of the noqa skylos marker ([#1362](https://github.com/duriantaco/skylos/issues/1362)) ([e11e6b5](https://github.com/duriantaco/skylos/commit/e11e6b5e900e8c55e718fab6b544b5534051e55a))
* **analyzer:** handle Python 3.15 lazy imports ([#1359](https://github.com/duriantaco/skylos/issues/1359)) ([2e95c34](https://github.com/duriantaco/skylos/commit/2e95c347366ae5583ba37262c723487be2e94217))
* **clean:** preserve Python file line endings ([#1356](https://github.com/duriantaco/skylos/issues/1356)) ([71e60a7](https://github.com/duriantaco/skylos/commit/71e60a7b0ed358517ee8ba8949358c8eaaa181e9))
* **cli:** keep a file's line endings in the skylos -i edits ([#1367](https://github.com/duriantaco/skylos/issues/1367)) ([5da01ff](https://github.com/duriantaco/skylos/commit/5da01ff3de61c1912c9a5aff9aebf672f43928ec))
* **deadcode:** recognise documentation directories in Windows paths ([#1365](https://github.com/duriantaco/skylos/issues/1365)) ([1b933fb](https://github.com/duriantaco/skylos/commit/1b933fbdcab189ecd2f830673e8d7b3c3358ad20))
* **scanner:** improve dead code detection across Python, TS/JS, Go and Rust ([#1366](https://github.com/duriantaco/skylos/issues/1366)) ([3347147](https://github.com/duriantaco/skylos/commit/3347147fa2f4f0cf8159975e30a0447bf195670e))
* **scanner:** improve import resolution, dead code detection and request tracking across languages ([#1364](https://github.com/duriantaco/skylos/issues/1364)) ([1789908](https://github.com/duriantaco/skylos/commit/1789908826d11c7169c9d592c5e8356507f1669f))
* **scanner:** reduce security false positives and improve dead code detection across languages ([#1361](https://github.com/duriantaco/skylos/issues/1361)) ([0e2f246](https://github.com/duriantaco/skylos/commit/0e2f2461314fc6493c630c06448f278d5f51aa13))
* **windows:** make Skylos work on Windows without UTF-8 ([#1363](https://github.com/duriantaco/skylos/issues/1363)) ([59b8412](https://github.com/duriantaco/skylos/commit/59b8412c5fc7f7ddda0c4d7fdf0abac8ab704753))

## [5.12.0](https://github.com/duriantaco/skylos/compare/v5.11.0...v5.12.0) (2026-12-11)


### Features

* **scanner:** expand Go, Python, and Rust project analysis ([#1348](https://github.com/duriantaco/skylos/issues/1348)) ([7adf254](https://github.com/duriantaco/skylos/commit/7adf254a4266e451435c5271738d810bbe8384fd))
* **scanner:** expand Rust and TS project analysis ([#1347](https://github.com/duriantaco/skylos/issues/1347)) ([7212c41](https://github.com/duriantaco/skylos/commit/7212c41d727dc6171671568be9be80f100b6fd00))
* **scanner:** expand Rust and TS rule coverage ([#1342](https://github.com/duriantaco/skylos/issues/1342)) ([21cc24f](https://github.com/duriantaco/skylos/commit/21cc24fc44fc31042a3524d045246ccc9c7c82f8))


### Bug Fixes

* **ci:** stabilize the Skylos self-scan and Linux test setup ([#1352](https://github.com/duriantaco/skylos/issues/1352)) ([6a9e75d](https://github.com/duriantaco/skylos/commit/6a9e75d2b9b5434ab819ec663900e8a1d3275661))
* **clean:** drop the trailing comma when the last import name is removed ([#1354](https://github.com/duriantaco/skylos/issues/1354)) ([56fe7eb](https://github.com/duriantaco/skylos/commit/56fe7ebe856752a81c359cfb1e2b030ccca66419))
* **clean:** keep decorators and comments when commenting out code ([#1351](https://github.com/duriantaco/skylos/issues/1351)) ([8a1e3f8](https://github.com/duriantaco/skylos/commit/8a1e3f8fe9a1b4a5899733de5a3726553386ba00))
* **done:** stop false SKY-A110 findings for shadowed python tests ([#1346](https://github.com/duriantaco/skylos/issues/1346)) ([c986cff](https://github.com/duriantaco/skylos/commit/c986cff3437298624605998210556f75aa70bdc9))
* **git:** discover non-ASCII changed paths in --changed scopes ([#1339](https://github.com/duriantaco/skylos/issues/1339)) ([ff7cad9](https://github.com/duriantaco/skylos/commit/ff7cad9c9b2cb8776f803089d239fdc0051aaf9c))
* **scanner:** harden guard and reachability proofs ([#1350](https://github.com/duriantaco/skylos/issues/1350)) ([f6cd0f5](https://github.com/duriantaco/skylos/commit/f6cd0f598f41827b26d94b0404ce24f73ba1c6f7))
* **scanner:** improve Rust and TS analysis precision ([#1345](https://github.com/duriantaco/skylos/issues/1345)) ([d08c818](https://github.com/duriantaco/skylos/commit/d08c8184ae3e7fe0c9f8b6cbf20cd5aa0698a1db))
* **scanner:** preserve import liveness and tighten security checks ([#1340](https://github.com/duriantaco/skylos/issues/1340)) ([39c4f11](https://github.com/duriantaco/skylos/commit/39c4f11981a5bf493d01de7ffbc094a0f3641086))
* **scanner:** reduce repeated Python import checks ([#1355](https://github.com/duriantaco/skylos/issues/1355)) ([9a18493](https://github.com/duriantaco/skylos/commit/9a18493329768f9e90626a29365f1d82441433e9))
* **typescript:** resolve wildcard tsconfig paths on Windows ([#1343](https://github.com/duriantaco/skylos/issues/1343)) ([aa1abba](https://github.com/duriantaco/skylos/commit/aa1abbab91c873a2ae9a42e9a499771eb0156475))
* **typescript:** spell directory entry points with native separators on Windows ([#1349](https://github.com/duriantaco/skylos/issues/1349)) ([bdaff6e](https://github.com/duriantaco/skylos/commit/bdaff6ea7014f276df4adb5a53b8d5af4cf8eb4c))

## [5.11.0](https://github.com/duriantaco/skylos/compare/v5.10.1...v5.11.0) (2026-12-07)


### Features

* **scanner:** expand rule coverage and reduce FPs ([#1337](https://github.com/duriantaco/skylos/issues/1337)) ([c9ddadb](https://github.com/duriantaco/skylos/commit/c9ddadb1cc80ee3a9c2ad1f35489a29da1ced343))

## [5.10.1](https://github.com/duriantaco/skylos/compare/v5.10.0...v5.10.1) (2026-12-05)


### Bug Fixes

* **perf:** speed up analysis on large repos ([#1335](https://github.com/duriantaco/skylos/issues/1335)) ([8611ac6](https://github.com/duriantaco/skylos/commit/8611ac655777a7f69829fb0505ecebbac9f8e387))
* **perf:** speed up scans and bound parallel worker stalls ([#1334](https://github.com/duriantaco/skylos/issues/1334)) ([a7e1cd3](https://github.com/duriantaco/skylos/commit/a7e1cd3c4073db66fddfc2838cd898af93fa7ea8))
* **security:** stop flagging escaped raster previews as XSS ([#1332](https://github.com/duriantaco/skylos/issues/1332)) ([5fc7fa3](https://github.com/duriantaco/skylos/commit/5fc7fa38b7a755252fff71b792dead0ef5520bd6))

## [5.10.0](https://github.com/duriantaco/skylos/compare/v5.9.0...v5.10.0) (2026-12-04)


### Features

* **gate:** add refactor-aware test coverage, multi-language duplication, and config import ([#1328](https://github.com/duriantaco/skylos/issues/1328)) ([8ce660e](https://github.com/duriantaco/skylos/commit/8ce660edc3db220f198f7f59d1c71b374d2fd1bf))
* **sca,security:** add polyglot SCA reachability and cross-file security proof traces ([#1323](https://github.com/duriantaco/skylos/issues/1323)) ([91cc14e](https://github.com/duriantaco/skylos/commit/91cc14e29de16d60c2320f611407bdf948e7a460))


### Bug Fixes

* **deadcode:** keep FastAPI and Flask routes live when registered in a loop ([#1327](https://github.com/duriantaco/skylos/issues/1327)) ([1721d2b](https://github.com/duriantaco/skylos/commit/1721d2b44af60b22aa85a0b6bbb4cd4ed459c800))
* **git:** decode Git output as UTF-8 instead of the locale code page ([#1325](https://github.com/duriantaco/skylos/issues/1325)) ([aefd609](https://github.com/duriantaco/skylos/commit/aefd609044ae59a8d5f91a57f2b18cf09094f8a4))
* **secrets:** require context for generic secret exemptions ([#1329](https://github.com/duriantaco/skylos/issues/1329)) ([f9a15dd](https://github.com/duriantaco/skylos/commit/f9a15ddffd7bc94e0271f5d634ffd6c38f3e8bf4))
* **security:** eliminate exponential path provenance re-traversal  ([#1330](https://github.com/duriantaco/skylos/issues/1330)) ([2ddebdc](https://github.com/duriantaco/skylos/commit/2ddebdc90880f49701729eb7fc0cf25da9a3e41a))


### Documentation

* **cli:** group commands and update the Skylos Cloud guide ([#1324](https://github.com/duriantaco/skylos/issues/1324)) ([4d088bd](https://github.com/duriantaco/skylos/commit/4d088bd0f95dab36a46eb60e8f21b287123a46ec))

## [5.9.0](https://github.com/duriantaco/skylos/compare/v5.8.0...v5.9.0) (2026-12-01)


### Features

* **cli:** link each rule to its own page and show where to report a wrong result ([#1320](https://github.com/duriantaco/skylos/issues/1320)) ([6b28eae](https://github.com/duriantaco/skylos/commit/6b28eae25620b1b6405f13d2f905d8f59ae7ff62))
* **cli:** make skylos lint run native architecture checks ([#1299](https://github.com/duriantaco/skylos/issues/1299)) ([5ae59a2](https://github.com/duriantaco/skylos/commit/5ae59a2a20c72142e6ea555014c9712ba9685da8))
* **cli:** show active files and phase estimates during scans ([#1306](https://github.com/duriantaco/skylos/issues/1306)) ([654e151](https://github.com/duriantaco/skylos/commit/654e15192e4e620861b812ba03bdf2d5891b1cd7))
* **done:** expose pytest regression replay ([#1293](https://github.com/duriantaco/skylos/issues/1293)) ([6d59947](https://github.com/duriantaco/skylos/commit/6d5994766464d7a0a313d97deec49396ca030e35))
* **quality:** flag repository comment and docstring density ([#1321](https://github.com/duriantaco/skylos/issues/1321)) ([6c2a906](https://github.com/duriantaco/skylos/commit/6c2a906764553bfd4d7409b2aa0fae6fb35b1c14))
* **rust:** improve dead code detection and add Unix permission checks ([#1307](https://github.com/duriantaco/skylos/issues/1307)) ([8261466](https://github.com/duriantaco/skylos/commit/8261466fd580ee26d89eb63ca1e3dbb0718969c6))
* **secrets:** scan more files and git history ([#1291](https://github.com/duriantaco/skylos/issues/1291)) ([06e8d2a](https://github.com/duriantaco/skylos/commit/06e8d2ac34f8a2bacf141166e0907854c7dd8f64))
* **security:** add Python cross-file taint summaries ([#1319](https://github.com/duriantaco/skylos/issues/1319)) ([6b12e55](https://github.com/duriantaco/skylos/commit/6b12e5500b3949265650460a767e405d83923be3))
* **security:** expand native checks across languages ([#1313](https://github.com/duriantaco/skylos/issues/1313)) ([f9c73b0](https://github.com/duriantaco/skylos/commit/f9c73b08335aa1e6f04710c7c89aeb8742649458))
* **security:** review Django, Envoy, and S3 DNS records ([#1305](https://github.com/duriantaco/skylos/issues/1305)) ([d0c10e7](https://github.com/duriantaco/skylos/commit/d0c10e7545cab88d1235056fbe57b04c28eded01))
* **security:** trace configured RSA key sizes through Django models ([#1298](https://github.com/duriantaco/skylos/issues/1298)) ([6d8253f](https://github.com/duriantaco/skylos/commit/6d8253fa6ec2c6a1ae4b5bef4862621f0030737e))
* **sql:** check PostgreSQL files and migrations ([#1311](https://github.com/duriantaco/skylos/issues/1311)) ([f64d70f](https://github.com/duriantaco/skylos/commit/f64d70fccd402f670e3053b435262acb68fbf361))


### Bug Fixes

* **ai:** reduce false positives in PR reviews ([#1315](https://github.com/duriantaco/skylos/issues/1315)) ([b9c1e0c](https://github.com/duriantaco/skylos/commit/b9c1e0c86b7b78c5ecc12fd41b4284312f6c975d))
* **analysis:** preserve dynamic import evidence and js call attribution ([#1308](https://github.com/duriantaco/skylos/issues/1308)) ([ec386d6](https://github.com/duriantaco/skylos/commit/ec386d6f9299808ede9576ecbd0715898d3df5e6))
* **ci:** report advisory decisions and group review-only findings ([#1303](https://github.com/duriantaco/skylos/issues/1303)) ([af833bf](https://github.com/duriantaco/skylos/commit/af833bf8c4b754b62e2e5690578b6553978178d0))
* **corpus:** exercise the positive Django fixture lifecycles ([#1302](https://github.com/duriantaco/skylos/issues/1302)) ([1ad143c](https://github.com/duriantaco/skylos/commit/1ad143ca3e7f2aa115d3436d435288610a9437a3))
* **corpus:** make the Gin registration fixture runnable ([#1304](https://github.com/duriantaco/skylos/issues/1304)) ([7b579b1](https://github.com/duriantaco/skylos/commit/7b579b132ea47e8034a590d01538fbfeb424f7dc))
* **corpus:** make the Starlette route fixture runnable ([#1300](https://github.com/duriantaco/skylos/issues/1300)) ([0594e39](https://github.com/duriantaco/skylos/commit/0594e397aa3b942fd9945665841fb0e7ee38b824))
* **corpus:** run the unittest lifecycle fixture ([#1301](https://github.com/duriantaco/skylos/issues/1301)) ([dbf4ef6](https://github.com/duriantaco/skylos/commit/dbf4ef6d33aa32ca865a1472cdf01205ff0be3ec))
* **csharp:** resolve ASP.NET Core Minimal API handlers across files ([#1310](https://github.com/duriantaco/skylos/issues/1310)) ([95052e0](https://github.com/duriantaco/skylos/commit/95052e082aeb1688668f745505ba9084d3cff69c))
* **deadcode:** improve python framework detections ([#1312](https://github.com/duriantaco/skylos/issues/1312)) ([e009a5e](https://github.com/duriantaco/skylos/commit/e009a5e1deed7cca7491165454f2f1b2525dc537))
* **deadcode:** prove SvelteKit entry points ([#1297](https://github.com/duriantaco/skylos/issues/1297)) ([ee4b4de](https://github.com/duriantaco/skylos/commit/ee4b4de389531a223a6c356833bf1ce5fc66bf31))
* **deadcode:** resolve Vite globs and scope Next export roots ([#1296](https://github.com/duriantaco/skylos/issues/1296)) ([718dd39](https://github.com/duriantaco/skylos/commit/718dd39fdd5a8794deb8494f62bb99f94d8d0432))
* **done:** check against the PR base, stop failing good changes, shorter output ([#1314](https://github.com/duriantaco/skylos/issues/1314)) ([af9e538](https://github.com/duriantaco/skylos/commit/af9e538b921b79b0ff9493c69c88c3d99a453b46))
* **done:** fewer unknown test counts, read pytest 9 subtests ([#1316](https://github.com/duriantaco/skylos/issues/1316)) ([bb1ee6a](https://github.com/duriantaco/skylos/commit/bb1ee6a8631adbb71e10e6d24218bc1541ff2ff7))
* **release:** harden Skylos supply chain ([#1294](https://github.com/duriantaco/skylos/issues/1294)) ([00140f8](https://github.com/duriantaco/skylos/commit/00140f8b01f10b7630ad76cb3d8a4714c1878a77))
* **rust:** report reqwest SSRF when requests are dispatched ([#1309](https://github.com/duriantaco/skylos/issues/1309)) ([7d3187d](https://github.com/duriantaco/skylos/commit/7d3187dec2adb1f6179c4bfdc40f31fdf4580f61))
* **security:** prevent JS and TS scans from crashing on Windows encodings ([#1318](https://github.com/duriantaco/skylos/issues/1318)) ([5b880b0](https://github.com/duriantaco/skylos/commit/5b880b07918583d45eb3c2875c032b7ca3e0b8da))
* **security:** trace SQL through registered SQLite workers ([#1295](https://github.com/duriantaco/skylos/issues/1295)) ([4705cac](https://github.com/duriantaco/skylos/commit/4705cace7b6de77519340e327b637f6d54220e48))

## [5.8.0](https://github.com/duriantaco/skylos/compare/v5.7.0...v5.8.0) (2026-11-23)


### Features

* **analysis:** more accurate TS/JS/Rust dead code, less sec noise ([#1261](https://github.com/duriantaco/skylos/issues/1261)) ([b794a5e](https://github.com/duriantaco/skylos/commit/b794a5ef642dd3e71c6114b6d01516df0dcccbbe))
* **ci:** add a UML change report to PR scans ([#1279](https://github.com/duriantaco/skylos/issues/1279)) ([159ffaa](https://github.com/duriantaco/skylos/commit/159ffaab98fd6828ef47fadd2a1df760b6e6ed4d))
* **python:** flag XML external entities and plain HMAC comparisons ([#1276](https://github.com/duriantaco/skylos/issues/1276)) ([1fe23ae](https://github.com/duriantaco/skylos/commit/1fe23aebbeaf020e1e3acb4f40b81033d27441d5))
* **ruby:** check Rails controllers for SQL injection and SSRF ([#1277](https://github.com/duriantaco/skylos/issues/1277)) ([a5c511e](https://github.com/duriantaco/skylos/commit/a5c511e557735daf046f1abaadc7617c47584f42))
* **rules:** add skylos rules vulnhunter with a bundled Semgrep pack ([#1278](https://github.com/duriantaco/skylos/issues/1278)) ([fad0e40](https://github.com/duriantaco/skylos/commit/fad0e409a14a7af17234de7433fb0829e78ef578))
* **security:** drop findings whose risky value is always a fixed constant ([#1284](https://github.com/duriantaco/skylos/issues/1284)) ([54cb167](https://github.com/duriantaco/skylos/commit/54cb167b71838dfe2b5b196f55928b8d1c1c8380))
* **stack:** check every layer of a PR stack with Done ([#1289](https://github.com/duriantaco/skylos/issues/1289)) ([d668489](https://github.com/duriantaco/skylos/commit/d6684893245e357ebbc338606bfb0b5fe634c122))


### Bug Fixes

* **ai-defects:** read python -m runs in CI folders and lowercase launchers ([#1283](https://github.com/duriantaco/skylos/issues/1283)) ([b3169a9](https://github.com/duriantaco/skylos/commit/b3169a9ef8603b996151f393dba25fee66e69412))
* **ai-defects:** stop re-reading big scripts for every import ([bd5a678](https://github.com/duriantaco/skylos/commit/bd5a67840aad0fcc55bb5bce4ddcc6b52305fc92))
* **cicd:** apply YAML merge keys in spec order on PyYAML 6.0.4 ([ecefe8c](https://github.com/duriantaco/skylos/commit/ecefe8c66155e5ed7d30585cbf9f9fc5ff0907e8))
* **ci:** stop advisory scan failing PRs and scan with current Skylos ([596ae56](https://github.com/duriantaco/skylos/commit/596ae56d333de0411a24d08cf02aa32f0b72d630))
* **command:** hide commands built only from temp-file paths ([#1288](https://github.com/duriantaco/skylos/issues/1288)) ([02d574f](https://github.com/duriantaco/skylos/commit/02d574fcc454d6b8d12be4c0b67f9bc9e8985cc5))
* **danger:** treat a model handed to an opaque call by any expression shape as escaped ([#1269](https://github.com/duriantaco/skylos/issues/1269)) ([73cea92](https://github.com/duriantaco/skylos/commit/73cea92eb7ddd38eea177da1ca601f6d1d88bb7c))
* **done:** stop a fake pytest from passing the gate ([#1290](https://github.com/duriantaco/skylos/issues/1290)) ([f9e2d7b](https://github.com/duriantaco/skylos/commit/f9e2d7b4e495edc8be36733558f83b24237a4a01))
* **scan:** stop running repo code in workers and hanging on long test files ([#1282](https://github.com/duriantaco/skylos/issues/1282)) ([f9aa033](https://github.com/duriantaco/skylos/commit/f9aa033f5cf9372a22ab2020dea22ff65c530686))
* **security:** accept a hasattr check before using yaml CSafeLoader ([#1275](https://github.com/duriantaco/skylos/issues/1275)) ([1ddf078](https://github.com/duriantaco/skylos/commit/1ddf078245f7240168029cbef0c1bf61d00f7c1f))
* **security:** show which callers a symlink review does not cover ([#1274](https://github.com/duriantaco/skylos/issues/1274)) ([6eb77b3](https://github.com/duriantaco/skylos/commit/6eb77b3c1501636aa481dd1d6cb4da95ae43fc9e))
* **ssrf:** stop treating the project's own classes as HTTP clients ([#1287](https://github.com/duriantaco/skylos/issues/1287)) ([91b19c3](https://github.com/duriantaco/skylos/commit/91b19c370aa3a1cf71f865ebd4e62ed4867c2314))
* **xss:** stop flagging Markup over output that is already safe HTML ([#1286](https://github.com/duriantaco/skylos/issues/1286)) ([91a1bf8](https://github.com/duriantaco/skylos/commit/91a1bf8f03dfc1dd76d97f3a04403069f721d35f))


### Documentation

* **readme:** put quick start first and show the skylos cloud flow step by step ([45e9250](https://github.com/duriantaco/skylos/commit/45e9250db19a8e9bb1bd833642dca6bf7bd8b5aa))
* **readme:** update real-world results to 21 merged PRs in 19 projects ([b698e3e](https://github.com/duriantaco/skylos/commit/b698e3e0463d5a136d3b2fc6a33492cddf5a7900))

## [5.7.0](https://github.com/duriantaco/skylos/compare/v5.6.0...v5.7.0) (2026-11-19)


### Features

* **analysis:** close frontend usage gaps and expand corpus coverage ([bea91bd](https://github.com/duriantaco/skylos/commit/bea91bd7931877add57e673f3005e8bbe7718c7b))
* **output:** send evidence for why each finding was flagged ([#1226](https://github.com/duriantaco/skylos/issues/1226)) ([f9c1782](https://github.com/duriantaco/skylos/commit/f9c17829552108202ccae648f4c85550877228c0))
* **quality:** flag tests that run no project code or cannot fail ([#1231](https://github.com/duriantaco/skylos/issues/1231)) ([a60801c](https://github.com/duriantaco/skylos/commit/a60801c3260e7ec8ac8148520a45718251e1a52b))
* **sca:** verify public npm packages behind private mirrors ([#1216](https://github.com/duriantaco/skylos/issues/1216)) ([8199421](https://github.com/duriantaco/skylos/commit/8199421635cf88042d4ffea4b40e43fd49cc74a8))
* **sca:** warn when a package is new ([bda82d7](https://github.com/duriantaco/skylos/commit/bda82d7e0eb84519c49d4114bd10fcf0af010513))
* **security:** catch slow regexes and weak path checks ([#1230](https://github.com/duriantaco/skylos/issues/1230)) ([31d7e3d](https://github.com/duriantaco/skylos/commit/31d7e3d54439cb0ec2fb5c8aa0130257f8292f8a))
* **typescript:** flag re-exports that nothing imports ([#1238](https://github.com/duriantaco/skylos/issues/1238)) ([e876df1](https://github.com/duriantaco/skylos/commit/e876df16e8852782ec8c3b2b71d36a9f2afcb8a4))


### Bug Fixes

* **cicd:** locate unsafe environment writes by step ([#1219](https://github.com/duriantaco/skylos/issues/1219)) ([629f7df](https://github.com/duriantaco/skylos/commit/629f7df0132b0a0c8d48a17c4d24b568b490fe1a))
* **cicd:** only treat real YAML comments as D340 ignores ([#1225](https://github.com/duriantaco/skylos/issues/1225)) ([1a105bd](https://github.com/duriantaco/skylos/commit/1a105bdc3227b0dce8507a19da9f69fcf90eade2))
* **cicd:** recognize release-only publish context ([#1218](https://github.com/duriantaco/skylos/issues/1218)) ([01bb700](https://github.com/duriantaco/skylos/commit/01bb70024049f7b2aa38294740f81732df7edf6a))
* **ci:** demonstrate Actions-generated PR summary and report button ([6dc244e](https://github.com/duriantaco/skylos/commit/6dc244e853e5a26c984313a1a3a310b20ce87299))
* **ci:** print scan progress stacks without crashing the scan ([#1245](https://github.com/duriantaco/skylos/issues/1245)) ([fe34ed9](https://github.com/duriantaco/skylos/commit/fe34ed9096432a0009691a6a86086a6c6c01268c))
* **ci:** stop default-branch and first-PR gate noise ([2f9fe7b](https://github.com/duriantaco/skylos/commit/2f9fe7b21924b162251c12694a5e5670eeb389ed))
* **cloud:** simplify the first scan upload and verify saved project links ([68d0b55](https://github.com/duriantaco/skylos/commit/68d0b55b00266a71f9d6744e9db35b26546d35ad))
* **cloud:** tell users the next onboarding step in order ([3f89b5b](https://github.com/duriantaco/skylos/commit/3f89b5b8088adcba2971a5c2c675281cb7b63110))
* **danger:** fewer false alarms in the zip extraction check ([#1244](https://github.com/duriantaco/skylos/issues/1244)) ([554ae6d](https://github.com/duriantaco/skylos/commit/554ae6daa3e49a4a1331954d894e7fdf37b5868a))
* **danger:** fewer wrong path and dependency warnings ([7443acb](https://github.com/duriantaco/skylos/commit/7443acbf2f9a683bfcaef0220c79e837cd98a07a))
* **danger:** keep the path-prefix separator proof consistent ([#1235](https://github.com/duriantaco/skylos/issues/1235)) ([79840ba](https://github.com/duriantaco/skylos/commit/79840ba6795025eb19dc32c29d74ec58f0004568))
* **danger:** run the graph query check when the keyword has no space ([#1228](https://github.com/duriantaco/skylos/issues/1228)) ([017365e](https://github.com/duriantaco/skylos/commit/017365e64b19109199fc9d037c80b7f795e2087b))
* **deadcode:** stop flagging code that is actually used ([68ac79f](https://github.com/duriantaco/skylos/commit/68ac79f5cb3918eac64eac49f1ed4fdbc0ed5fe3))
* **deps:** update Laravel corpus fixture to patched 12.71.0 ([9039dce](https://github.com/duriantaco/skylos/commit/9039dceff26a5aa02c0a9eed324e62b93c5814ad))
* **deps:** update Rust crates with security advisories ([#1243](https://github.com/duriantaco/skylos/issues/1243)) ([fa017f0](https://github.com/duriantaco/skylos/commit/fa017f037285d3b468bc6e52478ecbc034cb30be))
* **deps:** update vulnerable benchmark fixture dependencies ([#1241](https://github.com/duriantaco/skylos/issues/1241)) ([a3885dc](https://github.com/duriantaco/skylos/commit/a3885dc4c26771bcd7f3057a5031de51646a78f1))
* **report:** honour [tool.skylos].ignore for SKY-E004 unused exports ([#1221](https://github.com/duriantaco/skylos/issues/1221)) ([7372b5f](https://github.com/duriantaco/skylos/commit/7372b5f2572e7e32491b5362ddf952af3a6cba70))
* **sca:** keep the npm mirror identity cache usable ([#1224](https://github.com/duriantaco/skylos/issues/1224)) ([89b8873](https://github.com/duriantaco/skylos/commit/89b88730c8c2c6fe952c8d61d06975f8422a9925))
* **scan:** fewer false alarms in dead code and security checks ([#1237](https://github.com/duriantaco/skylos/issues/1237)) ([ab09dfd](https://github.com/duriantaco/skylos/commit/ab09dfdbdebe3ef95100363ff9fb5285ce3bc70c))
* **scan:** fewer wrong path and import warnings ([79f2929](https://github.com/duriantaco/skylos/commit/79f29296dbca7833ba4ebd1164b90f3524ad65a6))
* **scan:** reduce false alarms and catch missed findings ([094d5ae](https://github.com/duriantaco/skylos/commit/094d5ae4ae589600b0d0f35d90c9c43e42ae7381))
* **security:** catch more Python flaws, faster scans, upgrade notice ([#1227](https://github.com/duriantaco/skylos/issues/1227)) ([a5024d7](https://github.com/duriantaco/skylos/commit/a5024d78565de6ed5840fa3e0c96c8ab6db27c00))
* **security:** distinguish remote-code settings from model loaders ([#1222](https://github.com/duriantaco/skylos/issues/1222)) ([3f47e36](https://github.com/duriantaco/skylos/commit/3f47e36da352caae19acd789690094ce9e372fd0))
* **security:** only trust a path prefix check that ends with a separator ([#1233](https://github.com/duriantaco/skylos/issues/1233)) ([3c62928](https://github.com/duriantaco/skylos/commit/3c629289f2c5384102c4258064cae150fcbf7189))


### Performance Improvements

* **analyzer:** reduce repeated Python analysis work ([#1214](https://github.com/duriantaco/skylos/issues/1214)) ([3b50dc0](https://github.com/duriantaco/skylos/commit/3b50dc04656f287434a3a18cad28d824708550a6))


### Documentation

* **cloud:** describe yearly Workspace and Growth plans ([#1223](https://github.com/duriantaco/skylos/issues/1223)) ([d938873](https://github.com/duriantaco/skylos/commit/d9388732296a4b8de5faaa66d22322c224987bfd))
* **contributing:** add REQUESTS.md for contributors ([0763291](https://github.com/duriantaco/skylos/commit/0763291c346cbe9dd1e721b285fd74995ef2496c))
* **handbook:** rule handbook with verified examples and a Skylos Cloud guide ([#1232](https://github.com/duriantaco/skylos/issues/1232)) ([2e2a2ea](https://github.com/duriantaco/skylos/commit/2e2a2eae52c0197ebd1c92e2e437212a6b03aade))
* **readme:** cut the README and move details into guides ([#1234](https://github.com/duriantaco/skylos/issues/1234)) ([20f5a15](https://github.com/duriantaco/skylos/commit/20f5a15139ab637d176bcb383df13957e725400e))
* **readme:** list the key commands and skylos cloud in 3 steps ([cee5690](https://github.com/duriantaco/skylos/commit/cee5690042f8be235c067991869f74ed041851c8))

## [5.6.0](https://github.com/duriantaco/skylos/compare/v5.5.0...v5.6.0) (2026-11-11)


### Features

* **cleanup:** detect weak Python tests ([#1207](https://github.com/duriantaco/skylos/issues/1207)) ([8c0cae3](https://github.com/duriantaco/skylos/commit/8c0cae300cbe8c3caa49d6e6ea0c0c90219d52d7))
* **sca:** show static npm import evidence for JS/TS ([#1211](https://github.com/duriantaco/skylos/issues/1211)) ([baee55c](https://github.com/duriantaco/skylos/commit/baee55c9bf4426fcc5f25b15617369f1e0996ee3))
* **security:** add high risk infra checks ([#1210](https://github.com/duriantaco/skylos/issues/1210)) ([f5a041f](https://github.com/duriantaco/skylos/commit/f5a041f817a1f42fda7d29d7c5efc081ba5a369d))

## [5.5.0](https://github.com/duriantaco/skylos/compare/v5.4.0...v5.5.0) (2026-11-10)


### Features

* **analyzer:** add Ruby and Terraform AWS checks ([#1178](https://github.com/duriantaco/skylos/issues/1178)) ([c71902f](https://github.com/duriantaco/skylos/commit/c71902f69df5300d1aa61444d2ebd9e6e8fd7fd0))
* **cleanup:** add scoped plans, stronger verification and Cloud receipts ([#1204](https://github.com/duriantaco/skylos/issues/1204)) ([23ec412](https://github.com/duriantaco/skylos/commit/23ec4126f7af6ae70827793e7e270ef19241502f))
* **cleanup:** cleanup for SKY-U001, U002 and L038 ([#1202](https://github.com/duriantaco/skylos/issues/1202)) ([8a0d09d](https://github.com/duriantaco/skylos/commit/8a0d09d7475ebf08ebf15387affd8b10dc86a179))
* **cli:** add opt-in type checking and profiling ([#1194](https://github.com/duriantaco/skylos/issues/1194)) ([32aa94e](https://github.com/duriantaco/skylos/commit/32aa94e9c67e3559593eab4e9e4e9cb44268afe4))
* **cli:** skylos setup, skylos open and the codebase graph ([#1162](https://github.com/duriantaco/skylos/issues/1162)) ([c04268e](https://github.com/duriantaco/skylos/commit/c04268e513ac6efb60c4c53c76fe38eeebd92906))
* **csharp:** model ASP.NET sources, typed sinks and unsafe deserialisation  ([#1166](https://github.com/duriantaco/skylos/issues/1166)) ([0496f64](https://github.com/duriantaco/skylos/commit/0496f648a38c07f35ae33728f2345d198eb8c521))
* **deadcode:** improve TS/JS, Go and Rust checks and add Swift ([#1187](https://github.com/duriantaco/skylos/issues/1187)) ([9472dda](https://github.com/duriantaco/skylos/commit/9472ddaad19d6efcfe124313e7558233fb785c7b))
* **deadcode:** improve TS/JS, Go and Rust usage tracking ([#1185](https://github.com/duriantaco/skylos/issues/1185)) ([3cbc86a](https://github.com/duriantaco/skylos/commit/3cbc86af764f4e022e0ffdb9822f5b80052e5c0b))
* **evals:** add internal regression evals and pre-push checks ([#1182](https://github.com/duriantaco/skylos/issues/1182)) ([6262728](https://github.com/duriantaco/skylos/commit/6262728014009dca1ff615b10902ae3cad4c6d5e))
* **flow:** one workflow from setup to the PR comment ([#1191](https://github.com/duriantaco/skylos/issues/1191)) ([c07b2b5](https://github.com/duriantaco/skylos/commit/c07b2b5dec8ab400693b7ef138b8eba6ed47e4b3))
* **go:** model SQL libraries, XSS and framework sinks in the Go engine ([#1157](https://github.com/duriantaco/skylos/issues/1157)) ([b51dd2c](https://github.com/duriantaco/skylos/commit/b51dd2c2b581564b9478aca4108f9ce616fa1a1b))
* **java:** expand security checks and spring request tracking ([#1156](https://github.com/duriantaco/skylos/issues/1156)) ([df4fa52](https://github.com/duriantaco/skylos/commit/df4fa52bae0f5b30a8d58778bcadeec16d2cca51))
* **kotlin:** improve dead code detection and add security checks ([#1164](https://github.com/duriantaco/skylos/issues/1164)) ([9a4a3e3](https://github.com/duriantaco/skylos/commit/9a4a3e362eb303f27396ef20cf93e38e65151449))
* **php:** add command, code execution, XSS and Laravel SQL checks ([#1167](https://github.com/duriantaco/skylos/issues/1167)) ([2b0d60a](https://github.com/duriantaco/skylos/commit/2b0d60ab03c78f1939aa545dc209f8726c8cc8b6))
* **sca:** name your lines that use API a dependency upgrade removed ([#1198](https://github.com/duriantaco/skylos/issues/1198)) ([c05b630](https://github.com/duriantaco/skylos/commit/c05b6305c5fe5167d94d24c95f88c8891052a6a5))
* **sca:** scan dependencies across more package managers ([#1163](https://github.com/duriantaco/skylos/issues/1163)) ([0fc6fc2](https://github.com/duriantaco/skylos/commit/0fc6fc2405d419c537ac1100dba754079dd607b9))
* **secrets:** more credential and private key detection ([#1188](https://github.com/duriantaco/skylos/issues/1188)) ([1ba3b8e](https://github.com/duriantaco/skylos/commit/1ba3b8ea2af1ea17c5c8ec37515994d0d89f86df))
* **security:** expand Python security coverage and add CWE IDs ([#1154](https://github.com/duriantaco/skylos/issues/1154)) ([d011d64](https://github.com/duriantaco/skylos/commit/d011d64c550c161d2ffb18e0840a24899492ccd8))
* **supply-chain:** add malware feed, install hook, upgrade review and agent and publish-job rules ([#1190](https://github.com/duriantaco/skylos/issues/1190)) ([fa748ba](https://github.com/duriantaco/skylos/commit/fa748ba2158cdfb499814557734c6ecb896af4fd))
* **suppress:** honour skylos ignore comments in every language and widen secrets coverage ([#1152](https://github.com/duriantaco/skylos/issues/1152)) ([64936c8](https://github.com/duriantaco/skylos/commit/64936c874f16c73823e0674b871ec956d31e0f8d))
* **typescript:** expand request taint tracking and add nosql injection checks ([#1155](https://github.com/duriantaco/skylos/issues/1155)) ([724f7a7](https://github.com/duriantaco/skylos/commit/724f7a7e87e6a4f5d8e6089e2630890aae5490d5))


### Bug Fixes

* **analyzer:** fix Ruby, PHP and C# checks and benchmark scoring ([#1181](https://github.com/duriantaco/skylos/issues/1181)) ([1a9d806](https://github.com/duriantaco/skylos/commit/1a9d8066e2c725e8b15583115446ce9f8959088f))
* **analyzer:** improve dead-code precision and security coverage ([#1175](https://github.com/duriantaco/skylos/issues/1175)) ([7766099](https://github.com/duriantaco/skylos/commit/77660999279cdea1e6c2dc88d67d1f0db8086440))
* **analyzer:** reduce false positives and missed security findings ([#1199](https://github.com/duriantaco/skylos/issues/1199)) ([7cf919a](https://github.com/duriantaco/skylos/commit/7cf919a103a416982d0a1fd7c79008424f47d274))
* **benchmarks:** reject incomplete scans and expand dead-code coverage ([#1176](https://github.com/duriantaco/skylos/issues/1176)) ([b7ffee3](https://github.com/duriantaco/skylos/commit/b7ffee31179d8df4afe8cab12f64b73d43c6aca1))
* **cicd:** analyze changed files under default exclusions ([#1172](https://github.com/duriantaco/skylos/issues/1172)) ([07265f6](https://github.com/duriantaco/skylos/commit/07265f6ef16b5007f36907c8bab20903f4caf550))
* **cicd:** preserve diff scope in summary-only PR reviews ([#1186](https://github.com/duriantaco/skylos/issues/1186)) ([99a3e55](https://github.com/duriantaco/skylos/commit/99a3e55ef28682e78450d7d5e9705d290f3cb926))
* **cicd:** read the PR diff as bytes and parse Git's quoted paths ([#1196](https://github.com/duriantaco/skylos/issues/1196)) ([380b2a3](https://github.com/duriantaco/skylos/commit/380b2a3e315ca05f5546139c691b678114e38dc4))
* **cicd:** recognize same-commit reusable workflow references ([#1173](https://github.com/duriantaco/skylos/issues/1173)) ([68fec1e](https://github.com/duriantaco/skylos/commit/68fec1e09f77db3309ad060f428b92e4b90d5342))
* **deadcode:** fix remaining robot and dynamic python FPs ([#1174](https://github.com/duriantaco/skylos/issues/1174)) ([f5d8629](https://github.com/duriantaco/skylos/commit/f5d8629ab2dfd8162caa41a8631570434d709de5))
* **deadcode:** fix shared-name references and nested file leaks ([#1165](https://github.com/duriantaco/skylos/issues/1165)) ([0af927e](https://github.com/duriantaco/skylos/commit/0af927e1ad62c152592f767334717abc77a0b910))
* **deadcode:** improve TS/JS, Go and Rust detection ([#1183](https://github.com/duriantaco/skylos/issues/1183)) ([efd665f](https://github.com/duriantaco/skylos/commit/efd665f5fe7120b89f7df5cfe61e0d6a9d23e781))
* **deadcode:** match python registration decorators and read plugin entry points ([#1153](https://github.com/duriantaco/skylos/issues/1153)) ([613727e](https://github.com/duriantaco/skylos/commit/613727e7567669d44e7fbaff67b6d0f778f139df))
* **deadcode:** model robot framework library and variable imports ([#1169](https://github.com/duriantaco/skylos/issues/1169)) ([b529347](https://github.com/duriantaco/skylos/commit/b52934735471f61ef5b813ff88c38c6be0a8533c))
* **deadcode:** stop reporting Protocol attribute declarations as unused ([#1201](https://github.com/duriantaco/skylos/issues/1201)) ([06d4828](https://github.com/duriantaco/skylos/commit/06d4828e37bc01718ee14a485c83785c0cde0de5))
* **sbom:** preserve direct dependency classification in SPDX exports ([#1179](https://github.com/duriantaco/skylos/issues/1179)) ([bf6215f](https://github.com/duriantaco/skylos/commit/bf6215f02f27d58c9c07ac57731505e65f76f8ad))
* **sbom:** protect additional dependency input filenames ([#1168](https://github.com/duriantaco/skylos/issues/1168)) ([7eff6a5](https://github.com/duriantaco/skylos/commit/7eff6a519ed6c7fdec9263672203ad07902905a5))
* **scale:** keep danger worker results picklable ([#1200](https://github.com/duriantaco/skylos/issues/1200)) ([a10d85d](https://github.com/duriantaco/skylos/commit/a10d85d31fbad2e4ad4c5059c3106c00625880fb))
* **sca:** only fail scans for a real reason and show how each package is used ([#1197](https://github.com/duriantaco/skylos/issues/1197)) ([83362d2](https://github.com/duriantaco/skylos/commit/83362d2d173fdefa19e8a2072e3d4c350fe97c2c))
* **secrets:** improve detection and close scan coverage gaps ([#1184](https://github.com/duriantaco/skylos/issues/1184)) ([9fbc521](https://github.com/duriantaco/skylos/commit/9fbc521404b323181bb80081dc1255d9a472b853))
* **security:** avoid repeated YAML import scans ([#1161](https://github.com/duriantaco/skylos/issues/1161)) ([bf241af](https://github.com/duriantaco/skylos/commit/bf241af31331cc5b1f7112112e5e238a732e1846))
* **security:** catch missed calls and improve guard checks ([#1189](https://github.com/duriantaco/skylos/issues/1189)) ([7f38f88](https://github.com/duriantaco/skylos/commit/7f38f881b2552b8a1ede326e9d0f6eafadf5f4fb))
* **security:** close Python OWASP detection gaps ([#1160](https://github.com/duriantaco/skylos/issues/1160)) ([6f83010](https://github.com/duriantaco/skylos/commit/6f830108160a389ad3697e00aff2fdfd3d1c270b))
* **security:** improve python security rule precision ([#1159](https://github.com/duriantaco/skylos/issues/1159)) ([9cf0b2b](https://github.com/duriantaco/skylos/commit/9cf0b2b7d376ee1bdddab9fd8147d80de30c2736))
* **security:** reduce FPs and catch missed Python findings ([#1203](https://github.com/duriantaco/skylos/issues/1203)) ([3fca2b3](https://github.com/duriantaco/skylos/commit/3fca2b3e689f6a4861d7e4b08744b100ab6bfc4d))
* **security:** track random aliases and add corpus controls ([#1180](https://github.com/duriantaco/skylos/issues/1180)) ([4481fea](https://github.com/duriantaco/skylos/commit/4481fea70b5a7ccab9e4b362a42c2ebb4f3608ea))
* **tests:** remove literal secrets from supply-chain fixtures ([#1192](https://github.com/duriantaco/skylos/issues/1192)) ([8de226c](https://github.com/duriantaco/skylos/commit/8de226c9e1eef8e86d654971e8ab4f3f89d799a0))
* **tests:** remove literal Slack token from integrity fixture ([#1193](https://github.com/duriantaco/skylos/issues/1193)) ([31d2814](https://github.com/duriantaco/skylos/commit/31d28145f8165746a9c99073f89c4c07c4834077))


### Performance Improvements

* **secrets:** speed up ASCII token checks ([#1195](https://github.com/duriantaco/skylos/issues/1195)) ([ab0468d](https://github.com/duriantaco/skylos/commit/ab0468d635ef4679a6ed8ffda2cf88ed5619e136))


### Documentation

* **accessibility:** add accessibility statement ([#1171](https://github.com/duriantaco/skylos/issues/1171)) ([f8e287f](https://github.com/duriantaco/skylos/commit/f8e287fe9975d0b5a7444ff45ff9077503b92071))

## [5.4.0](https://github.com/duriantaco/skylos/compare/v5.3.0...v5.4.0) (2026-11-02)


### Features

* **output:** show the verdict and top risks first and add skylos report ([#1144](https://github.com/duriantaco/skylos/issues/1144)) ([c90f1e2](https://github.com/duriantaco/skylos/commit/c90f1e2f04cd396343988a84f5fbbbaa9b4d2852))
* **security:** flag open control and admin routes as SKY-D283 ([#1145](https://github.com/duriantaco/skylos/issues/1145)) ([31ff5c0](https://github.com/duriantaco/skylos/commit/31ff5c0ac51e99f077613fba2f366a199ae0d8a7))


### Bug Fixes

* **ci:** add Python 3.15 container images ([#1150](https://github.com/duriantaco/skylos/issues/1150)) ([14932fb](https://github.com/duriantaco/skylos/commit/14932fbe0b336813d7ed56bf0c6f3d1da902d96d))
* **deadcode:** tighten public API detection ([#1149](https://github.com/duriantaco/skylos/issues/1149)) ([e68feed](https://github.com/duriantaco/skylos/commit/e68feedcbb3860e369312698537d6e35155996cb))
* **security:** preserve XSS escaping through safe Namespace helpers ([#1151](https://github.com/duriantaco/skylos/issues/1151)) ([5c5a83c](https://github.com/duriantaco/skylos/commit/5c5a83c580b5d4e5d0e621168738613d436944a5))
* **security:** prevent noise filters from hiding real findings ([#1146](https://github.com/duriantaco/skylos/issues/1146)) ([40732e0](https://github.com/duriantaco/skylos/commit/40732e0b112311b58456ae25726edf37b41b83a0))

## [5.3.0](https://github.com/duriantaco/skylos/compare/v5.2.0...v5.3.0) (2026-10-31)


### Features

* **cicd:** opt-in AI review on the default-branch upload ([#1126](https://github.com/duriantaco/skylos/issues/1126)) ([ac308ed](https://github.com/duriantaco/skylos/commit/ac308ede6f0a7174434219d04a0e38c5a03f1e54))


### Bug Fixes

* **ai-review:** stop on a refused key and never record failed calls as unsure ([#1128](https://github.com/duriantaco/skylos/issues/1128)) ([39d2049](https://github.com/duriantaco/skylos/commit/39d2049e99cf13eb4190f69ac7b0bd054c29aeb7))
* **analyzer:** reduce noise with conservative provenance checks ([#1130](https://github.com/duriantaco/skylos/issues/1130)) ([9c8ccc0](https://github.com/duriantaco/skylos/commit/9c8ccc08ae2ef78199f87cd8fe8079b0e2074aff))
* **deadcode:** prove Django command and provider reachability ([#1138](https://github.com/duriantaco/skylos/issues/1138)) ([91356bf](https://github.com/duriantaco/skylos/commit/91356bf98f86d8e27e708015f23d3872e04c1766))
* **defend:** call it AI app safety in reports, help and CI steps ([#1127](https://github.com/duriantaco/skylos/issues/1127)) ([e332af8](https://github.com/duriantaco/skylos/commit/e332af86b1ebd1aada0120f2dc9abfbc9aca12a1))
* **pricing:** match Cloud prices and only charge remediate when the AI runs ([#1141](https://github.com/duriantaco/skylos/issues/1141)) ([3300a81](https://github.com/duriantaco/skylos/commit/3300a81b0dada125980e7e7efc3f6d442986d0f6))
* **security:** avoid false XSS warnings from unrelated Namespace writes ([#1142](https://github.com/duriantaco/skylos/issues/1142)) ([2b4ba5f](https://github.com/duriantaco/skylos/commit/2b4ba5f9dfb2a703b0ba494fbd529ea78b063fde))
* **security:** distinguish compound check descriptions from directives ([#1140](https://github.com/duriantaco/skylos/issues/1140)) ([f4bff65](https://github.com/duriantaco/skylos/commit/f4bff656cf285dab3d2d6ae334d980c3441e69c0))
* **security:** improve YAML and code execution checks ([#1136](https://github.com/duriantaco/skylos/issues/1136)) ([e8fd22c](https://github.com/duriantaco/skylos/commit/e8fd22ca0851e854142dce19b72ed081b2e264ad))
* **security:** prevent unsafe route paths from being marked safe ([#1137](https://github.com/duriantaco/skylos/issues/1137)) ([643276e](https://github.com/duriantaco/skylos/commit/643276ee9d1a9c7a07642fc1b1417b236361bf6a))
* **security:** recognize normalized URL scheme guards ([#1139](https://github.com/duriantaco/skylos/issues/1139)) ([a96d59c](https://github.com/duriantaco/skylos/commit/a96d59cb7f01432fcd5abd0ff496aab3b362d56e))
* **security:** scope import evidence and preserve prompt severity ([#1131](https://github.com/duriantaco/skylos/issues/1131)) ([8a6d32c](https://github.com/duriantaco/skylos/commit/8a6d32c612565ef54aafff7c19769ffc98837c8b))

## [5.2.0](https://github.com/duriantaco/skylos/compare/v5.1.5...v5.2.0) (2026-10-29)


### Features

* **scan:** add --ai-review and group AI commands by job ([#1124](https://github.com/duriantaco/skylos/issues/1124)) ([6d1c982](https://github.com/duriantaco/skylos/commit/6d1c982f14d36e71eb5763583ee44a5397bd93da))


### Bug Fixes

* **cli:** always name the program skylos in usage and errors ([#1125](https://github.com/duriantaco/skylos/issues/1125)) ([5451aac](https://github.com/duriantaco/skylos/commit/5451aacf9a9142cdbcc998a44b36687825147ffb))
* **deps:** resolve filelock and MSAL security alerts ([#1123](https://github.com/duriantaco/skylos/issues/1123)) ([0031acc](https://github.com/duriantaco/skylos/commit/0031accc4af26fd3c6150d19355d11a5af3eea4b))
* **sca:** report aliased advisories for one package version once ([#1121](https://github.com/duriantaco/skylos/issues/1121)) ([bceab8c](https://github.com/duriantaco/skylos/commit/bceab8c7dbf48f461c6277e04350eb0dae4a689d))
* **upload:** keep coverage when listing folds a package advisories ([#1119](https://github.com/duriantaco/skylos/issues/1119)) ([30cca09](https://github.com/duriantaco/skylos/commit/30cca09bb54d2ade965f317b1d987fea00eee345))
* **upload:** stop sending the definitions file cloud refuses ([#1120](https://github.com/duriantaco/skylos/issues/1120)) ([805a3af](https://github.com/duriantaco/skylos/commit/805a3aff4e6f62295b954cc5809e97e5abeaf1e7))

## [5.1.5](https://github.com/duriantaco/skylos/compare/v5.1.4...v5.1.5) (2026-10-28)


### Bug Fixes

* **analyzer:** preserve references and security flows ([#1115](https://github.com/duriantaco/skylos/issues/1115)) ([088f0f4](https://github.com/duriantaco/skylos/commit/088f0f41c428eb2e4471dcba5dfe7efd07641db9))
* **cli:** shorten saved paths in command output ([#1112](https://github.com/duriantaco/skylos/issues/1112)) ([acd86a5](https://github.com/duriantaco/skylos/commit/acd86a59ad197381a0d2487b82b05eaba0573c2c))
* **dead-code:** reduce Python and JS/TS FPs ([#1118](https://github.com/duriantaco/skylos/issues/1118)) ([78b80da](https://github.com/duriantaco/skylos/commit/78b80dadb4b22696fa92743073ee853d8f8daf72))
* **dead-code:** resolve FastAPI routers in nested projects ([#1107](https://github.com/duriantaco/skylos/issues/1107)) ([3035566](https://github.com/duriantaco/skylos/commit/30355668d8778b7d713d633d4a92893080dd103f))
* **rust:** improve dead code, quality and security checks ([#1111](https://github.com/duriantaco/skylos/issues/1111)) ([c226937](https://github.com/duriantaco/skylos/commit/c226937654cc4a7fcf1cb0f93989b4abf7cb1fe6))
* **security:** close python data flow and provenance gaps ([#1110](https://github.com/duriantaco/skylos/issues/1110)) ([142c3f9](https://github.com/duriantaco/skylos/commit/142c3f920f57b8f602378a36f4219ecf9c944519))
* **security:** improve secret, path and XSS checks ([#1116](https://github.com/duriantaco/skylos/issues/1116)) ([bbd4bb3](https://github.com/duriantaco/skylos/commit/bbd4bb37aa4d4c42b304e96afd0f2be7c4564ca5))
* **security:** skip password confirmations, dry-run publishes ([#1108](https://github.com/duriantaco/skylos/issues/1108)) ([4b98679](https://github.com/duriantaco/skylos/commit/4b98679383b1e86e94ecfd31e4002f95fbc02cc6))
* **upload:** send MEDIUM for advisories with no severity rating ([#1117](https://github.com/duriantaco/skylos/issues/1117)) ([c041f5a](https://github.com/duriantaco/skylos/commit/c041f5aaaef58598103ae93713f4184be2b53ea6))

## [5.1.4](https://github.com/duriantaco/skylos/compare/v5.1.3...v5.1.4) (2026-10-27)


### Bug Fixes

* **cli:** show the Workspace plan name in whoami and project commands ([#1103](https://github.com/duriantaco/skylos/issues/1103)) ([5bd15e5](https://github.com/duriantaco/skylos/commit/5bd15e5865d0b4233a1e457f408707bb92d1c345))

## [5.1.3](https://github.com/duriantaco/skylos/compare/v5.1.2...v5.1.3) (2026-10-27)


### Bug Fixes

* **gate:** apply the synced skylos cloud policy to skylos --gate ([#1101](https://github.com/duriantaco/skylos/issues/1101)) ([0b46dbf](https://github.com/duriantaco/skylos/commit/0b46dbf47997d2a429d1296d6269aeff53a507d4))
* **sync:** say sync pull needs a git remote before contacting cloud ([#1100](https://github.com/duriantaco/skylos/issues/1100)) ([2a20b49](https://github.com/duriantaco/skylos/commit/2a20b49daa430457d9b409dd7d52853fbd758aeb))

## [5.1.2](https://github.com/duriantaco/skylos/compare/v5.1.1...v5.1.2) (2026-10-27)


### Bug Fixes

* **cli:** make help, docs and tour match what commands do ([#1095](https://github.com/duriantaco/skylos/issues/1095)) ([df0e251](https://github.com/duriantaco/skylos/commit/df0e251e136b96a70d251843c1fb929828326b0f))
* **cli:** safer clean, clear no-terminal errors and honest filters ([#1094](https://github.com/duriantaco/skylos/issues/1094)) ([511e63c](https://github.com/duriantaco/skylos/commit/511e63cf5bdd54411c5bb7a423296df6737de666))
* **deadcode:** quiet framework class attributes when deps are off-path ([#1090](https://github.com/duriantaco/skylos/issues/1090)) ([806bc79](https://github.com/duriantaco/skylos/commit/806bc79d981df6c4fce7e5513460d9bc62efadde))
* **defend:** find schema tools, tool-call sinks and prompt inputs ([#1098](https://github.com/duriantaco/skylos/issues/1098)) ([908d83e](https://github.com/duriantaco/skylos/commit/908d83ecea591b39956fa5f44e4936045aec6743))
* **done:** check made-up npm imports in JS and TS files ([#1096](https://github.com/duriantaco/skylos/issues/1096)) ([ea838a8](https://github.com/duriantaco/skylos/commit/ea838a8342d6015db1a1c75062694703063d5de5))
* **done:** stop excusing deleted tests and made-up imports ([#1091](https://github.com/duriantaco/skylos/issues/1091)) ([0a19a1c](https://github.com/duriantaco/skylos/commit/0a19a1c8559ae3c11cd3c201fb2a505459f252b9))
* **llm:** fail clearly without skylos[llm] and fix related CI, MCP and suite output ([#1092](https://github.com/duriantaco/skylos/issues/1092)) ([db2033f](https://github.com/duriantaco/skylos/commit/db2033fbadc8983e72da84fa443a468cb4983ec0))

## [5.1.1](https://github.com/duriantaco/skylos/compare/v5.1.0...v5.1.1) (2026-10-26)


### Bug Fixes

* **cli:** cleaner debt, clean and sbom output ([#1086](https://github.com/duriantaco/skylos/issues/1086)) ([7f6795c](https://github.com/duriantaco/skylos/commit/7f6795c1508550dcbb9069befa8ae17d9e36a473))
* **done:** show a quieted CI test step on the CI line too ([#1087](https://github.com/duriantaco/skylos/issues/1087)) ([a6349bd](https://github.com/duriantaco/skylos/commit/a6349bd675fac9dfd5a33ca1c2f66984a186160d))


### Performance Improvements

* **ci:** run tests in parallel shards ([#1089](https://github.com/duriantaco/skylos/issues/1089)) ([87b27a2](https://github.com/duriantaco/skylos/commit/87b27a2b473040e27f06344fd82cf6ddd31b6058))

## [5.1.0](https://github.com/duriantaco/skylos/compare/v5.0.0...v5.1.0) (2026-10-26)


### Features

* **cicd:** write configs for GitLab, Jenkins and other CIs ([#1080](https://github.com/duriantaco/skylos/issues/1080)) ([3d401df](https://github.com/duriantaco/skylos/commit/3d401dfbaea9bc39435f12b7ddb7db5cd3fceea7))
* **cli:** accept --security and suggest close flag names ([#1074](https://github.com/duriantaco/skylos/issues/1074)) ([f85a206](https://github.com/duriantaco/skylos/commit/f85a20668156fb84ffc80fe4e7c75fda7fd1a760))
* **cli:** name the next command after a local scan ([#1077](https://github.com/duriantaco/skylos/issues/1077)) ([5399ad7](https://github.com/duriantaco/skylos/commit/5399ad7459ff1f336f74140ef06c62d1ec1f2190))
* **cloud:** add skylos cloud ([#1076](https://github.com/duriantaco/skylos/issues/1076)) ([ad931ef](https://github.com/duriantaco/skylos/commit/ad931efb6567e9a4b101a23245aebfd2990e9ce9))
* **diff:** find the PR base branch on Jenkins, GitLab and other CIs ([#1079](https://github.com/duriantaco/skylos/issues/1079)) ([31359b4](https://github.com/duriantaco/skylos/commit/31359b4c79dd5304a92f1402cedab6459dc03ab5))
* **doctor:** report which CI runs Skylos ([#1081](https://github.com/duriantaco/skylos/issues/1081)) ([cbbf458](https://github.com/duriantaco/skylos/commit/cbbf458ca9063e9eee8eb2d39b2c76e8b37ec115))
* **done:** add change map showing what a change touches ([#1073](https://github.com/duriantaco/skylos/issues/1073)) ([ef69cae](https://github.com/duriantaco/skylos/commit/ef69caec8dc037761dd8af0706087659199924df))
* **php:** drupal entrypoints ([#1055](https://github.com/duriantaco/skylos/issues/1055)) ([12f44dc](https://github.com/duriantaco/skylos/commit/12f44dcc3c06161322de51da6e5a5b5e27399dad))
* **upload:** show gate changes and branch links ([#1070](https://github.com/duriantaco/skylos/issues/1070)) ([cfa6a98](https://github.com/duriantaco/skylos/commit/cfa6a98bd9bf74555d656618499ba2da501c970e))


### Bug Fixes

* **ci:** escape test workflow name in release trigger ([#1061](https://github.com/duriantaco/skylos/issues/1061)) ([4c55a08](https://github.com/duriantaco/skylos/commit/4c55a0844d4f84721598bff29b508378db4589de))
* **cloud:** clearer first-run output for skylos cloud, sync pull and doctor ([#1085](https://github.com/duriantaco/skylos/issues/1085)) ([cf9b057](https://github.com/duriantaco/skylos/commit/cf9b057bd74c1697148d07cb83e6f123393252ab))
* **dead-code:** prove FastAPI registrations and dependency contracts ([#1071](https://github.com/duriantaco/skylos/issues/1071)) ([23bb8f4](https://github.com/duriantaco/skylos/commit/23bb8f4ae8eee4f8bc95060b9e2c21c4c53ef0c5))
* **dead-code:** report hidden unused locals and imports ([#1062](https://github.com/duriantaco/skylos/issues/1062)) ([8e4ee19](https://github.com/duriantaco/skylos/commit/8e4ee19c8dd9b27165ff7d0d4f95b03f00f8177a))
* **deadcode:** close remaining large-app Django FP gaps after [#1056](https://github.com/duriantaco/skylos/issues/1056) ([#1072](https://github.com/duriantaco/skylos/issues/1072)) ([305a027](https://github.com/duriantaco/skylos/commit/305a027cd7f361fb7b9f2bad33953516d819412e))
* **deadcode:** preserve proven Django and test entrypoints ([#1059](https://github.com/duriantaco/skylos/issues/1059)) ([e03d668](https://github.com/duriantaco/skylos/commit/e03d668edeb4750ae4ee0e44aee878ddb61255ad))
* **deadcode:** prove django hooks and signal registration ([#1060](https://github.com/duriantaco/skylos/issues/1060)) ([3d064e8](https://github.com/duriantaco/skylos/commit/3d064e81ee9f49ad91fdec73a6b2e32e04afcb9c))
* **deadcode:** quiet Django app false positives from issue [#1056](https://github.com/duriantaco/skylos/issues/1056) ([#1068](https://github.com/duriantaco/skylos/issues/1068)) ([2a64255](https://github.com/duriantaco/skylos/commit/2a64255cfa380078b6524352cc89bdb89cfee97d))
* **deadcode:** respect explicit scan roots in grep exclusions ([#1084](https://github.com/duriantaco/skylos/issues/1084)) ([8ac683b](https://github.com/duriantaco/skylos/commit/8ac683b816cb27d243feda652dd213a00b088d69))
* **security:** cut FPs and demote low-risk findings ([#1063](https://github.com/duriantaco/skylos/issues/1063)) ([b4c6856](https://github.com/duriantaco/skylos/commit/b4c6856373a30a131f5f1fa273083b7477e3b013))
* **upload:** mention the symbol map in the Sends line ([#1075](https://github.com/duriantaco/skylos/issues/1075)) ([8f2dada](https://github.com/duriantaco/skylos/commit/8f2dada7d4e9b74707620b59a7bdc43c1b1be8a1))


### Performance Improvements

* **ai-defects:** reuse per-file dependency import analysis ([#1058](https://github.com/duriantaco/skylos/issues/1058)) ([adfa12d](https://github.com/duriantaco/skylos/commit/adfa12ddd2a876b2fec01769b837fc096b3967f1))

## [5.0.0](https://github.com/duriantaco/skylos/compare/v4.50.1...v5.0.0) (2026-10-23)


### Features

* **agents:** add `skylos agent recap`, hook activity in `skylos doctor`, and a live README badge ([#1012](https://github.com/duriantaco/skylos/pull/1012)) ([ba7a926](https://github.com/duriantaco/skylos/commit/ba7a92635ceea56bea7d221e0f440c589bdeba1f))
* **cicd:** add `skylos cicd agent-review` for approved Cloud PR reviews, with GitHub OIDC, bounded source bundles and a generated trusted workflow ([#1047](https://github.com/duriantaco/skylos/pull/1047)) ([0e4055c](https://github.com/duriantaco/skylos/commit/0e4055c70e3d8f1b0409227e4f16f6c514b3b5a4))
* **quality:** add idiom advice backed by source evidence for repeated imports, boolean branches, f-string conversions and handlers that only re-raise (`SKY-L036`–`SKY-L039`) ([#1042](https://github.com/duriantaco/skylos/pull/1042)) ([fa1c9a3](https://github.com/duriantaco/skylos/commit/fa1c9a340770bf7ae79f06dcc30fc76b9f202e0c))
* **security:** add Dependabot execution and cooldown checks, decoded-secret exposure, workflow obfuscation and trusted-publishing advice (`SKY-D360`–`SKY-D364`) ([#1043](https://github.com/duriantaco/skylos/pull/1043)) ([f806a0a](https://github.com/duriantaco/skylos/commit/f806a0a28a4585554414f5d0ef951b7cf87f1d5d))

### Bug Fixes

* **analyzer:** require source evidence for exclusions and live references; track import bindings and match mock targets exactly ([#1025](https://github.com/duriantaco/skylos/pull/1025)) ([f93ce5e](https://github.com/duriantaco/skylos/commit/f93ce5ec0ff72b3d737d359eb802952a264b68eb)), ([#1048](https://github.com/duriantaco/skylos/pull/1048)) ([d3d9d21](https://github.com/duriantaco/skylos/commit/d3d9d213f747f52af2fb806b99f5a9b4867b5f18))
* **dead-code:** verify dynamic lookups, lazy exports, browser entrypoints, registration and import evidence before marking code as used ([#1036](https://github.com/duriantaco/skylos/pull/1036)) ([55b81f3](https://github.com/duriantaco/skylos/commit/55b81f3dfbd9173d62bb7c2b737034250377fdc8)), ([#1044](https://github.com/duriantaco/skylos/pull/1044)) ([8159626](https://github.com/duriantaco/skylos/commit/81596265441ab69562d2e130924612219a030ac0))
* **security:** resolve sink receivers from source bindings and classify filesystem reads, writes and exclusive creates using their actual open modes ([#1030](https://github.com/duriantaco/skylos/pull/1030)) ([59aecb8](https://github.com/duriantaco/skylos/commit/59aecb83dee2cd28d632e850eb6ceef587308160)), ([#1033](https://github.com/duriantaco/skylos/pull/1033)) ([f7accea](https://github.com/duriantaco/skylos/commit/f7acceae92ec6110ff14f875e2a4b402c0b48a5e))
* **security:** trace filesystem paths through exact call sites and helper callers, preserving safe, untrusted, unknown and incomplete provenance ([#1032](https://github.com/duriantaco/skylos/pull/1032)) ([d7ea15b](https://github.com/duriantaco/skylos/commit/d7ea15b1816423358f1a6dd3dedad16e74cd0f48)), ([#1039](https://github.com/duriantaco/skylos/pull/1039)) ([48c5f77](https://github.com/duriantaco/skylos/commit/48c5f770831d4a0d99b47cc961f13939cb2fc3f4))
* **security:** lock `SKY-D215` regressions for nested path-table lookups: retain proven safe temporary paths while reporting unsafe values and mutations and preserving unknown caller evidence ([#1052](https://github.com/duriantaco/skylos/pull/1052)) ([d2e0588](https://github.com/duriantaco/skylos/commit/d2e05884474bdc927fd199f051ed2cae9f8cdfae))
* **security:** verify SQL, LLM and web input safety evidence; validate URL guards and bound XSS helper tracing ([#1040](https://github.com/duriantaco/skylos/pull/1040)) ([58081f5](https://github.com/duriantaco/skylos/commit/58081f5f9a9bf2de61736cab8227dbf4c2b82c7c)), ([#1045](https://github.com/duriantaco/skylos/pull/1045)) ([929e7b3](https://github.com/duriantaco/skylos/commit/929e7b32d3cd3e339b5c0b564d386e2d60cf72fb))
* **security:** verify workflow credential exposure and actor authorization; follow GitHub Actions expressions, outputs and reachable triggers before reporting injection or cache risks ([#1035](https://github.com/duriantaco/skylos/pull/1035)) ([07e80f4](https://github.com/duriantaco/skylos/commit/07e80f4dfd4f899affdaa57bbba9e46776e59c4d)), ([#1043](https://github.com/duriantaco/skylos/pull/1043)) ([f806a0a](https://github.com/duriantaco/skylos/commit/f806a0a28a4585554414f5d0ef951b7cf87f1d5d))
* **secrets:** preserve scalar values when reading pnpm lockfile streams ([#1031](https://github.com/duriantaco/skylos/pull/1031)) ([34b5e20](https://github.com/duriantaco/skylos/commit/34b5e20478559193af7f0b9374c316650ee4440f))
* **dependencies:** verify declared and transitive import providers and explicit package scopes without treating unrelated lockfile entries as declarations ([#1041](https://github.com/duriantaco/skylos/pull/1041)) ([65994e3](https://github.com/duriantaco/skylos/commit/65994e38a037cfecef1fd0d3d9b787622f728c4f))
* **performance:** correct `SKY-P401`/`SKY-P403` receiver and control-flow analysis ([#1015](https://github.com/duriantaco/skylos/pull/1015)) ([7b5c5a3](https://github.com/duriantaco/skylos/commit/7b5c5a3f776e2be1a0db1f0a8d4015459c88fcd5))
* **quality:** correct metrics and typing scope, and report code left unused by PR changes ([#1016](https://github.com/duriantaco/skylos/pull/1016)) ([9d6255f](https://github.com/duriantaco/skylos/commit/9d6255f97000dae1fb6d15b6e45d6cdef840f5b1))
* **quality:** reduce false positives using source and control-flow evidence for mutable defaults, resource lifetimes, test code and security context ([#1013](https://github.com/duriantaco/skylos/pull/1013)) ([12ea15f](https://github.com/duriantaco/skylos/commit/12ea15f9c321b69e150afef878c66740f5022d50)), ([#1018](https://github.com/duriantaco/skylos/pull/1018)) ([47d631c](https://github.com/duriantaco/skylos/commit/47d631ccf255c5b7fc523daa1ea92c8bc5278e83))
* **quality:** respect pytest collection and typing contexts, preserve boolean-call evidence and keep advice scoped to the relevant code ([#1021](https://github.com/duriantaco/skylos/pull/1021)) ([5f4a478](https://github.com/duriantaco/skylos/commit/5f4a478ae4a5906847f6349c0e3b1b0e77597f07)), ([#1023](https://github.com/duriantaco/skylos/pull/1023)) ([2b0c305](https://github.com/duriantaco/skylos/commit/2b0c3050cca19b253fa299df88d38eebdf5db615))
* **quality:** require source and policy evidence for annotation, parameter, metric and design advice ([#1024](https://github.com/duriantaco/skylos/pull/1024)) ([7c2ce60](https://github.com/duriantaco/skylos/commit/7c2ce602caa374f400c50b12c61e28d79ee44331)), ([#1027](https://github.com/duriantaco/skylos/pull/1027)) ([f43e565](https://github.com/duriantaco/skylos/commit/f43e56538460426b54a1cfcef92619ed4b049ea3)), ([#1029](https://github.com/duriantaco/skylos/pull/1029)) ([2b15100](https://github.com/duriantaco/skylos/commit/2b151005d79f5471f356414e39ef658e5bea3854))
* **quality:** keep `SKY-L036`–`SKY-L039` style advice out of default displays and gates while retaining raw JSON records; `--all-advice` and explicit rule selection include it ([#1046](https://github.com/duriantaco/skylos/pull/1046)) ([9a98c5e](https://github.com/duriantaco/skylos/commit/9a98c5e51c34be70c1e813c538b39620a6d7f494))
* **reporting:** combine complexity advice per function, preserve raw findings and count grouped advice consistently across reports, uploads and gates ([#1019](https://github.com/duriantaco/skylos/pull/1019)) ([91ac1ed](https://github.com/duriantaco/skylos/commit/91ac1ed2a8be3ac6f4785292a0a052d97676d175)), ([#1022](https://github.com/duriantaco/skylos/pull/1022)) ([5ecd621](https://github.com/duriantaco/skylos/commit/5ecd62166176cb3877aea58746d6408eafa09878)), ([#1049](https://github.com/duriantaco/skylos/pull/1049)) ([1c80c7e](https://github.com/duriantaco/skylos/commit/1c80c7e28a3c79cf0c1967842148dacf9d8a797d))
* **reporting:** normalize nested evidence and definition paths for uploads, keep receiver proofs relative to the scanned project, and mask external evidence paths ([#1050](https://github.com/duriantaco/skylos/pull/1050)) ([7999e8f](https://github.com/duriantaco/skylos/commit/7999e8fe439fe595980a0fad5a2984d167a42805))
* **ci:** fall back to a full scan when push history is unavailable and trigger releases after required checks finish ([#1017](https://github.com/duriantaco/skylos/pull/1017)) ([851d8b7](https://github.com/duriantaco/skylos/commit/851d8b7de377bddaa2223eeacbe4b73e2e77ad6d)), ([#1034](https://github.com/duriantaco/skylos/pull/1034)) ([2d9bda8](https://github.com/duriantaco/skylos/commit/2d9bda852c4a9431aadb6a2eef9c2f0e1e81ce67))

### Dependency Updates

* **deps:** update `mcp` to 1.30.0 and `aiohttp` to 3.14.4 ([#1020](https://github.com/duriantaco/skylos/pull/1020)) ([5479e14](https://github.com/duriantaco/skylos/commit/5479e140cb3e51b15a589222a987bb66e55884c1)), ([#1028](https://github.com/duriantaco/skylos/pull/1028)) ([6ff92db](https://github.com/duriantaco/skylos/commit/6ff92dbf5c4babaa6f75c95dfd25caced83fe11b))
* **deps:** update `certifi` to 2026.10.19 and the VS Code extension's `markdown-it` to 14.3.3 ([#1037](https://github.com/duriantaco/skylos/pull/1037)) ([087d87e](https://github.com/duriantaco/skylos/commit/087d87e35aa56acf1fd785b50dfceb11f9b9bf02)), ([#1038](https://github.com/duriantaco/skylos/pull/1038)) ([9f21b78](https://github.com/duriantaco/skylos/commit/9f21b7851a7ad1ad298ddd5f561f8400af24703f))

## [4.50.1](https://github.com/duriantaco/skylos/compare/v4.50.0...v4.50.1) (2026-10-15)


### Bug Fixes

* **security:** stop scanned repos from running commands through git config ([#1009](https://github.com/duriantaco/skylos/issues/1009)) ([11d12cd](https://github.com/duriantaco/skylos/commit/11d12cd313db8f78b407fdda1d7e9e5a2d8724be))

## [4.50.0](https://github.com/duriantaco/skylos/compare/v4.49.1...v4.50.0) (2026-10-15)

### Features

* Add `skylos feedback` and explicit agent-run upload consent; `--no-upload` takes precedence and run summaries omit the OS username.
* Bundle native Go engines in platform wheels and document CLI network requests.

### Scan and workflow improvements

* Improve partial-analysis reporting, framework entry-point recognition, dead-code confidence and dependency configuration handling.
* Improve security and secret detection, including typed constants and bare `noqa` handling.
* Reuse PR review summaries, avoid repeated inline comments and support merge queues.

These changes are included from [#1006](https://github.com/duriantaco/skylos/pull/1006). Unused-parameter and experimental Rust findings are hidden by default. Go rule severities change: G203/G260 to MEDIUM and G206 to LOW.

## [4.49.1](https://github.com/duriantaco/skylos/compare/v4.49.0...v4.49.1) (2026-10-15)


### Bug Fixes

* **cli:** keep reviews across unrelated commits, catch removed auth decorators ([#1003](https://github.com/duriantaco/skylos/issues/1003)) ([ee3e045](https://github.com/duriantaco/skylos/commit/ee3e0454305aad4df2deb0b1a3f826aeca936f26))
* **go:** drop the keyword-only hardcoded-secret rule ([#1007](https://github.com/duriantaco/skylos/issues/1007)) ([c03633b](https://github.com/duriantaco/skylos/commit/c03633be751efee0ebe526e67c3388af64519df4))
* **security:** detect bypassed object ownership checks ([#1005](https://github.com/duriantaco/skylos/issues/1005)) ([377ce4d](https://github.com/duriantaco/skylos/commit/377ce4de9ce40f18a461d4b8dd7b6fe44b7f74ee))
* **security:** reset module state and remove basename read exemption ([#1002](https://github.com/duriantaco/skylos/issues/1002)) ([ac7b201](https://github.com/duriantaco/skylos/commit/ac7b201a93ed79818ec7fa42c4dd7d6a39e3a450))

## [4.49.0](https://github.com/duriantaco/skylos/compare/v4.48.0...v4.49.0) (2026-10-14)


### Features

* **agents:** human approval for risky PRs, guardrail and AI-agent workflow rules, hook v2, done failure origins and orphans ([#998](https://github.com/duriantaco/skylos/issues/998)) ([4b956b0](https://github.com/duriantaco/skylos/commit/4b956b02ce97e4bec911ff254d66cde80d82f6b1))


### Bug Fixes

* **agents:** production hardening for the agent-guardrails checks ([#1001](https://github.com/duriantaco/skylos/issues/1001)) ([1327e36](https://github.com/duriantaco/skylos/commit/1327e36659e2b37dcf4116722d41e7b180161072))
* **cicd:** let a person's approval unblock the risk review check ([#1000](https://github.com/duriantaco/skylos/issues/1000)) ([bb5dc94](https://github.com/duriantaco/skylos/commit/bb5dc94dcbe354c33b1b09a64eee14671f2f38c7))

## [4.48.0](https://github.com/duriantaco/skylos/compare/v4.47.2...v4.48.0) (2026-10-12)


### Features

* **cicd:** print done settings for Vitest and Jest in cicd init ([#997](https://github.com/duriantaco/skylos/issues/997)) ([c79cdc5](https://github.com/duriantaco/skylos/commit/c79cdc5aa3079ad2fa1311901479f0936f14bd26))
* **cli:** explain security evidence and scan coverage ([#985](https://github.com/duriantaco/skylos/issues/985)) ([8458ed2](https://github.com/duriantaco/skylos/commit/8458ed22f3228b27af9faa7be216e8b54e38d6e0))
* **gate:** fail on critical AI-code issues by default and always print the verdict ([#991](https://github.com/duriantaco/skylos/issues/991)) ([cb6f54a](https://github.com/duriantaco/skylos/commit/cb6f54aa9425dbe77a9b8a03c8114cd380c302e3))
* **hooks:** block shell commands that print secrets ([#996](https://github.com/duriantaco/skylos/issues/996)) ([e711fcd](https://github.com/duriantaco/skylos/commit/e711fcdc480113410bc415d2b14797feba077c77))
* **provenance:** record agent edits and preserve commit associations ([#958](https://github.com/duriantaco/skylos/issues/958)) ([20b62cc](https://github.com/duriantaco/skylos/commit/20b62ccde53212a389552f8f37502c97119f0706))
* **reporting:** replace blended grades with clear scan assessments ([#983](https://github.com/duriantaco/skylos/issues/983)) ([386718e](https://github.com/duriantaco/skylos/commit/386718e3fe0a14c4d29961f09d6d35eacd39593d))
* **scan:** skip generated files and reserve critical for shipped code ([#992](https://github.com/duriantaco/skylos/issues/992)) ([d0bf61c](https://github.com/duriantaco/skylos/commit/d0bf61c79a75a58a40b3f518693366f829db338d))


### Bug Fixes

* **cli:** enforce scan coverage and catch PR dead-code regressions ([#984](https://github.com/duriantaco/skylos/issues/984)) ([5119cc9](https://github.com/duriantaco/skylos/commit/5119cc95144bea215820bc25d9ee60e4d208ed63))
* **cli:** improve help, reports and CI setup safety ([#965](https://github.com/duriantaco/skylos/issues/965)) ([9db0c2e](https://github.com/duriantaco/skylos/commit/9db0c2ee41629a2043641f593f335889545d4d35))
* **cli:** show workspace naming and handle invalid credit responses ([#966](https://github.com/duriantaco/skylos/issues/966)) ([086ba1f](https://github.com/duriantaco/skylos/commit/086ba1f46e6facc1db579d55c8aa72d051c975a6))
* **dead-code:** next.js conventions, php type references and laravel ([#990](https://github.com/duriantaco/skylos/issues/990)) ([0111d5c](https://github.com/duriantaco/skylos/commit/0111d5c3156face3e399e3533b232162b8772b5a))
* **dead-code:** recognize bounded Flask and Django entrypoints ([#972](https://github.com/duriantaco/skylos/issues/972)) ([9eb23cd](https://github.com/duriantaco/skylos/commit/9eb23cd4cdbffeeacecbd417758b747c40c002b5))
* **dead-code:** stop getattr hiding unrelated dead code ([#971](https://github.com/duriantaco/skylos/issues/971)) ([56f1545](https://github.com/duriantaco/skylos/commit/56f1545351676f5625506c268ae31da8c20a7e12))
* **deps:** read requirements like pip, pnpm lockfiles and setup.cfg ([#988](https://github.com/duriantaco/skylos/issues/988)) ([bae44e6](https://github.com/duriantaco/skylos/commit/bae44e63e16625a49fbe8cc1733362dd77657d8a))
* **docs:** correct claims and standardize CLI plan names ([#967](https://github.com/duriantaco/skylos/issues/967)) ([a0c77f4](https://github.com/duriantaco/skylos/commit/a0c77f4c1658ab192ee76ef93f31f9f135cab98d))
* **doctor:** detect the native accelerator and correct build advice ([#961](https://github.com/duriantaco/skylos/issues/961)) ([7a31d92](https://github.com/duriantaco/skylos/commit/7a31d92293a1fc05b62547428e468468881093fc))
* **gate:** explain results and count custom findings ([#963](https://github.com/duriantaco/skylos/issues/963)) ([199ed4e](https://github.com/duriantaco/skylos/commit/199ed4e98d512dbea9078d8cdbd328cb4572007a))
* **packaging:** pin PyPI README links to the release tag ([#979](https://github.com/duriantaco/skylos/issues/979)) ([556e8fc](https://github.com/duriantaco/skylos/commit/556e8fc8d523f6d3d1a5c3cf4387509d181e4c58))
* **quality:** require diagnostic evidence for debug output ([#968](https://github.com/duriantaco/skylos/issues/968)) ([95cb62f](https://github.com/duriantaco/skylos/commit/95cb62ffe3b67b0417b59fa54291e986b9a196b6))
* **sca:** disclose non-registry uv sources without failing valid scans ([#994](https://github.com/duriantaco/skylos/issues/994)) ([0cb9bee](https://github.com/duriantaco/skylos/commit/0cb9bee2979060f778714f5f68d38d9c88549cb0))
* **scan:** keep full scans whole when the tree has uncommitted edits ([#962](https://github.com/duriantaco/skylos/issues/962)) ([5754fa3](https://github.com/duriantaco/skylos/commit/5754fa370596cd5bb666968386eea628cf2383ec))
* **scan:** reduce false alarms while preserving dangerous command detection ([#964](https://github.com/duriantaco/skylos/issues/964)) ([a522560](https://github.com/duriantaco/skylos/commit/a5225604d04405f7d3b534a2392ff295ae186840))
* **secrets:** distinguish descriptive token labels from credentials ([#995](https://github.com/duriantaco/skylos/issues/995)) ([4102f1e](https://github.com/duriantaco/skylos/commit/4102f1ea31540cad7392736767ea7e40568293a7))
* **security:** block authentication loss in PR gates and done ([#973](https://github.com/duriantaco/skylos/issues/973)) ([16df15a](https://github.com/duriantaco/skylos/commit/16df15a3f7e2cba01064a62125d4d2acb3c5a07e))
* **security:** stop false positives on test clients, fixed hosts and CI setup ([#989](https://github.com/duriantaco/skylos/issues/989)) ([03c6818](https://github.com/duriantaco/skylos/commit/03c681831ce4bc9122b3523ba39222c2df568451))
* **skills:** hide repository maintenance skills from discovery ([#982](https://github.com/duriantaco/skylos/issues/982)) ([764f5f1](https://github.com/duriantaco/skylos/commit/764f5f1779e04e497365c7a21b8fd55716d2fae8))
* **typescript:** parse valid syntax tree-sitter-typescript rejects ([#987](https://github.com/duriantaco/skylos/issues/987)) ([1aeae3d](https://github.com/duriantaco/skylos/commit/1aeae3d8dfa57b04043af6c23a94e36ecab507e5))
* **vscode:** correct listing claims and shrink extension package ([#981](https://github.com/duriantaco/skylos/issues/981)) ([55b4f5d](https://github.com/duriantaco/skylos/commit/55b4f5dc1ca4eed6e3f20a59d6a0974fd824164c))


### Performance Improvements

* **analyzer:** speed up repeated attribute scoring without changing results ([#975](https://github.com/duriantaco/skylos/issues/975)) ([e11b183](https://github.com/duriantaco/skylos/commit/e11b18373fa352b55f516b855394a235b0484ec7))
* **cli:** avoid unused report JSON copies ([#974](https://github.com/duriantaco/skylos/issues/974)) ([1da322a](https://github.com/duriantaco/skylos/commit/1da322af1b709ce55c87a6093d3db1992c274f99))


### Documentation

* **mcp:** explain tool inputs, effects and result resources ([#980](https://github.com/duriantaco/skylos/issues/980)) ([61f09fb](https://github.com/duriantaco/skylos/commit/61f09fbc5dacc65a60404a59d5c01240daccc81e))
* **packaging:** clarify Python scope and package links ([#977](https://github.com/duriantaco/skylos/issues/977)) ([82cfb4d](https://github.com/duriantaco/skylos/commit/82cfb4de71d0bc23ed81d46078f6ce7d6a8beaf7))
* **readme:** lead with Python checks and common commands ([#978](https://github.com/duriantaco/skylos/issues/978)) ([b0e38d8](https://github.com/duriantaco/skylos/commit/b0e38d895f5b473e7ed2080560173c2a14cc40ab))

## [4.47.2](https://github.com/duriantaco/skylos/compare/v4.47.1...v4.47.2) (2026-10-08)


### Bug Fixes

* **agent:** stop pip install -e build metadata from marking the done receipt dirty ([#955](https://github.com/duriantaco/skylos/issues/955)) ([5fe7843](https://github.com/duriantaco/skylos/commit/5fe7843e4b894248302ece7cba6e906056846cc8))
* **scan:** stop false positives on SQLAlchemy types and signed webhooks ([#954](https://github.com/duriantaco/skylos/issues/954)) ([ac0bb51](https://github.com/duriantaco/skylos/commit/ac0bb513467a889ece4d4897f55c71684eff8f82))

## [4.47.1](https://github.com/duriantaco/skylos/compare/v4.47.0...v4.47.1) (2026-10-07)


### Bug Fixes

* **output:** print finding text literally and keep analyzer logs out of normal runs ([#952](https://github.com/duriantaco/skylos/issues/952)) ([66e96df](https://github.com/duriantaco/skylos/commit/66e96df3c1bedc378313173324c43bfe94ea81b7))

## [4.47.0](https://github.com/duriantaco/skylos/compare/v4.46.0...v4.47.0) (2026-10-07)


### Features

* **agent:** report silenced checks and cut done-gate false blocks ([#949](https://github.com/duriantaco/skylos/issues/949)) ([a87069c](https://github.com/duriantaco/skylos/commit/a87069c819be712c8b631f3453ee95c2401fcedc))


### Bug Fixes

* **cloud:** upload even when the workspace has 0 credits ([#950](https://github.com/duriantaco/skylos/issues/950)) ([2d13c39](https://github.com/duriantaco/skylos/commit/2d13c39b3a04efb7ad928ba67cde46f4f9a6165a))

## [4.46.0](https://github.com/duriantaco/skylos/compare/v4.45.0...v4.46.0) (2026-10-06)


### Features

* **agent:** block code that special-cases the tests in the done gate ([#943](https://github.com/duriantaco/skylos/issues/943)) ([db69589](https://github.com/duriantaco/skylos/commit/db69589d1dd2d63d6a4037207ea9922f9700518b))
* **ci:** generate a working gated-PR workflow with skylos cicd init ([#944](https://github.com/duriantaco/skylos/issues/944)) ([7bf292c](https://github.com/duriantaco/skylos/commit/7bf292c786b0259676deb14d11d1a7a2d1ff7dc3))


### Bug Fixes

* **scan:** resolve dead-code references by language and method owner ([#946](https://github.com/duriantaco/skylos/issues/946)) ([b8be9c4](https://github.com/duriantaco/skylos/commit/b8be9c4400d696b7abd5c81e13d98c11a76f618a))

## [4.45.0](https://github.com/duriantaco/skylos/compare/v4.44.0...v4.45.0) (2026-10-05)


### Features

* **agent:** check JS and TS tests in the done gate ([#939](https://github.com/duriantaco/skylos/issues/939)) ([81ce54a](https://github.com/duriantaco/skylos/commit/81ce54a11d3dd49058ae89ac349cc6203521cde7))


### Bug Fixes

* **agent:** report unchecked hook actions and start the MCP server wi… ([#940](https://github.com/duriantaco/skylos/issues/940)) ([77010d8](https://github.com/duriantaco/skylos/commit/77010d8f13a298208eb1ecd8f2c35df86b80ebd0))

## [4.44.0](https://github.com/duriantaco/skylos/compare/v4.43.2...v4.44.0) (2026-10-04)


### Features

* **agent:** verify session stops and changed-line tests ([#932](https://github.com/duriantaco/skylos/issues/932)) ([7a597ad](https://github.com/duriantaco/skylos/commit/7a597ad0f9c0caf16d3043db661ca930917bc5d3))
* **cloud:** show upload trust and add --require-trusted-upload ([#935](https://github.com/duriantaco/skylos/issues/935)) ([7ec7637](https://github.com/duriantaco/skylos/commit/7ec76375b46719f36d389ef45a4e1b9926fe90da))


### Bug Fixes

* **scan:** correct false python import reports and missed code checks ([#937](https://github.com/duriantaco/skylos/issues/937)) ([f989704](https://github.com/duriantaco/skylos/commit/f98970463a140734b0682102212c8a1262e182ad))

## [4.43.2](https://github.com/duriantaco/skylos/compare/v4.43.1...v4.43.2) (2026-10-01)


### Bug Fixes

* **dependencies:** validate python import provider evidence ([#930](https://github.com/duriantaco/skylos/issues/930)) ([92dd37b](https://github.com/duriantaco/skylos/commit/92dd37beb8c4896576a854bcfdffbcd18ae8dc5e))
* **scan:** complete scans without ripgrep and explain upload failures ([#928](https://github.com/duriantaco/skylos/issues/928)) ([5edd9e5](https://github.com/duriantaco/skylos/commit/5edd9e5aaf251eddb0129c35274f165a30378fc3))

## [4.43.1](https://github.com/duriantaco/skylos/compare/v4.43.0...v4.43.1) (2026-10-01)


### Bug Fixes

* **quality:** reduce false positives in python rules ([#923](https://github.com/duriantaco/skylos/issues/923)) ([106555c](https://github.com/duriantaco/skylos/commit/106555ca8dd81cf9264a8f232403c3a9d016bde6))

## [4.43.0](https://github.com/duriantaco/skylos/compare/v4.42.0...v4.43.0) (2026-09-30)


### Features

* **agent:** add project standards skills and quality gates ([#915](https://github.com/duriantaco/skylos/issues/915)) ([0572bfb](https://github.com/duriantaco/skylos/commit/0572bfb4606c940edc72995c72e069bd7fcf93ff))
* **quality:** reduce FPs and attest upload coverage ([#918](https://github.com/duriantaco/skylos/issues/918)) ([ddaff2b](https://github.com/duriantaco/skylos/commit/ddaff2b039fc71687edbdbb5679375fe95475afa))


### Bug Fixes

* **security:** trace urllib Request destination for SSRF ([#916](https://github.com/duriantaco/skylos/issues/916)) ([ddcb7de](https://github.com/duriantaco/skylos/commit/ddcb7de4eebc55809f5f41a9b5606cf891b86c9d))

## [4.42.0](https://github.com/duriantaco/skylos/compare/v4.41.0...v4.42.0) (2026-09-29)


### Features

* **defend:** add semantic flow evidence for Python LLM output validation ([#908](https://github.com/duriantaco/skylos/issues/908)) ([45199c0](https://github.com/duriantaco/skylos/commit/45199c0d9bd353d7980adf2413ff19509b2c9335))


### Bug Fixes

* **agent:** render behavior tables for console encoding ([#911](https://github.com/duriantaco/skylos/issues/911)) ([b6c275c](https://github.com/duriantaco/skylos/commit/b6c275c44bf6b374d6899bf485207ceb1ae797f5))
* **release:** wait for required CI before creating releases ([#909](https://github.com/duriantaco/skylos/issues/909)) ([cee7d68](https://github.com/duriantaco/skylos/commit/cee7d68a5e0001c1ef972d15722fd2465a921d47))
* **typescript:** exempt test callbacks from length rule ([#914](https://github.com/duriantaco/skylos/issues/914)) ([73d5c42](https://github.com/duriantaco/skylos/commit/73d5c42e7df0b32045aaffae7ef976293ef8d399))
* **upload:** print why the gate failed and send the checks that ran ([#912](https://github.com/duriantaco/skylos/issues/912)) ([31fbc74](https://github.com/duriantaco/skylos/commit/31fbc7421772a5a866bc917f8609d61daacab93d))
* **verify:** exclude known external TS imports from local proof ([#913](https://github.com/duriantaco/skylos/issues/913)) ([bb1ee5b](https://github.com/duriantaco/skylos/commit/bb1ee5b152c4491007c53707da00382b6939d626))

## [4.41.0](https://github.com/duriantaco/skylos/compare/v4.40.0...v4.41.0) (2026-09-28)


### Features

* **upload:** report checkout state for commit grades ([#906](https://github.com/duriantaco/skylos/issues/906)) ([98729ec](https://github.com/duriantaco/skylos/commit/98729ec9500f39a5394048ead3b969a7568068d9))


### Bug Fixes

* **json:** align AI provenance counts with finding arrays ([#907](https://github.com/duriantaco/skylos/issues/907)) ([409e2bd](https://github.com/duriantaco/skylos/commit/409e2bd50047014ff95495aed7900a33cdc9b5a2))
* **upload:** accept Skylos Cloud's storage upload URL for large reports ([#904](https://github.com/duriantaco/skylos/issues/904)) ([3dd95d3](https://github.com/duriantaco/skylos/commit/3dd95d365645cdd57b76e6ee8250fc229246d5ab))

## [4.40.0](https://github.com/duriantaco/skylos/compare/v4.39.2...v4.40.0) (2026-09-28)


### Features

* **agent:** make skylos safer and less noisy for agents ([#892](https://github.com/duriantaco/skylos/issues/892)) ([979b71d](https://github.com/duriantaco/skylos/commit/979b71d0f382e51fd62f09fc5b26cb78eb105941))
* **sca:** add npm publisher change review ([#895](https://github.com/duriantaco/skylos/issues/895)) ([a554fd9](https://github.com/duriantaco/skylos/commit/a554fd96a4a27e3cef09002c9e97a775270030af))


### Bug Fixes

* **agent:** enforce secret policy and report scan coverage ([#896](https://github.com/duriantaco/skylos/issues/896)) ([bf438a5](https://github.com/duriantaco/skylos/commit/bf438a567ea646de8f4c8047a3b68de5739fa2c9))
* **security:** preserve path findings when input source is uncertain ([#897](https://github.com/duriantaco/skylos/issues/897)) ([0f6ccc8](https://github.com/duriantaco/skylos/commit/0f6ccc8eafdcbb35a15e277d760ffefc318bf89f))
* **upload:** stop uploads failing for avoidable reasons ([#898](https://github.com/duriantaco/skylos/issues/898)) ([220ea2a](https://github.com/duriantaco/skylos/commit/220ea2a386e27b4493ea49f69e96dce783e208d1))

## [4.39.2](https://github.com/duriantaco/skylos/compare/v4.39.1...v4.39.2) (2026-09-25)


### Bug Fixes

* **csharp:** surface benchmark findings and report coverage accurately ([#890](https://github.com/duriantaco/skylos/issues/890)) ([627cb06](https://github.com/duriantaco/skylos/commit/627cb062dd4481f3f801c7735a3e6ba40315ca2c))

## [4.39.1](https://github.com/duriantaco/skylos/compare/v4.39.0...v4.39.1) (2026-09-24)


### Bug Fixes

* **sca:** support pnpm multi-document lockfiles ([#886](https://github.com/duriantaco/skylos/issues/886)) ([5b3a4f6](https://github.com/duriantaco/skylos/commit/5b3a4f6f15585224a553ce62e59188a35a03e018))
* **typescript:** avoid D251 for non-auth session IDs ([#888](https://github.com/duriantaco/skylos/issues/888)) ([b5dd956](https://github.com/duriantaco/skylos/commit/b5dd956dccd62931bd5bb32bded48376f1a5db6b))

## [4.39.0](https://github.com/duriantaco/skylos/compare/v4.38.0...v4.39.0) (2026-09-23)


### Features

* **action:** scan pinned container images with Trivy ([#863](https://github.com/duriantaco/skylos/issues/863)) ([3e3dbbb](https://github.com/duriantaco/skylos/commit/3e3dbbb7fb6b6da00e8c6712004a808969f7efb9))
* **agent:** add optional Jev dead-code review and benchmarks ([#883](https://github.com/duriantaco/skylos/issues/883)) ([32133c0](https://github.com/duriantaco/skylos/commit/32133c0cc61d1314127cfcc1786814c6b99af67a))
* **cli:** add --format json-ci for compact CI/agent JSON output ([#869](https://github.com/duriantaco/skylos/issues/869)) ([25b472d](https://github.com/duriantaco/skylos/commit/25b472db97eb822a0ebf911211f146dc2d4ec26f))
* **container:** import trivy image vulnerability reports ([#860](https://github.com/duriantaco/skylos/issues/860)) ([170e25e](https://github.com/duriantaco/skylos/commit/170e25e02244ff968f72a32908ce0fd5052045e1))
* **container:** scan pinned images with Trivy ([#862](https://github.com/duriantaco/skylos/issues/862)) ([f62d655](https://github.com/duriantaco/skylos/commit/f62d655cfee11f1b18c522d45f8f5f84f525db5f))
* **cpp:** add conservative C++ source analysis ([#868](https://github.com/duriantaco/skylos/issues/868)) ([20585f3](https://github.com/duriantaco/skylos/commit/20585f3cd90c8199ef6dc9c7dc15fc982d3ae8d7))
* **preflight:** verify GPU artifacts against fleet ([#872](https://github.com/duriantaco/skylos/issues/872)) ([2d8b62e](https://github.com/duriantaco/skylos/commit/2d8b62e28aeb3c6c3e921f6f965192f8dc604658))
* **sca:** scan npm shrinkwrap lockfiles ([#864](https://github.com/duriantaco/skylos/issues/864)) ([8537c0a](https://github.com/duriantaco/skylos/commit/8537c0a93d8f8efc4efa61e52d4407e6af8679a0))
* **sca:** scan Pipfile.lock dependencies ([#865](https://github.com/duriantaco/skylos/issues/865)) ([82d463a](https://github.com/duriantaco/skylos/commit/82d463adccc1afce37f4f808cb0a810630f902ec))


### Bug Fixes

* **architecture:** analyze TypeScript and JavaScript import graphs ([#882](https://github.com/duriantaco/skylos/issues/882)) ([d46c52a](https://github.com/duriantaco/skylos/commit/d46c52a846b31d278b057c5496d7050703663345))
* **cicd:** scope PR findings and fail closed on diff errors ([#867](https://github.com/duriantaco/skylos/issues/867)) ([86cf012](https://github.com/duriantaco/skylos/commit/86cf0121906659b85da7628fb82626ea78e57bb5))
* **dead-code:** preserve TypeScript package barrel exports ([#881](https://github.com/duriantaco/skylos/issues/881)) ([1520f65](https://github.com/duriantaco/skylos/commit/1520f65627b4f23eb12e36f6775c557d9ab81f82))
* **dead-code:** respect TypeScript binding ownership ([#879](https://github.com/duriantaco/skylos/issues/879)) ([0dd1b1b](https://github.com/duriantaco/skylos/commit/0dd1b1b28bbc279e9ca19f081a2e4ec7038090cc))
* **policy:** prevent false positive SKY-R101 and SKY-R102 on non-Pyth… ([#880](https://github.com/duriantaco/skylos/issues/880)) ([bff468e](https://github.com/duriantaco/skylos/commit/bff468ea7af9225714d08ed181a6f1fd3ac58ddb))

## [4.38.0](https://github.com/duriantaco/skylos/compare/v4.37.0...v4.38.0) (2026-09-17)


### Features

* **gitlab:** add code quality reports and managed CI uploads ([#851](https://github.com/duriantaco/skylos/issues/851)) ([480faa4](https://github.com/duriantaco/skylos/commit/480faa470ad44fd2990e5fa20225260f5b7b302d))
* **sca:** add Poetry and Yarn scanning with offline SBOM export ([#854](https://github.com/duriantaco/skylos/issues/854)) ([fad21b3](https://github.com/duriantaco/skylos/commit/fad21b34995d89ee94022becf86abd1d1a344471))
* **sca:** scan pnpm lockfiles with workspace context ([#850](https://github.com/duriantaco/skylos/issues/850)) ([d9d9405](https://github.com/duriantaco/skylos/commit/d9d9405b41c9fba13679ebc196f3308352d713e5))
* **sca:** scan uv and npm lockfiles with advisory details ([#847](https://github.com/duriantaco/skylos/issues/847)) ([6bb2d05](https://github.com/duriantaco/skylos/commit/6bb2d056018c73fe8b8c9377d52a9a3a16c9c0c2))


### Bug Fixes

* **grep-verify:** keep rescue evidence inside the analyzer scan boundary ([#858](https://github.com/duriantaco/skylos/issues/858)) ([93b69dd](https://github.com/duriantaco/skylos/commit/93b69dd11e8d6dd9bc97891dd1170e96af53aca1))
* **java:** detect security issues across helper files and properties ([#856](https://github.com/duriantaco/skylos/issues/856)) ([2a814d1](https://github.com/duriantaco/skylos/commit/2a814d1365ab58499b16d9ed6f84446e7fa8fd6b))
* **sca:** resolve CI security scan warnings ([#849](https://github.com/duriantaco/skylos/issues/849)) ([a54b5c6](https://github.com/duriantaco/skylos/commit/a54b5c638145c7cdc88523f833ccbdf35238c4fc))
* **security:** recognize literal pytest path parameters ([#859](https://github.com/duriantaco/skylos/issues/859)) ([afc6c6a](https://github.com/duriantaco/skylos/commit/afc6c6ab56b9971ab8f8e4b5db56e03ea8c59e4e))
* **typescript:** fold static esbuild entry points ([#853](https://github.com/duriantaco/skylos/issues/853)) ([a94808f](https://github.com/duriantaco/skylos/commit/a94808fb581251e103bc7582cc2086489e186af0))


### Documentation

* **security:** add security research note ([#857](https://github.com/duriantaco/skylos/issues/857)) ([f3c974b](https://github.com/duriantaco/skylos/commit/f3c974b8577edae17bada7fd7322ec0c9399c7ba))

## [4.37.0](https://github.com/duriantaco/skylos/compare/v4.36.1...v4.37.0) (2026-09-13)


### Features

* **deadcode:** detect unreachable nested python functions and closures ([#840](https://github.com/duriantaco/skylos/issues/840)) ([b3e27e2](https://github.com/duriantaco/skylos/commit/b3e27e25f9a4e14e49c3b19ea2cbf78312cb5997))
* **deadcode:** detect unreachable python function groups, also harden grep verification ([#830](https://github.com/duriantaco/skylos/issues/830)) ([e893ffd](https://github.com/duriantaco/skylos/commit/e893ffdeab9d65e9f4f102b918c729300a1bccd3))
* **deadcode:** detect unreachable python methods using receiver resolution ([#831](https://github.com/duriantaco/skylos/issues/831)) ([37b8d86](https://github.com/duriantaco/skylos/commit/37b8d86c10ad7b09e1bc8ae845e4b6992c28ad60))
* **review:** remember reviewed findings across scans ([#842](https://github.com/duriantaco/skylos/issues/842)) ([635bc35](https://github.com/duriantaco/skylos/commit/635bc358f2acc4bca7703fc7f1a0b8c955d9cb19))
* **verification:** add explicit local and branch comparison baselines ([#829](https://github.com/duriantaco/skylos/issues/829)) ([d99e238](https://github.com/duriantaco/skylos/commit/d99e238f7e4533901c4dca3c8455326db78578f5))
* **verify:** compare Python working changes with HEAD ([#827](https://github.com/duriantaco/skylos/issues/827)) ([79756f8](https://github.com/duriantaco/skylos/commit/79756f8c74eee7514f440e7a6aaff372c6e5d6cd))


### Bug Fixes

* **ai-defects:** resolve nested local Python imports ([#843](https://github.com/duriantaco/skylos/issues/843)) ([7545406](https://github.com/duriantaco/skylos/commit/7545406eb19a095382b59ac7ca37208d513ffaf4))
* **circular:** make cycle selection independent of iteration order ([#838](https://github.com/duriantaco/skylos/issues/838)) ([5124f28](https://github.com/duriantaco/skylos/commit/5124f281d9fe021d5fc7fafdf0167a8c18cc7332))
* **circular:** skip fallback self-cycles ([#834](https://github.com/duriantaco/skylos/issues/834)) ([08a6542](https://github.com/duriantaco/skylos/commit/08a6542268cc82bc3607d53e6f5044f9d09c09f5))
* **deadcode:** handle SKY-E003 references and reporting ([#846](https://github.com/duriantaco/skylos/issues/846)) ([be5d67f](https://github.com/duriantaco/skylos/commit/be5d67fe862ecd9b12ba6673943611412b0b49c2))
* **typescript:** honor inline skylos ignore comments ([#845](https://github.com/duriantaco/skylos/issues/845)) ([c23dbff](https://github.com/duriantaco/skylos/commit/c23dbffe070b797cdeca695cfc1ab433cef0cdc0))


### Performance Improvements

* **deadcode:** reuse resolved paths within analysis passes ([#841](https://github.com/duriantaco/skylos/issues/841)) ([af82e8a](https://github.com/duriantaco/skylos/commit/af82e8ae68c487a79960fec426b6f1ce0dbe3297))

## [4.36.1](https://github.com/duriantaco/skylos/compare/v4.36.0...v4.36.1) (2026-09-08)


### Bug Fixes

* **ai-defect:** avoid API warnings when package metadata is unavailable ([#819](https://github.com/duriantaco/skylos/issues/819)) ([f80c5a3](https://github.com/duriantaco/skylos/commit/f80c5a3f5d4b16d57300d23272b7fce4bd1ff5ff))
* **ai-defect:** reject keywords for APIs with no parameters ([#823](https://github.com/duriantaco/skylos/issues/823)) ([5eb60f0](https://github.com/duriantaco/skylos/commit/5eb60f083856b4616dc348d0b6e92620ad4eb6ba))
* **analyzer:** skip unsupported files before worker dispatch ([#815](https://github.com/duriantaco/skylos/issues/815)) ([f28a34a](https://github.com/duriantaco/skylos/commit/f28a34a28b299597b88438b10cd90e49eae70ba7))
* **analyzer:** track m3u8 client callbacks from live callers ([#813](https://github.com/duriantaco/skylos/issues/813)) ([0aa9ce0](https://github.com/duriantaco/skylos/commit/0aa9ce04edfe3b38f269f05733965df9256d193a))
* **deps:** use published dependency minimums ([#825](https://github.com/duriantaco/skylos/issues/825)) ([900459a](https://github.com/duriantaco/skylos/commit/900459a51a04547c9cb530a2961879ba808ae80d))
* **quality:** check all lock pairs in compound with statements ([#824](https://github.com/duriantaco/skylos/issues/824)) ([dd17dae](https://github.com/duriantaco/skylos/commit/dd17dae551ddb980046f4df5f7c9a9333bf8303b))
* **remediation:** correct dependency graph sorting ([#821](https://github.com/duriantaco/skylos/issues/821)) ([1dbf929](https://github.com/duriantaco/skylos/commit/1dbf92936e2dfbe5ddcb2d5c134725b419ad918b))
* **rules:** drop phantom SKY-D214 rule ([#785](https://github.com/duriantaco/skylos/issues/785)) ([a8ca42e](https://github.com/duriantaco/skylos/commit/a8ca42ed14ab9a510f5b8d472c893d0fefe7301d))
* **typescript:** recognize VitePress and Windows script entries ([#822](https://github.com/duriantaco/skylos/issues/822)) ([fc2a954](https://github.com/duriantaco/skylos/commit/fc2a954baff07d6cbe4a2cd15e997100cf2e2446))
* **typescript:** resolve package entries outside src ([#820](https://github.com/duriantaco/skylos/issues/820)) ([25f64cf](https://github.com/duriantaco/skylos/commit/25f64cfe53701885da06fa24b333c96ee3cca8e9))

## [4.36.0](https://github.com/duriantaco/skylos/compare/v4.35.0...v4.36.0) (2026-09-07)


### Features

* **ai-defect:** flag mirrored dependency version bumps ([#808](https://github.com/duriantaco/skylos/issues/808)) ([aefc020](https://github.com/duriantaco/skylos/commit/aefc020d1acd9f3429e49b0e516c9d555074133b))


### Bug Fixes

* **ai-defect:** continue checks after failed Python files ([#796](https://github.com/duriantaco/skylos/issues/796)) ([b1d0ad7](https://github.com/duriantaco/skylos/commit/b1d0ad7cd4eff2ef8c7335a1fd71cdda6670a002))
* **ai-defect:** make SKY-A103 findings complete and deterministic ([#793](https://github.com/duriantaco/skylos/issues/793)) ([7536054](https://github.com/duriantaco/skylos/commit/7536054680f1ca4415b026913f9679a2e9cab186))
* **ai-defect:** report CI permission signals reliably ([#792](https://github.com/duriantaco/skylos/issues/792)) ([1172878](https://github.com/duriantaco/skylos/commit/1172878a73f14ec495bfacfa51e838df0c42e0a9))
* **ai-defect:** resolve imported JS barrel exports ([#799](https://github.com/duriantaco/skylos/issues/799)) ([2983f8f](https://github.com/duriantaco/skylos/commit/2983f8f885a379cf5457f6c61e2d172b4b0b925f))
* **analyzer:** deterministic module name for multi source-root paths ([#780](https://github.com/duriantaco/skylos/issues/780)) ([0e96fdb](https://github.com/duriantaco/skylos/commit/0e96fdbfd1638a0a78db0ba71df2d20a75343d8e))
* **analyzer:** preserve scan context in Git hooks ([#795](https://github.com/duriantaco/skylos/issues/795)) ([38124e7](https://github.com/duriantaco/skylos/commit/38124e7a773bf403aa9681bf84c69c2f9d600fb3))
* **analyzer:** recognize declaration-only Python stubs ([#801](https://github.com/duriantaco/skylos/issues/801)) ([06b7fc3](https://github.com/duriantaco/skylos/commit/06b7fc3a17b55556a3daca0192f0709fdf2ec723))
* **analyzer:** reduce Django and Celery false positives ([#800](https://github.com/duriantaco/skylos/issues/800)) ([bc9ee49](https://github.com/duriantaco/skylos/commit/bc9ee49cf1c4118e12d87206aa1a03ef041c2cd5))
* **catalog:** swap SKY-F101/F102 rule descriptions ([#782](https://github.com/duriantaco/skylos/issues/782)) ([009931b](https://github.com/duriantaco/skylos/commit/009931b476ff17e62d8a0026bb73eac2a0f95a54))
* **cicd:** correct workflow rule locations and runner checks ([#807](https://github.com/duriantaco/skylos/issues/807)) ([43c9025](https://github.com/duriantaco/skylos/commit/43c90253c5adeaedfca0aa07bf239a7b84826d68))
* **cli:** report circular dependencies consistently ([#804](https://github.com/duriantaco/skylos/issues/804)) ([825717e](https://github.com/duriantaco/skylos/commit/825717e173439bc4082829053567be2779672075))
* **cwe:** correct 10 misaligned CWE mappings ([#784](https://github.com/duriantaco/skylos/issues/784)) ([9f1fbc1](https://github.com/duriantaco/skylos/commit/9f1fbc1b0acb4eee14d235ab189db6837de49e60))
* **jwt:** detect decode calls through import aliases and direct imports ([#783](https://github.com/duriantaco/skylos/issues/783)) ([f1184b1](https://github.com/duriantaco/skylos/commit/f1184b1c96d5f5816899e3e6b9bfa0ce304dd79e))
* **security:** prevent false SKY-D212 warnings on RegExp.exec() ([#806](https://github.com/duriantaco/skylos/issues/806)) ([975a3ad](https://github.com/duriantaco/skylos/commit/975a3ad2dde635ff9a2e1003c4dee5b30650ecfe))


### Performance Improvements

* **analysis:** share parsed ASTs across rule passes ([#779](https://github.com/duriantaco/skylos/issues/779)) ([f99402e](https://github.com/duriantaco/skylos/commit/f99402e5122c28ab6b3571f4a5e6b4281d27472c))
* **analyzer:** index export lookups ([#771](https://github.com/duriantaco/skylos/issues/771)) ([65bd38c](https://github.com/duriantaco/skylos/commit/65bd38c761b2dd76b014bbb295efbc5364c89b15))

## [4.35.0](https://github.com/duriantaco/skylos/compare/v4.34.0...v4.35.0) (2026-08-26)


### Features

* **quality:** detect generated-code mistakes ([#762](https://github.com/duriantaco/skylos/issues/762)) ([b59dbab](https://github.com/duriantaco/skylos/commit/b59dbabf11c40a9ace3ec4db063d9a60b9033abc))
* **typescript:** detect type evidence bypasses ([#761](https://github.com/duriantaco/skylos/issues/761)) ([e5d7236](https://github.com/duriantaco/skylos/commit/e5d723668cdc1e81b4fa4967ccfc57799f6f44f2))


### Bug Fixes

* **ai-defect:** recognize control-flow module exports ([#759](https://github.com/duriantaco/skylos/issues/759)) ([a1055d8](https://github.com/duriantaco/skylos/commit/a1055d8d32e7d3250763626131078145d158ef70))
* **ai-defect:** support PEP 735 dependency groups ([#764](https://github.com/duriantaco/skylos/issues/764)) ([46d21dc](https://github.com/duriantaco/skylos/commit/46d21dc856342bc0067c6152e45b5576768107cf))
* **analyzer:** tighten dead-code and SQL matching ([#770](https://github.com/duriantaco/skylos/issues/770)) ([7d71ee2](https://github.com/duriantaco/skylos/commit/7d71ee2014ff74c33b446994f24352393ef0b351))


### Performance Improvements

* **analyzer:** batch engine-sensitive space patterns ([#763](https://github.com/duriantaco/skylos/issues/763)) ([8a03fa4](https://github.com/duriantaco/skylos/commit/8a03fa4da8d5529ef87f991f9a1a88ec805d2e71))
* **analyzer:** index abstract override lookups ([#767](https://github.com/duriantaco/skylos/issues/767)) ([8c07ef9](https://github.com/duriantaco/skylos/commit/8c07ef916ab84cde0d4fa4d5b0dd5dcfd66d8067))
* **analyzer:** index qualified reference lookups ([#769](https://github.com/duriantaco/skylos/issues/769)) ([b0fbfdb](https://github.com/duriantaco/skylos/commit/b0fbfdb9f91aec0f19a666f36a033ee5a6fa93de))

## [4.34.0](https://github.com/duriantaco/skylos/compare/v4.33.2...v4.34.0) (2026-08-23)


### Features

* **security:** add TypeScript security proofs and trusted evidence ([#717](https://github.com/duriantaco/skylos/issues/717)) ([a514a63](https://github.com/duriantaco/skylos/commit/a514a639020bd6b377368e8e101a04567d35317d))


### Bug Fixes

* **ai-defect:** avoid oversized registry responses ([#751](https://github.com/duriantaco/skylos/issues/751)) ([0ffd3ce](https://github.com/duriantaco/skylos/commit/0ffd3ce7f6315ca273f6ed66c5be395a4954c971))
* **analyzer:** complete batched unicode verification ([#729](https://github.com/duriantaco/skylos/issues/729)) ([3f2cc94](https://github.com/duriantaco/skylos/commit/3f2cc942f476229ff6576bf8a23d2f0903b09db7))
* **analyzer:** fail closed on incomplete grep verification ([#727](https://github.com/duriantaco/skylos/issues/727)) ([d2510c2](https://github.com/duriantaco/skylos/commit/d2510c271b4c92748c1d7cc42f6b324dfccc6792))
* **analyzer:** scope diff verification to changed files ([#731](https://github.com/duriantaco/skylos/issues/731)) ([db51203](https://github.com/duriantaco/skylos/commit/db51203a391f2a4ec095fa967a6ca8beb552d4f5))
* **ci:** restrict Codecov coverage uploads ([#755](https://github.com/duriantaco/skylos/issues/755)) ([2361d68](https://github.com/duriantaco/skylos/commit/2361d684b317aeade41fae55b4600d63a8a88353))
* **danger:** fail closed on incomplete MCP analysis ([#726](https://github.com/duriantaco/skylos/issues/726)) ([448b433](https://github.com/duriantaco/skylos/commit/448b433a1f6b8760eec565d75a622c22328f9674))
* **dead-code:** preserve signature contract parameters ([#750](https://github.com/duriantaco/skylos/issues/750)) ([57606cc](https://github.com/duriantaco/skylos/commit/57606ccd060f1f261749d075dd2c625ea3cf60c9))
* **grep:** stream oversized verification results ([#757](https://github.com/duriantaco/skylos/issues/757)) ([9b3f2de](https://github.com/duriantaco/skylos/commit/9b3f2deb8961164e32d3733aedf7d74dd9add410))
* **quality:** break SKY-C401 clone-type ties deterministically ([#756](https://github.com/duriantaco/skylos/issues/756)) ([e7044e8](https://github.com/duriantaco/skylos/commit/e7044e8fc327705ea627c19d363fab46083ce1bb))
* **quality:** detect concrete ellipsis defaults ([#728](https://github.com/duriantaco/skylos/issues/728)) ([d4a047d](https://github.com/duriantaco/skylos/commit/d4a047d0d68257964b473d51f0e8b0c756a77708))
* **quality:** handle positional-only boolean traps and setters ([#719](https://github.com/duriantaco/skylos/issues/719)) ([c6364bd](https://github.com/duriantaco/skylos/commit/c6364bda41291bd37f1d8eba6e478c6864d62402))
* **quality:** handle positional-only defaults ([#709](https://github.com/duriantaco/skylos/issues/709)) ([d4a1c65](https://github.com/duriantaco/skylos/commit/d4a1c655c3aae6c3885221273e794e9cbafcea06))
* **sca:** handle npm dependency sections safely ([#752](https://github.com/duriantaco/skylos/issues/752)) ([cc57c69](https://github.com/duriantaco/skylos/commit/cc57c69abd8f70672895f4f4a85ebbe66243d03d))
* **sca:** scope npm dependency line anchoring to its declaring section ([#748](https://github.com/duriantaco/skylos/issues/748)) ([aa56ed3](https://github.com/duriantaco/skylos/commit/aa56ed34d18a40eeb34c3e95df271f4485fd5f32))
* **secrets:** avoid computed checksum false positives ([#724](https://github.com/duriantaco/skylos/issues/724)) ([9b8264b](https://github.com/duriantaco/skylos/commit/9b8264bf27865efa7ae73a2945a108b34752d3c3))
* **secrets:** avoid ordered character set false positives ([#753](https://github.com/duriantaco/skylos/issues/753)) ([d9e4077](https://github.com/duriantaco/skylos/commit/d9e4077e97e746c4717ef6964c8365967b3d5962))
* **secrets:** skip untracked generated grep cache ([#725](https://github.com/duriantaco/skylos/issues/725)) ([0228225](https://github.com/duriantaco/skylos/commit/0228225e899028dac8fca0fbb5084634671e96d3))
* **security:** handle positional-only MCP defaults ([#712](https://github.com/duriantaco/skylos/issues/712)) ([94f2596](https://github.com/duriantaco/skylos/commit/94f259607594da466eae61aa58d8eb7981ef0452))


### Performance Improvements

* **ai-defect:** batch API surface cache I/O ([#746](https://github.com/duriantaco/skylos/issues/746)) ([e300469](https://github.com/duriantaco/skylos/commit/e300469a438e55d1fb3a8ebf51364183ae74ecdf))
* **analyzer:** batch grep verification searches ([#721](https://github.com/duriantaco/skylos/issues/721)) ([03aa768](https://github.com/duriantaco/skylos/commit/03aa7688467611651a4c2bfa2a76a24db99392a3))
* **dead-code:** index documented method references ([#744](https://github.com/duriantaco/skylos/issues/744)) ([5c35c10](https://github.com/duriantaco/skylos/commit/5c35c105090235dc4476f0f5035ceb1a8c29e712))

## [4.33.2](https://github.com/duriantaco/skylos/compare/v4.33.1...v4.33.2) (2026-08-09)


### Bug Fixes

* **java:** correct session trust boundary rule ID ([#703](https://github.com/duriantaco/skylos/issues/703)) ([3c1eca3](https://github.com/duriantaco/skylos/commit/3c1eca32cb087a2790a0e8a7f2ca59650ec50171))
* **secrets:** validate lockfile checksums ([#701](https://github.com/duriantaco/skylos/issues/701)) ([e8bf0ee](https://github.com/duriantaco/skylos/commit/e8bf0eeaff617b59042bd292feeb4632c16fb062))
* **typescript:** ignore null guards in timing comparison rule ([#704](https://github.com/duriantaco/skylos/issues/704)) ([56f666f](https://github.com/duriantaco/skylos/commit/56f666ff9e5adbb2a52af72b115a21cee2986c32))

## [4.33.1](https://github.com/duriantaco/skylos/compare/v4.33.0...v4.33.1) (2026-08-06)


### Bug Fixes

* **go:** fail closed when native analysis is incomplete ([#696](https://github.com/duriantaco/skylos/issues/696)) ([e7dc79e](https://github.com/duriantaco/skylos/commit/e7dc79e5d0241ac72270cb62466c6143f70f7907))
* **secrets:** scan lockfiles for high-entropy secrets ([#695](https://github.com/duriantaco/skylos/issues/695)) ([b3c980b](https://github.com/duriantaco/skylos/commit/b3c980bf3afeb538d063e2ad33997094d92b54b2))

## [4.33.0](https://github.com/duriantaco/skylos/compare/v4.32.0...v4.33.0) (2026-08-05)


### Features

* **reliability:** add Kubernetes, GPU, and Scanner Proof gates ([#683](https://github.com/duriantaco/skylos/issues/683)) ([fa6fbd8](https://github.com/duriantaco/skylos/commit/fa6fbd8d08940636c5e34ca9423313ab8b1a95cf))


### Bug Fixes

* **ai-defect:** recognize module dunder attributes in phantom refs ([#691](https://github.com/duriantaco/skylos/issues/691)) ([d626772](https://github.com/duriantaco/skylos/commit/d626772528d0be58fbfa920a0ed2e0af9a79ed48)), closes [#684](https://github.com/duriantaco/skylos/issues/684)
* **cli:** enable SKY-D223 when explicitly selected ([#689](https://github.com/duriantaco/skylos/issues/689)) ([9235c0d](https://github.com/duriantaco/skylos/commit/9235c0d5b3680047e5b3648a28a7fcd9c5ec1a8e))
* **dependencies:** parse pyproject metadata with TOML ([#690](https://github.com/duriantaco/skylos/issues/690)) ([97815ff](https://github.com/duriantaco/skylos/commit/97815ffe9d772548b5b4d32e489d0fb642456759))

## [4.32.0](https://github.com/duriantaco/skylos/compare/v4.31.1...v4.32.0) (2026-07-30)


### Features

* **cli:** add exact rule selection ([#678](https://github.com/duriantaco/skylos/issues/678)) ([78c1afa](https://github.com/duriantaco/skylos/commit/78c1afae29ae7f437e3a8056faf3259bb277704d))
* **cli:** add optional Ruff lint command ([#677](https://github.com/duriantaco/skylos/issues/677)) ([c451060](https://github.com/duriantaco/skylos/commit/c451060302f1294b2f5720087f8f2bc07309162c))


### Bug Fixes

* **ai-defect:** handle imported submodule references ([#671](https://github.com/duriantaco/skylos/issues/671)) ([d9ca4b8](https://github.com/duriantaco/skylos/commit/d9ca4b81a3741330bd60c7e01236058b7ecbf06e))
* **analyzer:** honor rule-specific inline ignores ([#674](https://github.com/duriantaco/skylos/issues/674)) ([f0ad568](https://github.com/duriantaco/skylos/commit/f0ad568658689c064a732a58384590fcb9e740a8))
* **cli:** render AI defects in rich output ([#676](https://github.com/duriantaco/skylos/issues/676)) ([34f696c](https://github.com/duriantaco/skylos/commit/34f696cefb793f646f1b74c7720e391bf733c73a))
* **security:** bind keyword filesystem path arguments ([#675](https://github.com/duriantaco/skylos/issues/675)) ([b475414](https://github.com/duriantaco/skylos/commit/b4754145bc60e6720d211c0b2ebe5510318f3e29))

## [4.31.1](https://github.com/duriantaco/skylos/compare/v4.31.0...v4.31.1) (2026-07-29)


### Bug Fixes

* **ai-defect:** recognize PEP 695 type aliases ([#664](https://github.com/duriantaco/skylos/issues/664)) ([2a645df](https://github.com/duriantaco/skylos/commit/2a645df96ecfa72a65d3e3f784d1fcf498a2ee3f))
* **analyzer:** fail closed on compile-time syntax errors ([#657](https://github.com/duriantaco/skylos/issues/657)) ([ab8c249](https://github.com/duriantaco/skylos/commit/ab8c24969f1307c970afe1419f37bd22b86f935c))
* **container:** prevent false-clean Python scans ([#654](https://github.com/duriantaco/skylos/issues/654)) ([4d2a502](https://github.com/duriantaco/skylos/commit/4d2a502cc96698783cfc89ed0abf11d48e048f9f))
* **dead-code:** honor underscore discard bindings ([#655](https://github.com/duriantaco/skylos/issues/655)) ([fe908b6](https://github.com/duriantaco/skylos/commit/fe908b67d768f025e158230caa5a5db7dc3445a2))
* **dead-code:** invalidate grep cache on evidence changes ([#661](https://github.com/duriantaco/skylos/issues/661)) ([2277788](https://github.com/duriantaco/skylos/commit/2277788ee2e6a69a7dd897695e6f9f5f0f497782))
* **dead-code:** prevent unrelated parameter rescues ([#658](https://github.com/duriantaco/skylos/issues/658)) ([93e7ddb](https://github.com/duriantaco/skylos/commit/93e7ddb30d94d8baeb42042a3cab8f1599bb31ac))
* **dead-code:** wire evidence into reporting decisions ([#652](https://github.com/duriantaco/skylos/issues/652)) ([ae6936c](https://github.com/duriantaco/skylos/commit/ae6936c396732c9ceee5ebf6020cd96bbb85643c))
* **quality:** exempt Protocol method stubs ([#663](https://github.com/duriantaco/skylos/issues/663)) ([84e1ce4](https://github.com/duriantaco/skylos/commit/84e1ce49331ef77b2d7e5632592146623f8c2d6e))
* **quality:** exempt underscore exception discard ([#662](https://github.com/duriantaco/skylos/issues/662)) ([a0c2ede](https://github.com/duriantaco/skylos/commit/a0c2ede8766110c35dc70419ea2dd713c1616487))


### Documentation

* **readme:** add MCP Toplist ranking badge ([#656](https://github.com/duriantaco/skylos/issues/656)) ([5593163](https://github.com/duriantaco/skylos/commit/559316304c03c1d17dc96ac310aa4f3bdb82fb19))

## [4.31.0](https://github.com/duriantaco/skylos/compare/v4.30.0...v4.31.0) (2026-07-27)


### Features

* **audit:** add deep audit investigator ([#637](https://github.com/duriantaco/skylos/issues/637)) ([967de71](https://github.com/duriantaco/skylos/commit/967de71d26240e4073dfaffa939a51dee18acfa6))
* **audit:** harden Deep Audit evidence, CI, and benchmarks ([#643](https://github.com/duriantaco/skylos/issues/643)) ([050abd1](https://github.com/duriantaco/skylos/commit/050abd158be21a781541a821df278fc3d119b20d))


### Bug Fixes

* **analyzer:** recognize VS Code and JavaFX FXML callbacks ([#645](https://github.com/duriantaco/skylos/issues/645)) ([bc7eb42](https://github.com/duriantaco/skylos/commit/bc7eb423e401f2ef160cc13b714c2fb3ed0f598c))
* **analyzer:** track PEP 695 type parameter refs ([#644](https://github.com/duriantaco/skylos/issues/644)) ([96f97d6](https://github.com/duriantaco/skylos/commit/96f97d68d1307721c41302fd0537457e7341723d))

## [4.30.0](https://github.com/duriantaco/skylos/compare/v4.29.0...v4.30.0) (2026-07-18)


### Features

* **agent:** add deterministic behavior testing ([#635](https://github.com/duriantaco/skylos/issues/635)) ([90594d8](https://github.com/duriantaco/skylos/commit/90594d861f789096a12ae5a7421f20b9938c8177))
* **verify:** add cross-language API verification coverage ([#632](https://github.com/duriantaco/skylos/issues/632)) ([89b4c99](https://github.com/duriantaco/skylos/commit/89b4c999a08478f55ed2c6b39756b67cfea3e645))
* **verify:** add language-aware verification coverage ([#630](https://github.com/duriantaco/skylos/issues/630)) ([7b0d9d6](https://github.com/duriantaco/skylos/commit/7b0d9d6c7897f27b632ca73ab34a0b89b600e6f5))

## [4.29.0](https://github.com/duriantaco/skylos/compare/v4.28.0...v4.29.0) (2026-07-09)


### Features

* **defend:** add agent verification evidence ([#625](https://github.com/duriantaco/skylos/issues/625)) ([f3155e4](https://github.com/duriantaco/skylos/commit/f3155e455fba480bf897253cd29f594892982e38))
* **defend:** expand agent verification checks ([#628](https://github.com/duriantaco/skylos/issues/628)) ([f185cf3](https://github.com/duriantaco/skylos/commit/f185cf3437df70ff0f15ccea7b889b7e8696fa04))


### Bug Fixes

* **dead-code:** recognize numba overload implementations ([df7a2d3](https://github.com/duriantaco/skylos/commit/df7a2d3584ef4738e7b9a06be6f98ef634f8c2e4))

## [4.28.0](https://github.com/duriantaco/skylos/compare/v4.27.0...v4.28.0) (2026-07-04)


### Features

* **ai-defect:** add AI hallucination contracts ([#618](https://github.com/duriantaco/skylos/issues/618)) ([6aa87d1](https://github.com/duriantaco/skylos/commit/6aa87d14cd27438615c19bec7bc3d6e0a6d0da1a))
* **ai-defect:** harden AI code defect detection ([#623](https://github.com/duriantaco/skylos/issues/623)) ([2459ea2](https://github.com/duriantaco/skylos/commit/2459ea232568a793e636f2903cd46c8d8706e19e))


### Bug Fixes

* **analyzer:** improve fastapi framework liveness ([#622](https://github.com/duriantaco/skylos/issues/622)) ([5e172db](https://github.com/duriantaco/skylos/commit/5e172db3c1c1e34aa2846d542cdae25957a6f559))
* **analyzer:** recognize django and gunicorn liveness ([#621](https://github.com/duriantaco/skylos/issues/621)) ([135677d](https://github.com/duriantaco/skylos/commit/135677df91645efc5274fc06947c7452fa341e16))
* **scanner:** reduce go and java false positives ([#616](https://github.com/duriantaco/skylos/issues/616)) ([ef5b069](https://github.com/duriantaco/skylos/commit/ef5b0690ca602868e5b4f9ea39a80d5a578a705a))
* **verify:** surface AI contract diff findings ([#620](https://github.com/duriantaco/skylos/issues/620)) ([b56d543](https://github.com/duriantaco/skylos/commit/b56d54328bfc73b5d8b2c05ff20c478ebcefc66e))

## [4.27.0](https://github.com/duriantaco/skylos/compare/v4.26.1...v4.27.0) (2026-06-29)


### Features

* **ai-defect:** add ci and cli diff signals ([#615](https://github.com/duriantaco/skylos/issues/615)) ([a9fb259](https://github.com/duriantaco/skylos/commit/a9fb25974a2c4affe3677c8ee112ebb468f393b3))
* **ai-defect:** add test impact signal ([#614](https://github.com/duriantaco/skylos/issues/614)) ([22d2d8a](https://github.com/duriantaco/skylos/commit/22d2d8a23621edf268a94e40ca52c468c1738728))
* **ai-defect:** split hallucination rules ([#609](https://github.com/duriantaco/skylos/issues/609)) ([943d0e0](https://github.com/duriantaco/skylos/commit/943d0e0cd5b9d25301aee9e043bbfaa1f8d196c7))
* **ai-defect:** wire dedicated scan category ([#611](https://github.com/duriantaco/skylos/issues/611)) ([6a30225](https://github.com/duriantaco/skylos/commit/6a3022557bf1809a93245c2a90ad17940eee5044))
* **quality:** add reliability checks ([#613](https://github.com/duriantaco/skylos/issues/613)) ([15e74ed](https://github.com/duriantaco/skylos/commit/15e74ed4130fed0697ed7d1fefe2ed837270d766))

## [4.26.1](https://github.com/duriantaco/skylos/compare/v4.26.0...v4.26.1) (2026-06-25)


### Bug Fixes

* **sca:** skip non-PyPI pyproject sources ([#607](https://github.com/duriantaco/skylos/issues/607)) ([93ce91d](https://github.com/duriantaco/skylos/commit/93ce91d56ce414ebb62e35b3cf0c455117e47170))

## [4.26.0](https://github.com/duriantaco/skylos/compare/v4.25.0...v4.26.0) (2026-06-25)


### Features

* **agent:** add harness replay CLI ([#604](https://github.com/duriantaco/skylos/issues/604)) ([3081522](https://github.com/duriantaco/skylos/commit/30815228ef497439d9d2032bf93216f748e17b0d))
* **dead-code:** explain unused-code evidence in output ([#597](https://github.com/duriantaco/skylos/issues/597)) ([4457cdc](https://github.com/duriantaco/skylos/commit/4457cdc5924a07db4d0aa6a89a4c52b265683bb4))
* **llm:** add agent review routing ([#592](https://github.com/duriantaco/skylos/issues/592)) ([c60f7f9](https://github.com/duriantaco/skylos/commit/c60f7f9b62c22ff61ffe8071327cc59d6a82e4e3))
* **llm:** add replayable verification harness ([#599](https://github.com/duriantaco/skylos/issues/599)) ([fb0cf5d](https://github.com/duriantaco/skylos/commit/fb0cf5d64b7eab7079987a9cd1dfe783f7ebc3c3))


### Bug Fixes

* **cli:** remove run web dashboard ([#603](https://github.com/duriantaco/skylos/issues/603)) ([093c79d](https://github.com/duriantaco/skylos/commit/093c79d166bb5500466f5db4d4e7d9163005f670))
* **cli:** unify exclude options ([#602](https://github.com/duriantaco/skylos/issues/602)) ([1d812aa](https://github.com/duriantaco/skylos/commit/1d812aa4d5d84a456ae36e1ae39f861c844cc0b0))
* **security:** move vulnerable app into fixture ([#594](https://github.com/duriantaco/skylos/issues/594)) ([a8255dc](https://github.com/duriantaco/skylos/commit/a8255dc2ef535dbf18ccd879f71de51188a27bc3))


### Documentation

* **cli:** clarify output mode guide ([#596](https://github.com/duriantaco/skylos/issues/596)) ([de3be38](https://github.com/duriantaco/skylos/commit/de3be38083821db1efe7adf8f9e79704b253307e))
* **results:** update real-world results ([#598](https://github.com/duriantaco/skylos/issues/598)) ([2ce22ad](https://github.com/duriantaco/skylos/commit/2ce22ada040845b699f8c6408f59420b719fec00))

## [4.25.0](https://github.com/duriantaco/skylos/compare/v4.24.2...v4.25.0) (2026-06-19)


### Features

* **clean:** add deterministic apply mode ([#581](https://github.com/duriantaco/skylos/issues/581)) ([5544437](https://github.com/duriantaco/skylos/commit/5544437190bea764a311539e87acd1f2d133fe8c))
* **dead-code:** add configurable entrypoints ([#572](https://github.com/duriantaco/skylos/issues/572)) ([dae8e96](https://github.com/duriantaco/skylos/commit/dae8e9659d9d3abcce1cb6e556fa8c3dd63c314d))
* **reporting:** add directory rollups ([#582](https://github.com/duriantaco/skylos/issues/582)) ([9087bc0](https://github.com/duriantaco/skylos/commit/9087bc09d62771683891f73148fe92f0bbee4f8b))
* **security:** add Python security rule gaps ([#587](https://github.com/duriantaco/skylos/issues/587)) ([34aac34](https://github.com/duriantaco/skylos/commit/34aac34c4c2f7d181883323095424f6b3b7a28b4))


### Bug Fixes

* **analyzer:** harden noqa import suppression lines ([#585](https://github.com/duriantaco/skylos/issues/585)) ([61f9c1a](https://github.com/duriantaco/skylos/commit/61f9c1a77964df783c54b771a8db2ae0cb65c039))
* **analyzer:** make noqa suppressions code-specific ([#584](https://github.com/duriantaco/skylos/issues/584)) ([0effa8e](https://github.com/duriantaco/skylos/commit/0effa8ec44851d8d12a3ccdf6fff09878786d546))
* **analyzer:** scope suppression state correctly ([#586](https://github.com/duriantaco/skylos/issues/586)) ([830ba43](https://github.com/duriantaco/skylos/commit/830ba434777e7b85a1b852b2e6dbe6337cfa5b8b))

## [4.24.2](https://github.com/duriantaco/skylos/compare/v4.24.1...v4.24.2) (2026-06-15)


### Bug Fixes

* **dead-code:** handle literal plugin registries ([#566](https://github.com/duriantaco/skylos/issues/566)) ([f5ecd25](https://github.com/duriantaco/skylos/commit/f5ecd2502caadd420ec678f7138a6bf5f0d16973))
* **dead-code:** reduce TS and Go false positives ([#565](https://github.com/duriantaco/skylos/issues/565)) ([92431bc](https://github.com/duriantaco/skylos/commit/92431bc4d360d402e8a61aceacc5500780e1e83b))
* **java:** reduce annotation dead-code false positives ([#567](https://github.com/duriantaco/skylos/issues/567)) ([ca06053](https://github.com/duriantaco/skylos/commit/ca06053131ba299cf2f46712ec476335ff371b74))
* **release:** retry GHCR image publish ([#562](https://github.com/duriantaco/skylos/issues/562)) ([4858863](https://github.com/duriantaco/skylos/commit/48588634d994192c7486c7364aefaa84e290b6af))

## [4.24.1](https://github.com/duriantaco/skylos/compare/v4.24.0...v4.24.1) (2026-06-09)


### Bug Fixes

* **dead-code:** reduce Rust and TypeScript false positives ([#560](https://github.com/duriantaco/skylos/issues/560)) ([4d92fd5](https://github.com/duriantaco/skylos/commit/4d92fd5daec75d1cecc6bd8bcef4eb451b671ac8))

## [4.24.0](https://github.com/duriantaco/skylos/compare/v4.23.1...v4.24.0) (2026-06-07)


### Features

* **corpus:** add pinned framework corpus runner ([#559](https://github.com/duriantaco/skylos/issues/559)) ([ad00c62](https://github.com/duriantaco/skylos/commit/ad00c62786f39dc3fd7b84edd20491c98b6bf430))
* **dead-code:** add Kotlin grep verification support ([#554](https://github.com/duriantaco/skylos/issues/554)) ([4352ab6](https://github.com/duriantaco/skylos/commit/4352ab6dc3a3ff661cef88de0874fe6b1cba0ba5))
* **dead-code:** add Kotlin thin scanner layer ([#553](https://github.com/duriantaco/skylos/issues/553)) ([583a723](https://github.com/duriantaco/skylos/commit/583a7230842b4d1d53b5f864b7bed53b2ae31b94))
* **kotlin:** wire workflow registries ([#556](https://github.com/duriantaco/skylos/issues/556)) ([b8ae490](https://github.com/duriantaco/skylos/commit/b8ae490c7715ca91e26fd10c95f2e7b659195ae2))
* **llm:** add critical AI security rules ([#544](https://github.com/duriantaco/skylos/issues/544)) ([dd6963a](https://github.com/duriantaco/skylos/commit/dd6963a608ae7af259461fe26c1999d13ad8ce2d))
* **llm:** detect excessive agent tool privilege ([#545](https://github.com/duriantaco/skylos/issues/545)) ([1df383a](https://github.com/duriantaco/skylos/commit/1df383a2a79c7f38f308565b3b351e1c3fcc8f51))
* **llm:** detect unbounded LLM consumption ([#546](https://github.com/duriantaco/skylos/issues/546)) ([59e9d64](https://github.com/duriantaco/skylos/commit/59e9d6499610158304407703a6c1bb15fa9de0e5))
* **llm:** detect unsafe LLM app flows ([#543](https://github.com/duriantaco/skylos/issues/543)) ([f953830](https://github.com/duriantaco/skylos/commit/f953830851498164ea866bb468311d21ca1beb0d))
* **secrets:** scan Kotlin source files ([#555](https://github.com/duriantaco/skylos/issues/555)) ([7624b6d](https://github.com/duriantaco/skylos/commit/7624b6d0e3ab9052b6dff7c0ce446087e832365c))


### Bug Fixes

* **analyzer:** reduce quality scan false positives ([#536](https://github.com/duriantaco/skylos/issues/536)) ([c414818](https://github.com/duriantaco/skylos/commit/c41481817f8d69603ea8db2935a364757fd71609))
* **cloud:** split sync setup helpers ([#540](https://github.com/duriantaco/skylos/issues/540)) ([7bbf4c4](https://github.com/duriantaco/skylos/commit/7bbf4c485b8ebd97e0e36f08f6a1f796dad811f2))
* **dead-code:** qualify Java static call graph refs ([#552](https://github.com/duriantaco/skylos/issues/552)) ([4e79aeb](https://github.com/duriantaco/skylos/commit/4e79aebea6123dae17d5d0322958afb559289eeb))
* **dead-code:** recognize stdlib callback hooks ([#549](https://github.com/duriantaco/skylos/issues/549)) ([0e69311](https://github.com/duriantaco/skylos/commit/0e69311779c431dc009ba2cc994bf04fdcdd7959))
* **dead-code:** reduce language false positives ([#551](https://github.com/duriantaco/skylos/issues/551)) ([55e9ced](https://github.com/duriantaco/skylos/commit/55e9ced515cad5b0f27344cef43e4d0f775f8de3))
* **dead-code:** reduce Python framework false positives ([#558](https://github.com/duriantaco/skylos/issues/558)) ([40a94a4](https://github.com/duriantaco/skylos/commit/40a94a490f841ce42363b7f6631a0c41dfc95f2a))
* **dead-code:** resolve Go receiver method refs ([#550](https://github.com/duriantaco/skylos/issues/550)) ([b4813dd](https://github.com/duriantaco/skylos/commit/b4813dd7b0894d1a5f80cc22a43d8291ec9a4946))
* **dead-code:** track browser handler liveness ([#547](https://github.com/duriantaco/skylos/issues/547)) ([0961f30](https://github.com/duriantaco/skylos/commit/0961f3090c2e130020a79301e422178377333336))
* **llm:** harden security finding explanations ([#541](https://github.com/duriantaco/skylos/issues/541)) ([6855f73](https://github.com/duriantaco/skylos/commit/6855f7360d618114ea374f3806f17ab6a44d5ae9))
* **quality:** reduce quality scan false positives ([#538](https://github.com/duriantaco/skylos/issues/538)) ([72172c5](https://github.com/duriantaco/skylos/commit/72172c58e62151cf56a5dacdd817a8104eee9db6))
* **security:** reduce browser scanner noise ([#548](https://github.com/duriantaco/skylos/issues/548)) ([253f6ae](https://github.com/duriantaco/skylos/commit/253f6ae5481c36e5a37bb127f33d6568ec9f8f9a))
* **upload:** require explicit scan uploads ([#539](https://github.com/duriantaco/skylos/issues/539)) ([6a00673](https://github.com/duriantaco/skylos/commit/6a00673397417cece0ee815950329eaf44c38f43))


### Documentation

* **kotlin:** list Kotlin in public metadata ([#557](https://github.com/duriantaco/skylos/issues/557)) ([9634e34](https://github.com/duriantaco/skylos/commit/9634e34d5732377b496d95c473274c3059cfd2d6))

## [4.23.1](https://github.com/duriantaco/skylos/compare/v4.23.0...v4.23.1) (2026-06-04)


### Bug Fixes

* **verify:** catch api and stale-reference hallucinations ([#530](https://github.com/duriantaco/skylos/issues/530)) ([7c9d0e2](https://github.com/duriantaco/skylos/commit/7c9d0e2b66de4a0f255c999763963d2b1f3891a6))
* **verify:** handle manifest-only dependency cases ([#525](https://github.com/duriantaco/skylos/issues/525)) ([9f3393c](https://github.com/duriantaco/skylos/commit/9f3393cd313edc345b2161368235a33b524ca0b4))

## [4.23.0](https://github.com/duriantaco/skylos/compare/v4.22.1...v4.23.0) (2026-06-03)


### Features

* **agent:** add skylos verify workflow ([#517](https://github.com/duriantaco/skylos/issues/517)) ([ec57048](https://github.com/duriantaco/skylos/commit/ec570486cba0efa194abc1b61622c522d74b68d3))
* **bench:** add ai code defect benchmark ([#518](https://github.com/duriantaco/skylos/issues/518)) ([676d872](https://github.com/duriantaco/skylos/commit/676d872ace662544b96f1a8eee55551bc2d19502))
* **corpus:** capture local structural signals ([#522](https://github.com/duriantaco/skylos/issues/522)) ([83f6dcc](https://github.com/duriantaco/skylos/commit/83f6dcc47df72ef09c1205cb34ebf17a74c1b03a))
* **index:** persist reference graph cache ([#520](https://github.com/duriantaco/skylos/issues/520)) ([f7c5646](https://github.com/duriantaco/skylos/commit/f7c56461f1fe243cba72c3a78ed5ed9b936266b5))
* **remediate:** add verification proof tests ([#523](https://github.com/duriantaco/skylos/issues/523)) ([e694656](https://github.com/duriantaco/skylos/commit/e694656eb3ae6cab6f373abbebad692ff1280b0c))
* **verify:** detect API and dependency hallucinations ([#519](https://github.com/duriantaco/skylos/issues/519)) ([dea81c5](https://github.com/duriantaco/skylos/commit/dea81c51f636eb8bcf42466247c1bc36f5598770))
* **vscode:** route idle analysis through verify ([#521](https://github.com/duriantaco/skylos/issues/521)) ([a6be270](https://github.com/duriantaco/skylos/commit/a6be2702532fb8bbc9581b193c6d7cb30e91b10e))


### Bug Fixes

* **security:** harden optional import and Dockerfile scanning ([#515](https://github.com/duriantaco/skylos/issues/515)) ([498a15d](https://github.com/duriantaco/skylos/commit/498a15d4ecaeb6586b820a27b7daa2cb1bfb9ff1))


### Documentation

* **readme:** document AI trust workflows ([#524](https://github.com/duriantaco/skylos/issues/524)) ([f5a3af1](https://github.com/duriantaco/skylos/commit/f5a3af10b910db1a0976e744598d915cc784f36a))

## [4.22.1](https://github.com/duriantaco/skylos/compare/v4.22.0...v4.22.1) (2026-05-30)


### Bug Fixes

* **cli:** deprecate run dashboard ([#513](https://github.com/duriantaco/skylos/issues/513)) ([eb5331d](https://github.com/duriantaco/skylos/commit/eb5331d282ef7fd6f1fffded0cfa75dd85429069))

## [4.22.0](https://github.com/duriantaco/skylos/compare/v4.21.0...v4.22.0) (2026-05-29)


### Features

* **security:** detect agent command exfiltration ([#511](https://github.com/duriantaco/skylos/issues/511)) ([f2c44a8](https://github.com/duriantaco/skylos/commit/f2c44a8a3661c10ae28c124c33fa27306d86f6b5))


### Bug Fixes

* **cicd:** gate dependency vulnerabilities by default ([#512](https://github.com/duriantaco/skylos/issues/512)) ([7619b0b](https://github.com/duriantaco/skylos/commit/7619b0b10372cfb29c81a7c909d79e7f64db1b5f))
* **security:** harden repo-controlled IO surfaces ([#509](https://github.com/duriantaco/skylos/issues/509)) ([b7cbce1](https://github.com/duriantaco/skylos/commit/b7cbce12480cb93cb4803b544a6324e5a4a5bfe0))

## [4.21.0](https://github.com/duriantaco/skylos/compare/v4.20.0...v4.21.0) (2026-05-29)


### Features

* **cli:** support explicit config files ([#506](https://github.com/duriantaco/skylos/issues/506)) ([55f1671](https://github.com/duriantaco/skylos/commit/55f167190dda3326f10d39360c61857e3f7d9040))
* **security:** export threat traces in deep audit ([#503](https://github.com/duriantaco/skylos/issues/503)) ([004b36d](https://github.com/duriantaco/skylos/commit/004b36d2029e9a152952742e5b6dee14e54e6017))


### Bug Fixes

* **security:** harden CI workflow permissions ([#508](https://github.com/duriantaco/skylos/issues/508)) ([b29ca43](https://github.com/duriantaco/skylos/commit/b29ca43e2fe1891c3e9db6c409039a2b649a1a8f))
* **security:** harden config policy and MCP credits ([#507](https://github.com/duriantaco/skylos/issues/507)) ([56b3dbb](https://github.com/duriantaco/skylos/commit/56b3dbbc0dbde748207bb97c7206bfa4edc86e85))

## [4.20.0](https://github.com/duriantaco/skylos/compare/v4.19.0...v4.20.0) (2026-05-27)


### Features

* **analyzer:** harden cross-language security and quality checks ([#491](https://github.com/duriantaco/skylos/issues/491)) ([7b3d62c](https://github.com/duriantaco/skylos/commit/7b3d62ca31a87ce43e485a5dc5159aea3014ccc2))
* **cli:** add security agent aliases ([#500](https://github.com/duriantaco/skylos/issues/500)) ([aeaeefa](https://github.com/duriantaco/skylos/commit/aeaeefa96f0dc2acf48371da1a013156282ab315))
* **config:** add edge deployment scanners ([#497](https://github.com/duriantaco/skylos/issues/497)) ([4fc098a](https://github.com/duriantaco/skylos/commit/4fc098aed169e81bcd3c1a0ceb461ab1ff961025))
* **security:** add static threat traces ([#501](https://github.com/duriantaco/skylos/issues/501)) ([e18885f](https://github.com/duriantaco/skylos/commit/e18885fa2b1bb04d50378b4a91e1196d3d84d3f8))
* **shell:** add shell security scanning ([#495](https://github.com/duriantaco/skylos/issues/495)) ([8c764a0](https://github.com/duriantaco/skylos/commit/8c764a0cdbdb157604a06d73521a4385778339bc))


### Bug Fixes

* **analyzer:** reduce vscode extension dead-code false positives ([#499](https://github.com/duriantaco/skylos/issues/499)) ([6848ab9](https://github.com/duriantaco/skylos/commit/6848ab9adad1096c84a6c424d0eaeae540f4084c))
* **docs:** avoid repo map line churn ([#496](https://github.com/duriantaco/skylos/issues/496)) ([df08da4](https://github.com/duriantaco/skylos/commit/df08da4c925a48952faf06dd9e5fdcf228ef0705))

## [4.19.0](https://github.com/duriantaco/skylos/compare/v4.18.0...v4.19.0) (2026-05-24)


### Features

* **csharp:** add C# analyzer support ([#485](https://github.com/duriantaco/skylos/issues/485)) ([1422f41](https://github.com/duriantaco/skylos/commit/1422f41eece7ece968b4ba198d376cb7fd58ae6e))
* **docs:** add agent skills for Skylos ([#481](https://github.com/duriantaco/skylos/issues/481)) ([aeb4c5a](https://github.com/duriantaco/skylos/commit/aeb4c5af6467c85d4115267e27f5110ae85bfdc2))
* **docs:** add Skylos security agent skill ([#483](https://github.com/duriantaco/skylos/issues/483)) ([97edb33](https://github.com/duriantaco/skylos/commit/97edb33075fc3c48aa442282ca9b699e42ef709c))


### Bug Fixes

* **debt:** harden debt persistence file handling ([#484](https://github.com/duriantaco/skylos/issues/484)) ([d34a3d7](https://github.com/duriantaco/skylos/commit/d34a3d77e841a0789fe649db947cdbaf9069e1a8))
* **gate:** avoid terminal probe output during concise gate checks ([#489](https://github.com/duriantaco/skylos/issues/489)) ([9c718f9](https://github.com/duriantaco/skylos/commit/9c718f91184762ff48523d057b92f6dff7448310))
* **static:** preserve security findings in parallel scans ([#487](https://github.com/duriantaco/skylos/issues/487)) ([f12a66f](https://github.com/duriantaco/skylos/commit/f12a66f7ace916b2ee42aab96a7d2258b9b07d8a))

## [4.18.0](https://github.com/duriantaco/skylos/compare/v4.17.0...v4.18.0) (2026-05-22)


### Features

* **docs:** add Claude Code skill and CLAUDE.md ([#480](https://github.com/duriantaco/skylos/issues/480)) ([4e0b14c](https://github.com/duriantaco/skylos/commit/4e0b14c2c3bdc42a90f1f90a5eaac342d5bacfcf))
* **docs:** add generated repo map ([#473](https://github.com/duriantaco/skylos/issues/473)) ([c6a8ece](https://github.com/duriantaco/skylos/commit/c6a8ece0ddbf823588538886d64e6ac932376bd2))
* **docs:** document repo map entrypoints ([#477](https://github.com/duriantaco/skylos/issues/477)) ([d5094bd](https://github.com/duriantaco/skylos/commit/d5094bd2d63ce9d9163a7a2861ae51eeb799487e))
* **docs:** improve repo map guidance ([#476](https://github.com/duriantaco/skylos/issues/476)) ([d63c51c](https://github.com/duriantaco/skylos/commit/d63c51c6f8b90fa8d4e48f16d1271f90f1732cfa))


### Bug Fixes

* **ci:** enable repo map pages ([#475](https://github.com/duriantaco/skylos/issues/475)) ([8a3aa48](https://github.com/duriantaco/skylos/commit/8a3aa48f3d80ab961a23fdd70d60b7d1a33eeb5f))
* **cli:** avoid eager terminal prompt import ([#479](https://github.com/duriantaco/skylos/issues/479)) ([c6a644c](https://github.com/duriantaco/skylos/commit/c6a644cf3175a22b23b686cbdb688a0857491e2f))
* **docs:** repair repo map navigation ([#478](https://github.com/duriantaco/skylos/issues/478)) ([a5ab066](https://github.com/duriantaco/skylos/commit/a5ab0663a276ae060f9d6490ae3fd1bcefd539d0))

## [4.17.0](https://github.com/duriantaco/skylos/compare/v4.16.2...v4.17.0) (2026-05-21)


### Features

* **dead-code:** add evidence ledger ([#462](https://github.com/duriantaco/skylos/issues/462)) ([0d82ef1](https://github.com/duriantaco/skylos/commit/0d82ef1c2c3023cef425ff7b955ff1ac8a024e33))
* **debt:** cap uploaded hotspot samples ([#466](https://github.com/duriantaco/skylos/issues/466)) ([14652fa](https://github.com/duriantaco/skylos/commit/14652fa593678c8719ac96a4282534e1293ed199))
* **llm:** add grounded verification benchmarks ([#467](https://github.com/duriantaco/skylos/issues/467)) ([a900f14](https://github.com/duriantaco/skylos/commit/a900f14295bcdeaa732a5ffbafcc1823c71ef50d))
* **quality:** add opaque identifier readability rule ([#468](https://github.com/duriantaco/skylos/issues/468)) ([1d0c5c8](https://github.com/duriantaco/skylos/commit/1d0c5c87d73e3d86ce831bc0bfbe44280eda5540))
* **security:** add symlink safety rules ([#465](https://github.com/duriantaco/skylos/issues/465)) ([f7b28a9](https://github.com/duriantaco/skylos/commit/f7b28a9d4990e4504f24eddf185c4437d7f698a6))


### Bug Fixes

* **ci:** harden generated workflows ([#464](https://github.com/duriantaco/skylos/issues/464)) ([cd1789e](https://github.com/duriantaco/skylos/commit/cd1789e50b2a87f902a346e4fe08274bf7a5e04d))
* **llm:** require literal subprocess allowlists ([#470](https://github.com/duriantaco/skylos/issues/470)) ([1e0960c](https://github.com/duriantaco/skylos/commit/1e0960c5b28fa5e5d411b02acce53817031a0145))

## [4.16.2](https://github.com/duriantaco/skylos/compare/v4.16.1...v4.16.2) (2026-05-19)


### Bug Fixes

* **ci:** guard defense sidecar reads ([#457](https://github.com/duriantaco/skylos/issues/457)) ([c8fd80b](https://github.com/duriantaco/skylos/commit/c8fd80b73b59c58709fe696d0b75387e93209569))
* **debt:** guard history reads ([#458](https://github.com/duriantaco/skylos/issues/458)) ([64fce26](https://github.com/duriantaco/skylos/commit/64fce268348b4b9c5d75293b83a464b18b59eee2))
* **scan:** fail concise on reported findings ([#456](https://github.com/duriantaco/skylos/issues/456)) ([0a4e978](https://github.com/duriantaco/skylos/commit/0a4e978644baf6f7a52e18a56b1b346c25631739))
* **ui:** guard nudge config reads ([#459](https://github.com/duriantaco/skylos/issues/459)) ([d257579](https://github.com/duriantaco/skylos/commit/d257579afb3123f580cf640a2d27b6e2b67aaad2))


### Documentation

* **entrypoints:** add more call maps ([#460](https://github.com/duriantaco/skylos/issues/460)) ([a8c28a5](https://github.com/duriantaco/skylos/commit/a8c28a5345076a744826f7c45fd2b055b2324c17))

## [4.16.1](https://github.com/duriantaco/skylos/compare/v4.16.0...v4.16.1) (2026-05-19)


### Bug Fixes

* **config:** validate whitelist settings ([#443](https://github.com/duriantaco/skylos/issues/443)) ([1734ec0](https://github.com/duriantaco/skylos/commit/1734ec09d0de3580f6cc9824e0f92eab43db4f8a))
* **danger:** track SQL and SSRF receiver aliases ([#446](https://github.com/duriantaco/skylos/issues/446)) ([99cf457](https://github.com/duriantaco/skylos/commit/99cf457aaf870a5235c240a638a185896555d49d))
* **excludes:** honor absolute scan-root paths ([#452](https://github.com/duriantaco/skylos/issues/452)) ([627d763](https://github.com/duriantaco/skylos/commit/627d76372295ef7f55d07627fcb1785800be4afc))
* **gate:** allow non-critical threshold tuning ([#449](https://github.com/duriantaco/skylos/issues/449)) ([6fe6fe9](https://github.com/duriantaco/skylos/commit/6fe6fe9401610c92de6921794608d4e663c85c24))
* **precommit:** block high severity quality findings ([#451](https://github.com/duriantaco/skylos/issues/451)) ([6306d61](https://github.com/duriantaco/skylos/commit/6306d618ddf12c6d29e62694863f3912950027bd))
* **pytest:** guard fixture report writes ([#453](https://github.com/duriantaco/skylos/issues/453)) ([19f5613](https://github.com/duriantaco/skylos/commit/19f56133179072a8c47483bc82ff5d008f904d50))
* **scanner:** bound language assignment scans ([#448](https://github.com/duriantaco/skylos/issues/448)) ([650e018](https://github.com/duriantaco/skylos/commit/650e0185186a18a8474bb56afb0e440cd926d5da))
* **typescript:** bound duplicate condition scan ([#450](https://github.com/duriantaco/skylos/issues/450)) ([cc97185](https://github.com/duriantaco/skylos/commit/cc97185176583e295752115134e1ac777f333057))
* **typescript:** constrain glob expansion ([#447](https://github.com/duriantaco/skylos/issues/447)) ([28fee5b](https://github.com/duriantaco/skylos/commit/28fee5bab30835ce33d757c005e1c613a9b5b985))
* **web:** normalize analyze excludes ([#445](https://github.com/duriantaco/skylos/issues/445)) ([6cc31bf](https://github.com/duriantaco/skylos/commit/6cc31bfea8a69dc18466fadf9dc97cf8d1ea896d))

## [4.16.0](https://github.com/duriantaco/skylos/compare/v4.15.2...v4.16.0) (2026-05-19)


### Features

* **cli:** add cache stats and rules catalog JSON ([#438](https://github.com/duriantaco/skylos/issues/438)) ([cd1e5df](https://github.com/duriantaco/skylos/commit/cd1e5df5a03e73f4e65915b344a5c1b5f441101f))
* **cli:** add cache stats and rules catalog JSON ([#439](https://github.com/duriantaco/skylos/issues/439)) ([03bd425](https://github.com/duriantaco/skylos/commit/03bd4250774b88017dfed5d79ea932c6e59dc665))
* **cli:** improve terminal scan output ([#420](https://github.com/duriantaco/skylos/issues/420)) ([f9582d4](https://github.com/duriantaco/skylos/commit/f9582d4a364cb14d772c1ecf6cc8773a0dce03bf))


### Bug Fixes

* **analyzer:** escape dynamic reference patterns ([#435](https://github.com/duriantaco/skylos/issues/435)) ([e10916a](https://github.com/duriantaco/skylos/commit/e10916acbd7e3beb927ba6edd63bc02fd98a4de8))
* **audit:** scope deep processing to current scan ([#419](https://github.com/duriantaco/skylos/issues/419)) ([b9df22e](https://github.com/duriantaco/skylos/commit/b9df22eff782772502a7922d6441b94966238b22))
* **ci:** avoid PR-controlled scanner execution ([#428](https://github.com/duriantaco/skylos/issues/428)) ([13e2f87](https://github.com/duriantaco/skylos/commit/13e2f87f40c60d62f0d6ca14420c85e76042ef7a))
* **cicd:** quote generated PR base refs ([#417](https://github.com/duriantaco/skylos/issues/417)) ([7d9e6b9](https://github.com/duriantaco/skylos/commit/7d9e6b9f9c7064cffe422c943007143f61fa98cf))
* **ci:** configure parity venv path at runtime ([72b588a](https://github.com/duriantaco/skylos/commit/72b588a050270cb5553830eaa65c1f1f41b1e04d))
* **ci:** keep parity venv outside checkout ([#415](https://github.com/duriantaco/skylos/issues/415)) ([6eedb7e](https://github.com/duriantaco/skylos/commit/6eedb7e3cdf668e199691f53b71edb64a8f57ba1))
* **cli:** redact secrets in llm reports ([#433](https://github.com/duriantaco/skylos/issues/433)) ([af64e1f](https://github.com/duriantaco/skylos/commit/af64e1fa120b45f090c72cbf93a147af8d5382f2))
* **cli:** sanitize pretty report text ([#427](https://github.com/duriantaco/skylos/issues/427)) ([176c0e2](https://github.com/duriantaco/skylos/commit/176c0e24ccf2300b15796c2cb22fc3587afc6923))
* **config:** validate skylos project config ([#436](https://github.com/duriantaco/skylos/issues/436)) ([6e1d988](https://github.com/duriantaco/skylos/commit/6e1d98899f68b877f010b115e77b6e5aa6386c3e))
* **llm:** minimize changed-file review context ([#432](https://github.com/duriantaco/skylos/issues/432)) ([056a072](https://github.com/duriantaco/skylos/commit/056a072b11b8c7ca291a6e5f11e9195dcb1c5bbc))
* **login:** avoid printing saved api token ([#434](https://github.com/duriantaco/skylos/issues/434)) ([f000851](https://github.com/duriantaco/skylos/commit/f000851e87557eb07fdc6e7a1efe469bf76f1407))
* **pipeline:** review ordinary files in llm-only scans ([e21696a](https://github.com/duriantaco/skylos/commit/e21696a1ec76044ee5fe9a5cd7be1786a6226d86))
* **remediation:** reject edits outside scan root ([#424](https://github.com/duriantaco/skylos/issues/424)) ([c48a8b5](https://github.com/duriantaco/skylos/commit/c48a8b584fddb1be83a6ce6ea86828f1166fd2d0))
* **secrets:** avoid quadratic generic scan ([#410](https://github.com/duriantaco/skylos/issues/410)) ([8dd05af](https://github.com/duriantaco/skylos/commit/8dd05af9c641c10296143f9e08c6195c6802e93c))
* **secrets:** restore generic value export ([#412](https://github.com/duriantaco/skylos/issues/412)) ([08bd492](https://github.com/duriantaco/skylos/commit/08bd492dfc8fa77d9d0441022a8ad113b089c7f7))
* **secrets:** scope hash suppression to candidates ([#437](https://github.com/duriantaco/skylos/issues/437)) ([2de8e2a](https://github.com/duriantaco/skylos/commit/2de8e2a6661da41138456b68f2127a3a53587f8b))
* **security:** bound prompt injection candidate collection ([#429](https://github.com/duriantaco/skylos/issues/429)) ([5f41874](https://github.com/duriantaco/skylos/commit/5f418747f510f6bbf0188edc1c645bcfd9cab9fa))
* **security:** bound prompt injection scans ([#423](https://github.com/duriantaco/skylos/issues/423)) ([aee6754](https://github.com/duriantaco/skylos/commit/aee6754bd428d5aa8738d6e1024896f76507b747))
* **security:** parse markdown fences linearly ([#430](https://github.com/duriantaco/skylos/issues/430)) ([81525ee](https://github.com/duriantaco/skylos/commit/81525eef45c84ad373d78be6012d10c0899abab9))
* **security:** prioritize prompt docs within scan cap ([#426](https://github.com/duriantaco/skylos/issues/426)) ([c22a004](https://github.com/duriantaco/skylos/commit/c22a004d19a102bb4debe5bfe196f33b25b872ab))
* **security:** tolerate non-utf8 taskflow files ([#416](https://github.com/duriantaco/skylos/issues/416)) ([41e72d7](https://github.com/duriantaco/skylos/commit/41e72d7a8db93cdccdafc26f051553fdd26ad15b))
* **sql:** invalidate mutated static queries ([#418](https://github.com/duriantaco/skylos/issues/418)) ([d9765bc](https://github.com/duriantaco/skylos/commit/d9765bc091bb0c71d88be2204907c2aa5ec5fce3))
* **ssrf:** flag uppercase f-string URL bases ([#425](https://github.com/duriantaco/skylos/issues/425)) ([acf6ee3](https://github.com/duriantaco/skylos/commit/acf6ee3f8bfb8119a607ae927851c0b737d01aad))
* **sync:** reject symlinked repo link ([#413](https://github.com/duriantaco/skylos/issues/413)) ([4b046c3](https://github.com/duriantaco/skylos/commit/4b046c3c5037934771a11292d935b5234b6b6407))
* **typescript:** detect child_process exec aliases ([#414](https://github.com/duriantaco/skylos/issues/414)) ([221e783](https://github.com/duriantaco/skylos/commit/221e78393ad3fb9cedfaae436df8bd7c7cc232d4))


### Documentation

* **entrypoints:** add call maps ([#442](https://github.com/duriantaco/skylos/issues/442)) ([a407739](https://github.com/duriantaco/skylos/commit/a407739ab8e6681e12670be8ba55b3e5a04214a1))

## [4.15.2](https://github.com/duriantaco/skylos/compare/v4.15.1...v4.15.2) (2026-05-17)


### Bug Fixes

* **actions:** bound yaml graph traversal ([#406](https://github.com/duriantaco/skylos/issues/406)) ([749f060](https://github.com/duriantaco/skylos/commit/749f060194e3ddeb6404c9326fe7da3fac79e970))
* **action:** validate max comments input ([#403](https://github.com/duriantaco/skylos/issues/403)) ([52c8524](https://github.com/duriantaco/skylos/commit/52c8524fd098a386d19ce2205a8ba25eee239d4a))
* **api:** redact secret upload snippets ([#387](https://github.com/duriantaco/skylos/issues/387)) ([d03562c](https://github.com/duriantaco/skylos/commit/d03562c9193916d68851464bd8b8f6762c6ebd50))
* **api:** validate artifact upload destinations ([#385](https://github.com/duriantaco/skylos/issues/385)) ([fca964b](https://github.com/duriantaco/skylos/commit/fca964be5d7529fbcf59a225f2f6acb633a4fe65))
* **cicd:** validate workflow scan path ([#407](https://github.com/duriantaco/skylos/issues/407)) ([f31e1bf](https://github.com/duriantaco/skylos/commit/f31e1bffee3555685cbaf1aa0af6a596858d6f4f))
* **ci:** pin codecov action ([#404](https://github.com/duriantaco/skylos/issues/404)) ([4c933ec](https://github.com/duriantaco/skylos/commit/4c933ec89f5290bafd47e81d95491f83cedc8db8))
* **cli:** sanitize pyproject addopts ([#394](https://github.com/duriantaco/skylos/issues/394)) ([e849a19](https://github.com/duriantaco/skylos/commit/e849a19a9630b14bf9a3e31a77de1e47767f88d9))
* **debt:** contain advisor excerpts to project root ([#390](https://github.com/duriantaco/skylos/issues/390)) ([bbb4ec9](https://github.com/duriantaco/skylos/commit/bbb4ec90e6e33d8807c0f1012aac87e7564f2f25))
* **defend:** require explicit policy files ([#389](https://github.com/duriantaco/skylos/issues/389)) ([b566e21](https://github.com/duriantaco/skylos/commit/b566e21dacf93ea08825084037c897f348bc58c7))
* **go:** detect variable shell exec flags ([#401](https://github.com/duriantaco/skylos/issues/401)) ([3326276](https://github.com/duriantaco/skylos/commit/332627645d9cbdc14193dce44672cdf918cb3d8e))
* **java:** bound flow constant folding ([#399](https://github.com/duriantaco/skylos/issues/399)) ([c18cc29](https://github.com/duriantaco/skylos/commit/c18cc2927aee68e52d3d2db6457ba9a138e063ab))
* **llm:** require explicit prompt templates ([#409](https://github.com/duriantaco/skylos/issues/409)) ([f55ba96](https://github.com/duriantaco/skylos/commit/f55ba962be88977ab5b3f9f95eba7055e2d31ce1))
* **llm:** require trust for repo prompt templates ([#408](https://github.com/duriantaco/skylos/issues/408)) ([1847471](https://github.com/duriantaco/skylos/commit/18474716b831c0b19ae30b249a542745e87b3236))
* **login:** require callback state ([#386](https://github.com/duriantaco/skylos/issues/386)) ([4d80996](https://github.com/duriantaco/skylos/commit/4d80996192fd3d28773999ac0bc3bda45039e1f6))
* **precommit:** avoid module shadowing ([#388](https://github.com/duriantaco/skylos/issues/388)) ([de6b137](https://github.com/duriantaco/skylos/commit/de6b137ba98dfcf9b320b77e5e09aa4a6637a4b1))
* **quality:** redact duplicate secret literals ([#402](https://github.com/duriantaco/skylos/issues/402)) ([9dd309f](https://github.com/duriantaco/skylos/commit/9dd309fdb9b282ac1b5bea5b5e1f8ca6bd01479c))
* **typescript:** avoid recursive nesting scan ([#405](https://github.com/duriantaco/skylos/issues/405)) ([d57c965](https://github.com/duriantaco/skylos/commit/d57c96589e8f71704871e49bf3a843cc14919bd4))
* **vscode:** gate dead-code preview by workspace trust ([#397](https://github.com/duriantaco/skylos/issues/397)) ([a091330](https://github.com/duriantaco/skylos/commit/a0913300628607ccf86a365e4f85d5ec2d2ef071))
* **vscode:** harden hover markdown ([#383](https://github.com/duriantaco/skylos/issues/383)) ([f7a593c](https://github.com/duriantaco/skylos/commit/f7a593cc7774e946398565c6681b00b928e28dd8))
* **vscode:** make scan-on-open trusted opt-in ([#398](https://github.com/duriantaco/skylos/issues/398)) ([c32eaef](https://github.com/duriantaco/skylos/commit/c32eaefca92cc198a9f6a95b2872e89ce2dbeb67))
* **vscode:** trust AI endpoint configuration ([#396](https://github.com/duriantaco/skylos/issues/396)) ([d16ae15](https://github.com/duriantaco/skylos/commit/d16ae157c396c786d22524544b660c90556cc6b6))
* **vscode:** trust executable configuration ([#395](https://github.com/duriantaco/skylos/issues/395)) ([d403a95](https://github.com/duriantaco/skylos/commit/d403a95d5191b399aeafaf23a00576c4059d1bc9))
* **webhook:** bound verification pattern scans ([#400](https://github.com/duriantaco/skylos/issues/400)) ([6783103](https://github.com/duriantaco/skylos/commit/6783103fed271377c93e4f6d1de46a125ba0778d))

## [4.15.1](https://github.com/duriantaco/skylos/compare/v4.15.0...v4.15.1) (2026-05-16)


### Bug Fixes

* **audit:** contain audit file discovery ([#379](https://github.com/duriantaco/skylos/issues/379)) ([a95c246](https://github.com/duriantaco/skylos/commit/a95c246f90895cef31156f492ec3f30579d5f144))
* **cache:** harden grep cache writes ([#377](https://github.com/duriantaco/skylos/issues/377)) ([22afc24](https://github.com/duriantaco/skylos/commit/22afc24452ee5a1aa0f0cbda2fd72a508f41f796))
* **cli:** gate coverage test execution ([#382](https://github.com/duriantaco/skylos/issues/382)) ([3a2077c](https://github.com/duriantaco/skylos/commit/3a2077cd611773dbffa39a79de5a5e16174edd6d))
* **cli:** harden trace subprocess imports ([#376](https://github.com/duriantaco/skylos/issues/376)) ([47224d4](https://github.com/duriantaco/skylos/commit/47224d4aa8cec2294930ce5ab062eab36e1db39e))
* **go:** enforce scan-root containment ([#373](https://github.com/duriantaco/skylos/issues/373)) ([a88ddc3](https://github.com/duriantaco/skylos/commit/a88ddc31a4a7d3f87472ff7d633ad171ec27a92f))
* **llm:** avoid importing scanned repo code ([#369](https://github.com/duriantaco/skylos/issues/369)) ([b4e62f5](https://github.com/duriantaco/skylos/commit/b4e62f51319f569c71001fc4747c8f0bc848c62e))
* **llm:** contain cleanup file access ([#374](https://github.com/duriantaco/skylos/issues/374)) ([2821158](https://github.com/duriantaco/skylos/commit/2821158689ba0d35793537a107d8003274fabde7))
* **llm:** contain source file discovery ([#375](https://github.com/duriantaco/skylos/issues/375)) ([ea7140e](https://github.com/duriantaco/skylos/commit/ea7140e47e894cb9acb1f0a59340557750f160c8))
* **mcp:** harden remediation test execution ([#372](https://github.com/duriantaco/skylos/issues/372)) ([69eafe5](https://github.com/duriantaco/skylos/commit/69eafe586f1ffeaf430a493ce2c6d039a52e3aa7))
* **mcp:** require client auth for network transport ([#370](https://github.com/duriantaco/skylos/issues/370)) ([322a532](https://github.com/duriantaco/skylos/commit/322a53254b716e881ae10dc0e81bc337c55aed98))
* **pipeline:** contain LLM file inputs ([#381](https://github.com/duriantaco/skylos/issues/381)) ([19a5941](https://github.com/duriantaco/skylos/commit/19a5941417bc55b96bde7cdced0b4d175e475c2c))
* **release:** gate PyPI publish provenance ([#367](https://github.com/duriantaco/skylos/issues/367)) ([23f943b](https://github.com/duriantaco/skylos/commit/23f943bb05c36b5a1ddd9a37dfc48ed56c8a3e60))
* **release:** scope PyPI token to upload ([#371](https://github.com/duriantaco/skylos/issues/371)) ([2a4a5e7](https://github.com/duriantaco/skylos/commit/2a4a5e720984f803aca764c3c5af33b5576222a8))
* **secrets:** contain config file scans ([#378](https://github.com/duriantaco/skylos/issues/378)) ([5cbba67](https://github.com/duriantaco/skylos/commit/5cbba67c0ae11e743044fbdf55cfefa2194c801b))
* **sync:** keep pre-push hook static ([#380](https://github.com/duriantaco/skylos/issues/380)) ([f293c6a](https://github.com/duriantaco/skylos/commit/f293c6a7ee96cdd3ef731b3f2fea567ffbdf8ed1))

## [4.15.0](https://github.com/duriantaco/skylos/compare/v4.14.0...v4.15.0) (2026-05-16)


### Features

* **cache:** add opt-in trace phase cache ([#355](https://github.com/duriantaco/skylos/issues/355)) ([9c35cbb](https://github.com/duriantaco/skylos/commit/9c35cbbd565642781ec2043f0b5ab632490474e2))
* **cli:** show grep verification summary ([#362](https://github.com/duriantaco/skylos/issues/362)) ([f53dbb2](https://github.com/duriantaco/skylos/commit/f53dbb225e105303b6c4e58c8798cd5e7248f823))
* **config:** add GitLab CI scanner ([#350](https://github.com/duriantaco/skylos/issues/350)) ([b8ed22b](https://github.com/duriantaco/skylos/commit/b8ed22b2cd06000a123cfabc7188bae580333f5f))
* **debt:** explain score breakdown ([#364](https://github.com/duriantaco/skylos/issues/364)) ([a6fd980](https://github.com/duriantaco/skylos/commit/a6fd980b85da5770b545c35c7d08acac5d4997b9))
* **security:** scan GitHub Actions workflows ([#348](https://github.com/duriantaco/skylos/issues/348)) ([c05e242](https://github.com/duriantaco/skylos/commit/c05e242026772d39931e0cb32580d761d0b9e476))


### Bug Fixes

* **cli:** scope grades to scanned categories ([#363](https://github.com/duriantaco/skylos/issues/363)) ([5b57a77](https://github.com/duriantaco/skylos/commit/5b57a77fbb3d514f01bf76863bfee77d7559566e))
* **cli:** write rich output reports to file ([#360](https://github.com/duriantaco/skylos/issues/360)) ([baef30e](https://github.com/duriantaco/skylos/commit/baef30ed80d484abc9d4b7dd2e0441516de1ab09))
* **core:** tighten exception handling and split grep verifier ([#359](https://github.com/duriantaco/skylos/issues/359)) ([511d71a](https://github.com/duriantaco/skylos/commit/511d71a2c01846b9ce9299a7fd789828ba0ddfcd))
* **dead-code:** resolve package-root imports ([#361](https://github.com/duriantaco/skylos/issues/361)) ([ffb82c9](https://github.com/duriantaco/skylos/commit/ffb82c962c6c4b44a18c31555f7ed2157797061d))
* **security:** harden VS Code webview surfaces ([#345](https://github.com/duriantaco/skylos/issues/345)) ([b15e29b](https://github.com/duriantaco/skylos/commit/b15e29b9cee41b350b6ccdcd601af7653ed6de46))
* **upload:** harden Cloud report uploads ([#352](https://github.com/duriantaco/skylos/issues/352)) ([39cd7fc](https://github.com/duriantaco/skylos/commit/39cd7fc54adee6f3487908ce60fcc645eeaefd63))

## [4.14.0](https://github.com/duriantaco/skylos/compare/v4.13.1...v4.14.0) (2026-05-11)


### Features

* **security:** add Deep Mode audit foundation ([#339](https://github.com/duriantaco/skylos/issues/339)) ([d4a89d2](https://github.com/duriantaco/skylos/commit/d4a89d2478891834afde6f46d87c1468d2804a41))
* **security:** add SSRF evidence packets ([#336](https://github.com/duriantaco/skylos/issues/336)) ([2990d2c](https://github.com/duriantaco/skylos/commit/2990d2cb1bd9a76cdfc29a1f2ce79e108f17fbea))
* **security:** complete deep audit workflow phases ([#341](https://github.com/duriantaco/skylos/issues/341)) ([3e3702b](https://github.com/duriantaco/skylos/commit/3e3702bb3fcf4fc8e9f6511dfe73f50c8d9d2918))


### Bug Fixes

* **cli:** prevent help from creating artifacts ([#340](https://github.com/duriantaco/skylos/issues/340)) ([72af4f0](https://github.com/duriantaco/skylos/commit/72af4f0e735ba3e01cb59fc7a28787e58ea5a25e))
* **security:** disable arbitrary pip install in verifier ([#344](https://github.com/duriantaco/skylos/issues/344)) ([8307280](https://github.com/duriantaco/skylos/commit/8307280cc29198e116e1db37e548a1fabfccf56a))
* **security:** polish Deep Mode audit states ([#343](https://github.com/duriantaco/skylos/issues/343)) ([9b229ee](https://github.com/duriantaco/skylos/commit/9b229ee55b4769db2ab37f608db3917e9278768f))

## [4.13.1](https://github.com/duriantaco/skylos/compare/v4.13.0...v4.13.1) (2026-05-10)


### Bug Fixes

* **python:** detect no-effect statements ([#332](https://github.com/duriantaco/skylos/issues/332)) ([7ffa1c9](https://github.com/duriantaco/skylos/commit/7ffa1c9fa52ea80c52a22580d22d23901d1b5405))
* **python:** detect unreachable loop code ([#334](https://github.com/duriantaco/skylos/issues/334)) ([676a414](https://github.com/duriantaco/skylos/commit/676a414b495a8997495f61402c896cfeeb7ee5b1))
* **python:** keep same-name wrappers dead ([#330](https://github.com/duriantaco/skylos/issues/330)) ([7d4d32c](https://github.com/duriantaco/skylos/commit/7d4d32c3ece94ed4fcbe72cdf43fe5d6c7f43c1c))
* **security:** harden agent service and API surfaces ([#335](https://github.com/duriantaco/skylos/issues/335)) ([05393ea](https://github.com/duriantaco/skylos/commit/05393ea444903ea0ba94bde039a0824b0fef4b87))

## [4.13.0](https://github.com/duriantaco/skylos/compare/v4.12.1...v4.13.0) (2026-05-09)


### Features

* **languages:** add Dart support and harden PHP scanning ([#327](https://github.com/duriantaco/skylos/issues/327)) ([681e754](https://github.com/duriantaco/skylos/commit/681e75409bef06976afbeb5f78206dca28cbf782))
* **languages:** harden Java and Go security flows ([#323](https://github.com/duriantaco/skylos/issues/323)) ([4f02b69](https://github.com/duriantaco/skylos/commit/4f02b69d6673e030491046b42819fadb0f95264b))
* **quality:** add architecture policy and placeholder checks ([#318](https://github.com/duriantaco/skylos/issues/318)) ([15e6be4](https://github.com/duriantaco/skylos/commit/15e6be4c55e233e077b18f9496332878f51925cc))


### Bug Fixes

* **analyzer:** keep scanner caches at project root ([#324](https://github.com/duriantaco/skylos/issues/324)) ([294a03c](https://github.com/duriantaco/skylos/commit/294a03c8c1f852c68f701a8b1999b9ab44a47ff7))
* **architecture:** add Q802 Q803 remediation hints ([#326](https://github.com/duriantaco/skylos/issues/326)) ([2f0f3f0](https://github.com/duriantaco/skylos/commit/2f0f3f0b8eaf5d76f3908b8702a8ca9d3ba9449d))
* **gate:** make file-level IAD architecture findings advisory ([#325](https://github.com/duriantaco/skylos/issues/325)) ([1df7ee1](https://github.com/duriantaco/skylos/commit/1df7ee166e0655445625fdfad4c321a1fd658267))
* **python:** keep pyproject GUI scripts live ([#328](https://github.com/duriantaco/skylos/issues/328)) ([151b7e2](https://github.com/duriantaco/skylos/commit/151b7e2ffea42cc792adbb1e149075bd3e9383a5))
* **python:** suppress override method parameters ([#329](https://github.com/duriantaco/skylos/issues/329)) ([2a5cba3](https://github.com/duriantaco/skylos/commit/2a5cba37a77fa21df3a82bc7efdf6004e534f61b))


### Documentation

* **readme:** simplify hero section ([#319](https://github.com/duriantaco/skylos/issues/319)) ([8aa979e](https://github.com/duriantaco/skylos/commit/8aa979e143e6d0b209f13fce800d69fcb09ad85a))

## [4.12.1](https://github.com/duriantaco/skylos/compare/v4.12.0...v4.12.1) (2026-05-08)


### Bug Fixes

* **architecture:** repair Q802/Q803 audit defects ([#316](https://github.com/duriantaco/skylos/issues/316)) ([633e911](https://github.com/duriantaco/skylos/commit/633e911e17bfb4e2f62ac42175ebe528ddd29359))
* **architecture:** suppress private helper Q803 false positives ([#315](https://github.com/duriantaco/skylos/issues/315)) ([8ec8799](https://github.com/duriantaco/skylos/commit/8ec8799264fef70c60bb40ae33e9575af60fac6a))
* **cli:** quiet LLM scan output ([#313](https://github.com/duriantaco/skylos/issues/313)) ([f13fff2](https://github.com/duriantaco/skylos/commit/f13fff2c3798005221243b8294ce22711161958f))

## [4.12.0](https://github.com/duriantaco/skylos/compare/v4.11.1...v4.12.0) (2026-05-07)


### Features

* **vscode:** add review queue provenance ([#303](https://github.com/duriantaco/skylos/issues/303)) ([280239a](https://github.com/duriantaco/skylos/commit/280239ab39593326956a792e73ea5766633ff720))


### Bug Fixes

* **architecture:** rename misleading healthy zone fallback ([#308](https://github.com/duriantaco/skylos/issues/308)) ([3eba72c](https://github.com/duriantaco/skylos/commit/3eba72c7ba641a9ce350a16d030df40ce2397012))
* **architecture:** suppress library re-export false positives ([#307](https://github.com/duriantaco/skylos/issues/307)) ([117142d](https://github.com/duriantaco/skylos/commit/117142d24aa0ed3a1ed822fa471efd58d09a9d1d))

## [4.11.1](https://github.com/duriantaco/skylos/compare/v4.11.0...v4.11.1) (2026-05-06)


### Bug Fixes

* **architecture:** suppress cli entrypoint false positives ([#301](https://github.com/duriantaco/skylos/issues/301)) ([73886c9](https://github.com/duriantaco/skylos/commit/73886c9ec74722b3278331677c050d44c98240a6))

## [4.11.0](https://github.com/duriantaco/skylos/compare/v4.10.0...v4.11.0) (2026-05-05)


### Features

* **cicd:** add AI PR risk passport ([#294](https://github.com/duriantaco/skylos/issues/294)) ([750faa4](https://github.com/duriantaco/skylos/commit/750faa4ed69e0a22bfdcbf1b2b34f94f7625255f))
* **cicd:** add PR evidence cards ([#291](https://github.com/duriantaco/skylos/issues/291)) ([10b21fd](https://github.com/duriantaco/skylos/commit/10b21fd02a2705e59e4a9dc0065a6675b782ab42))
* **debt:** show saved history ([#287](https://github.com/duriantaco/skylos/issues/287)) ([8b4a4c1](https://github.com/duriantaco/skylos/commit/8b4a4c113d024a5271d0e2a1340d5ee11a33ac24))
* **defend:** add versioned OWASP coverage ([#295](https://github.com/duriantaco/skylos/issues/295)) ([355b4f2](https://github.com/duriantaco/skylos/commit/355b4f20b51f67f7dba4a48e130e56ae638bcb63))
* **quality:** add standards-backed practice enforcement ([#283](https://github.com/duriantaco/skylos/issues/283)) ([c432260](https://github.com/duriantaco/skylos/commit/c4322607a2869b89272cb1f62787e91c294ce28c))
* **security:** flag mixed-script paths ([#288](https://github.com/duriantaco/skylos/issues/288)) ([8689902](https://github.com/duriantaco/skylos/commit/8689902eeb81cd2c02623748a70aada93b5810ff))
* **security:** flag unverified webhook handlers ([#289](https://github.com/duriantaco/skylos/issues/289)) ([4127578](https://github.com/duriantaco/skylos/commit/4127578429209c1a12066928bc1075484985e16d))


### Bug Fixes

* **architecture:** preserve submodule coupling targets ([#296](https://github.com/duriantaco/skylos/issues/296)) ([90a1e1d](https://github.com/duriantaco/skylos/commit/90a1e1df882606c83d113c3fcc9a6c6ee5da2cd8))
* **cli:** repair display severity filtering ([#280](https://github.com/duriantaco/skylos/issues/280)) ([0c3b929](https://github.com/duriantaco/skylos/commit/0c3b929eaa5ea8791e904ced79b0cba784d8406c))


### Documentation

* **contributing:** add contributor roadmap ([#292](https://github.com/duriantaco/skylos/issues/292)) ([d398b8a](https://github.com/duriantaco/skylos/commit/d398b8a56b425f017f34a879412da39d8ae387ea))
* **security:** document webhook signature rule ([#290](https://github.com/duriantaco/skylos/issues/290)) ([3024850](https://github.com/duriantaco/skylos/commit/3024850207ee929c15bba459a04bd5a4aa0aa50d))

## [Unreleased]

### Documentation
- Document SKY-D282 webhook signature verification coverage.

## [4.10.0](https://github.com/duriantaco/skylos/compare/v4.9.0...v4.10.0) (2026-05-02)


### Features

* **analyzer:** add configurable vibe guardrails ([b789334](https://github.com/duriantaco/skylos/commit/b78933488deee7b3a40e6bb7c2fae44f93d76587))
* **analyzer:** add Python liveness evidence for dead-code detection ([#272](https://github.com/duriantaco/skylos/issues/272)) ([f5c53b3](https://github.com/duriantaco/skylos/commit/f5c53b372ef7aa848cd900a3410f9e15d5d92950))
* **cli:** add concise IDE-friendly output ([#279](https://github.com/duriantaco/skylos/issues/279)) ([07d22cc](https://github.com/duriantaco/skylos/commit/07d22cccc21eb57c6e8a655940934dda6a99e16d))


### Bug Fixes

* **analyzer:** cover rust and workspace edge cases ([721235b](https://github.com/duriantaco/skylos/commit/721235be475aae526a95ce35a2a82ebfe69ec083))
* **analyzer:** harden rust and monorepo resolution ([565fc8f](https://github.com/duriantaco/skylos/commit/565fc8f52626260680c02b7d751a485ba06ee23f))
* **analyzer:** restore configurable vibe guardrails ([#271](https://github.com/duriantaco/skylos/issues/271)) ([61aa187](https://github.com/duriantaco/skylos/commit/61aa187e6d3d2337e000f81e7e343ef9e0f99420))
* **ci:** harden enterprise workflow generation ([#268](https://github.com/duriantaco/skylos/issues/268)) ([8568bc0](https://github.com/duriantaco/skylos/commit/8568bc0a2d899656e86ebbd966040686aa404643))
* **cli, quality:** honor gate exits and ignore annotation strings ([#275](https://github.com/duriantaco/skylos/issues/275)) ([5a8d3f6](https://github.com/duriantaco/skylos/commit/5a8d3f6430b9bb93d419c8465b189071d12cff32))
* **cli:** honor strict scan exit codes ([#278](https://github.com/duriantaco/skylos/issues/278)) ([b98db50](https://github.com/duriantaco/skylos/commit/b98db508eafab2e9b4ce1549d21851f0476a5760))
* **sync:** block direct main pushes ([#269](https://github.com/duriantaco/skylos/issues/269)) ([9ed6fe6](https://github.com/duriantaco/skylos/commit/9ed6fe62ab74ce92cb16500085acc676d0363156))

## [4.9.0](https://github.com/duriantaco/skylos/compare/v4.8.0...v4.9.0) (2026-04-30)


### Features

* **analyzer:** add rust scanner and monorepo support ([d2cb1b7](https://github.com/duriantaco/skylos/commit/d2cb1b753e712b988abdb9902d1ce40e39c8f2e0))

## [4.8.0](https://github.com/duriantaco/skylos/compare/v4.7.0...v4.8.0) (2026-04-28)


### Features

* **cli:** add upload session metadata ([0758f77](https://github.com/duriantaco/skylos/commit/0758f77bca606f5f4e046ccc481e638779738d19))


### Performance Improvements

* **analyzer:** reduce scan runtime without changing findings ([#264](https://github.com/duriantaco/skylos/issues/264)) ([9cff0c4](https://github.com/duriantaco/skylos/commit/9cff0c4b38870bb99c093a95f9fb0b710ddfd6be))


### Documentation

* **ci:** add tokenless CI workflow example ([723ec78](https://github.com/duriantaco/skylos/commit/723ec78274b92bf6c996c3863375ecc00174ecf9))
* **readme:** add validation results and trust badge ([f359184](https://github.com/duriantaco/skylos/commit/f35918427a5a2e2cde1e5e4edccc4f1fb1b11cd2))

## [4.7.0](https://github.com/duriantaco/skylos/compare/v4.6.0...v4.7.0) (2026-04-26)


### Features

* **cloud:** support tokenless CI auth ([60b3273](https://github.com/duriantaco/skylos/commit/60b3273c0f671242cdd7a1ab9256686845ba35cb))


### Bug Fixes

* **release:** restore release-please metadata flow ([f4e233c](https://github.com/duriantaco/skylos/commit/f4e233c5139685f60c468401fcbb2f099521bd4e))

## [4.6.0](https://github.com/duriantaco/skylos/compare/v4.5.0...v4.6.0) (2026-04-26)


### Features

* **languages:** add js-jsx support and strengthen java-go security c… ([#237](https://github.com/duriantaco/skylos/issues/237)) ([c082fcf](https://github.com/duriantaco/skylos/commit/c082fcfe0ea3d72529fdc42e45dfed1436de3aa7))
* **languages:** add php foundation support ([#243](https://github.com/duriantaco/skylos/issues/243)) ([4a137cc](https://github.com/duriantaco/skylos/commit/4a137cc6838fb946f93ad50ba3e4d208d2995fa2))
* **languages:** deepen go java and js-ts security checks ([#238](https://github.com/duriantaco/skylos/issues/238)) ([fde84e3](https://github.com/duriantaco/skylos/commit/fde84e3941dd3f6f80fdba283086dff932fffa0e))
* **languages:** deepen js-ts reachability and entry discovery ([#240](https://github.com/duriantaco/skylos/issues/240)) ([6ea96a2](https://github.com/duriantaco/skylos/commit/6ea96a25a1ac39a429ef5a63108c8dd939db048a))
* **languages:** harden go archive symlink checks ([#241](https://github.com/duriantaco/skylos/issues/241)) ([4d37f14](https://github.com/duriantaco/skylos/commit/4d37f14b0b966310cc73ea97191be1a2c70a83e2))
* **languages:** harden java canonical path guard checks ([#242](https://github.com/duriantaco/skylos/issues/242)) ([d3958bf](https://github.com/duriantaco/skylos/commit/d3958bf3686220d9486718b61493ae0290556d63))
* **security:** add security contract regression detection ([#236](https://github.com/duriantaco/skylos/issues/236)) ([1b48e52](https://github.com/duriantaco/skylos/commit/1b48e525d75ae1c4a57f856e47b53ddc5fd73088))
* **upload:** add family-aware cloud uploads and debt reporting ([#239](https://github.com/duriantaco/skylos/issues/239)) ([55b75ea](https://github.com/duriantaco/skylos/commit/55b75eabc1a9207a5e465d11ce5057dc01df6887))
* **upload:** add monorepo routing and sonar import ([#244](https://github.com/duriantaco/skylos/issues/244)) ([dc473d7](https://github.com/duriantaco/skylos/commit/dc473d77858cc6535ef7639fc1dfe4b3dd5dcf72))


### Bug Fixes

* **dead-code:** improve frozen benchmark precision and recall ([#254](https://github.com/duriantaco/skylos/issues/254)) ([4fd170c](https://github.com/duriantaco/skylos/commit/4fd170cf629a2d4d3a2345202ea935e44d9486fd))
* **java:** make security flow analysis structured ([#253](https://github.com/duriantaco/skylos/issues/253)) ([5d3a946](https://github.com/duriantaco/skylos/commit/5d3a946808210972af55afb237599626ee098d52))
* **python:** fix critical logic gaps ([#245](https://github.com/duriantaco/skylos/issues/245)) ([96712b9](https://github.com/duriantaco/skylos/commit/96712b94f061b8edeb7f0abfa11bf4a1d58b3b76))
* **python:** improve security flow precision and recall ([#250](https://github.com/duriantaco/skylos/issues/250)) ([8af25d2](https://github.com/duriantaco/skylos/commit/8af25d216a30ab93c46e92e0dfe0bc073949e176))
* **quality:** detect duplicate branch logic ([#255](https://github.com/duriantaco/skylos/issues/255)) ([8e76e9d](https://github.com/duriantaco/skylos/commit/8e76e9dde0b791d4758d210ba7eaefa821402776))
* **security:** improve typescript ssrf and go command precision ([#251](https://github.com/duriantaco/skylos/issues/251)) ([1218c9d](https://github.com/duriantaco/skylos/commit/1218c9dad2186c72a73545ce7cac335f4f742b13))


### Documentation

* **readme:** refresh GHCR image release notes ([#232](https://github.com/duriantaco/skylos/issues/232)) ([bea165c](https://github.com/duriantaco/skylos/commit/bea165c5c661c0efbe3db5ab7e39203a9c909a4d))
* **readme:** streamline landing pages and benchmark scorecard ([#256](https://github.com/duriantaco/skylos/issues/256)) ([f2af8c2](https://github.com/duriantaco/skylos/commit/f2af8c20565bb542be8aa1845f59351dd72b36af))

## [4.5.0](https://github.com/duriantaco/skylos/compare/v4.4.0...v4.5.0) (2026-04-22)


### Features

* **docker:** publish official GHCR image for Skylos CLI ([#230](https://github.com/duriantaco/skylos/issues/230)) ([0300f87](https://github.com/duriantaco/skylos/commit/0300f87997c0497f23b368a2f2ccbc609dab199e))
* **docker:** publish official GHCR image for Skylos CLI ([#231](https://github.com/duriantaco/skylos/issues/231)) ([96cc2b7](https://github.com/duriantaco/skylos/commit/96cc2b795c102fb29de55072b8097c8966d22f46))
* **security:** add challenge pass for uncertain findings ([#226](https://github.com/duriantaco/skylos/issues/226)) ([a2b2927](https://github.com/duriantaco/skylos/commit/a2b2927e6a7c019fcadc0bf41e41cb4027a69153))
* **security:** add review evidence for llm security findings ([#218](https://github.com/duriantaco/skylos/issues/218)) ([1670cde](https://github.com/duriantaco/skylos/commit/1670cde0cec58f8e8cc3a4645ec993f1fb877718))
* **security:** add security taskflow foundation and relax local pre-commit gate ([#221](https://github.com/duriantaco/skylos/issues/221)) ([1fa404b](https://github.com/duriantaco/skylos/commit/1fa404bc3f82d218f62b12336481be0b586844b5))
* **security:** add taskflow candidate ledger ([#222](https://github.com/duriantaco/skylos/issues/222)) ([2459fb6](https://github.com/duriantaco/skylos/commit/2459fb6e214c8482d5af89967ff87706cbc986a1))
* **security:** add taskflow file facts ([#223](https://github.com/duriantaco/skylos/issues/223)) ([78cc52c](https://github.com/duriantaco/skylos/commit/78cc52c6f7ff5de971359bd44f0c7db463573c35))
* **security:** persist taskflow run artifacts ([#225](https://github.com/duriantaco/skylos/issues/225)) ([3338eef](https://github.com/duriantaco/skylos/commit/3338eef2564d7dddece9761344381d797d23cb06))


### Bug Fixes

* **cli:** improve pre-commit UX and harden large upload flow ([#210](https://github.com/duriantaco/skylos/issues/210)) ([30fa686](https://github.com/duriantaco/skylos/commit/30fa686fd051ee39ca3049386d36ad75c23a290a))
* **cli:** reduce false positives in local pre-commit gating ([#213](https://github.com/duriantaco/skylos/issues/213)) ([e0b3a3e](https://github.com/duriantaco/skylos/commit/e0b3a3e4d562a655e2333e67bd4d31d9ad5b760c))
* **cli:** reduce false positives in local pre-commit gating ([#214](https://github.com/duriantaco/skylos/issues/214)) ([5959fa8](https://github.com/duriantaco/skylos/commit/5959fa8ce3ad4d5e1937aebada649886e51abb59))
* **cli:** scan staged test files for secrets only ([#215](https://github.com/duriantaco/skylos/issues/215)) ([9b1f199](https://github.com/duriantaco/skylos/commit/9b1f199f800144f60a2c976c442dcb1887a6763a))


### Documentation

* **readme:** add security taskflow example ([#227](https://github.com/duriantaco/skylos/issues/227)) ([6434f2a](https://github.com/duriantaco/skylos/commit/6434f2aa5b38537e5e11174e326f59a9fc4ec02e))
* **readme:** update security taskflow docs ([#224](https://github.com/duriantaco/skylos/issues/224)) ([251fe4d](https://github.com/duriantaco/skylos/commit/251fe4d52aec576e87f96189ce4d938e6fe766bd))

## [4.4.0](https://github.com/duriantaco/skylos/compare/v4.3.2...v4.4.0) (2026-04-16)


### Features

* **cli:** add suite command for the full local bundle ([#209](https://github.com/duriantaco/skylos/issues/209)) ([1989905](https://github.com/duriantaco/skylos/commit/198990555adbebc1bda52fecf306a639a31616cf))
* **py:** add repo-aware vibe reference detection ([#208](https://github.com/duriantaco/skylos/issues/208)) ([797b1ab](https://github.com/duriantaco/skylos/commit/797b1ab83f25cfe0f2a282eb2140b41c8e65d41f))
* **ts:** add AI defense beta for direct LLM integrations ([#207](https://github.com/duriantaco/skylos/issues/207)) ([dfb4fda](https://github.com/duriantaco/skylos/commit/dfb4fdab761a7fed233c92d96f29cae8fcb25aac))
* **ts:** report monorepo workspace inventory ([#202](https://github.com/duriantaco/skylos/issues/202)) ([610c53b](https://github.com/duriantaco/skylos/commit/610c53b427ad73a7d8e002393dc868cdb78bcd8a))


### Bug Fixes

* **ci:** publish releases from tags ([#196](https://github.com/duriantaco/skylos/issues/196)) ([be5e6ee](https://github.com/duriantaco/skylos/commit/be5e6eee92fe48b1b48410946fa3ddba6c9cf709))
* **ts:** keep monorepo package entrypoints reachable ([#205](https://github.com/duriantaco/skylos/issues/205)) ([f0cb594](https://github.com/duriantaco/skylos/commit/f0cb5944d9dee5a7334406f0789ce5b1ffe48dea))
* **ts:** resolve direct project references in monorepos ([#204](https://github.com/duriantaco/skylos/issues/204)) ([c2b4c69](https://github.com/duriantaco/skylos/commit/c2b4c6928c970ceb5de48c0352dc27f17e36c1e8))
* **ts:** use declared workspaces for monorepo resolution ([#203](https://github.com/duriantaco/skylos/issues/203)) ([5a28512](https://github.com/duriantaco/skylos/commit/5a2851288dd61f27fcf6181e3c8a6eeb55bdd2fb))

## [4.3.2](https://github.com/duriantaco/skylos/compare/v4.3.1...v4.3.2) (2026-04-10)


### Bug Fixes

* **sync:** support top-level cloud pull config ([#194](https://github.com/duriantaco/skylos/issues/194)) ([8abe838](https://github.com/duriantaco/skylos/commit/8abe838e61689ca1bcf23920a289d830f172e58e))
* **ts:** resolve workspace exports and local imports maps ([#181](https://github.com/duriantaco/skylos/issues/181)) ([322466c](https://github.com/duriantaco/skylos/commit/322466c617c4af95af854ff9a11973158688b0d3))

## [4.3.1](https://github.com/duriantaco/skylos/compare/v4.3.0...v4.3.1) (2026-04-08)


### Bug Fixes

* **upload:** support large scan uploads via artifact transport ([#179](https://github.com/duriantaco/skylos/issues/179)) ([7f1641f](https://github.com/duriantaco/skylos/commit/7f1641f5fdda4970e310ad96836618b6dba96124))

## [4.3.0](https://github.com/duriantaco/skylos/compare/v4.2.1...v4.3.0) (2026-04-08)


### Features

* **cli:** add explicit project selection flow ([#171](https://github.com/duriantaco/skylos/issues/171)) ([3eb3001](https://github.com/duriantaco/skylos/commit/3eb30014c06cc5b4e96ed599298cc551010a7d3a))


### Bug Fixes

* **core:** honor root ignores and actionable clean edits ([#165](https://github.com/duriantaco/skylos/issues/165)) ([358dd1f](https://github.com/duriantaco/skylos/commit/358dd1f4a18f523fb0a4301ab7f15c43d8febfb0))
* **release:** align release-please bootstrap with 4.2.1 ([8fb330f](https://github.com/duriantaco/skylos/commit/8fb330fb0f8905defa7574b919be04db3188b3fe))
* **summary:** include Java in language analysis summary ([#175](https://github.com/duriantaco/skylos/issues/175)) ([433c0e8](https://github.com/duriantaco/skylos/commit/433c0e886fed3e1fab19bce3b9238141aa870b96))
* **ts:** align Next.js convention coverage ([#164](https://github.com/duriantaco/skylos/issues/164)) ([05264b2](https://github.com/duriantaco/skylos/commit/05264b2e32a440aad2549dd74ce66c7b7cc54176))

## [Unreleased]

### Added
- Added a Simplified Chinese README (`README_CN.md`)
- Added configurable web UI port support for `skylos run` via `--port` or `SKYLOS_PORT`
- Added monorepo workspace inventory reporting for TypeScript projects. Skylos now reports root packages, child workspaces from `package.json` / `pnpm-workspace.yaml`, `tsconfig.json` references, and undeclared workspace package diagnostics in analysis and MCP output
- Added TypeScript AI defense beta support to `skylos discover` / `skylos defend` for direct Node / Next-style LLM integrations, reusing the existing guardrail engine and report format
- Added `skylos suite <path>` as a single local command for static analysis, technical debt, AI defense, and provenance summary

### Changed
- SKY-L030: Lint rule for `except Exception`/`except BaseException` with trivial handler (CWE-396)
- Continue CLI cleanup by extracting command boundaries, lazy-loading heavy analysis paths.Expanded regression guardrails around dispatch, output, and exit-code behavior
- TypeScript monorepo resolution now uses declared workspaces as the package boundary, resolves root package self-imports, and honors JSONC-style `tsconfig` path inheritance
- TypeScript resolution now supports importer-local direct `tsconfig.json` project references for composite monorepos without leaking those references into global package resolution
- TypeScript dead-file and unnecessary-export analysis now treats workspace package entrypoints as reachability roots, including packages kept alive through direct local `tsconfig.json` project references
- AI defense file discovery for `discover` / `defend` now scans direct TypeScript and JavaScript source files in addition to Python
- Docs, help, and tour now steer new users toward a smaller command set centered on `skylos suite .`, `skylos .`, `skylos cicd init`, and the agent commands

### Fixed
- Browser login callback now validates `state` and verifies the returned token metadata via `whoami`
- Fixed local web UI rendering to avoid unsafe HTML insertion patterns
- Sync credentials are written with stricter file and dir permissions

## [4.2.1] - 2026-04-03

### Changed
- `skylos agent scan` now defaults to the fast review path. Slow dead-code verification is opt-in via `--verify-dead-code`
- Agent review is more repo-aware, with better file selection and context for quality, security, and debt-style issues
- Added agent benchmarks and Codex comparison runs with token reporting

### Fixed
- Agent scans now fail cleanly on missing API keys instead of crashing
- Review output is clearer when dead-code verification is still running
- LLM provider and runtime settings now propagate correctly through the agent path

## [4.2.0] - 2026-03-30

### Added
- Added `skylos debt <path>` for technical debt hotspot analysis
- Added separate structural debt scoring and hotspot `priority_score`

### Changed
- Refactored the CLI entrypoint by extracting `baseline`, `badge`, `doctor`, `credits`, `init`, `whitelist`, `clean`, `whoami`, `login`, `sync`, `city`, `discover`, `defend`, `debt`, `ingest`, `provenance`, and `cicd` into dedicated command modules. 
- CLI refactor guardrails to catch dispatch, output, and exit-code regressions during future `cli.py` cleanup
- `skylos debt --top` now will override `report.top`
- Changed-file debt scans now resolve git diffs from the repository root and include `.js` / `.jsx`
- Debt baseline and history writes require project-root scans
- Debt baseline comparisons no longer count unseen hotspots as resolved
- Sync-installed pre-push hooks now run only the fast Rust/Python parity guard instead of a full `skylos .` scan, and checked-in Skylos hooks are limited to the `pre-commit` stage

### Fixed
- `skylos agent watch --learn` now forwards the learning flag into the watch loop

## [4.1.4] - 2026-03-25

### Fixed
- `skylos --llm` now shows populated `Problem:` descriptions for dead code findings instead of blank lines (fixes [#118](https://github.com/duriantaco/skylos/issues/118))
- Dead code findings in `--llm` output now include rule IDs (SKY-DC001–SKY-DC006) and proper severity levels
- `uvx skylos` crash on Windows due to litellm's `.pth` file exceeding MAX_PATH (260 chars) in uvx cache paths (fixes [#120](https://github.com/duriantaco/skylos/issues/120))
- Skylos now honors project `.gitignore` entries during file discovery, so ignored worktrees, custom virtualenvs, and other excluded paths are no longer scanned
- Flask, FastAPI, Starlette, and Sanic imperative route or lifecycle registration (`add_url_rule`, `add_api_route`, `add_route`, `register_listener`, `register_middleware`) is now treated as a live framework entrypoint instead of dead code
- Pytest and Pluggy hook implementations (`@pytest.hookimpl`, `@hookimpl`) are now treated as live plugin entrypoints instead of dead code
- Grep cache saves now fail open on non-writable roots instead of aborting analysis

### Changed
- `litellm` moved from required to optional dependency — install with `pip install skylos[llm]` for LLM features. Core static analysis no longer pulls in litellm.
- `litellm` version capped at `<1.82.8` to avoid known supply chain compromise
- Agent scans are faster on changed-file workflows, and fix generation is now opt-in
- Phase 2b LLM audits now focus on high-signal files instead of scanning the full Python set
- Static `grep_verify` now reuses `.skylos/cache/grep_results.json` across repeated local scans

## [4.1.3] - 2026-03-22

### Added
- Configurable duplicate string threshold — `duplicate_strings` in `[tool.skylos]` (default: 3)
- CLI table now prints a brief explanation of what each column means
- CLI discoverability overhaul — `skylos` with no args shows grouped command overview of all 30+ commands
- `skylos commands` — flat alphabetical listing of every command
- `skylos tour` — guided 6-step walkthrough for new users
- README Command Reference section with grouped tables
- `nudges` config key in `[tool.skylos]` to suppress post-scan suggestions
- Java language support. Dead code, security and quality
- Spring/JUnit framework awareness — `@Override`, `@Bean`, `@Test`, `@GetMapping`, `@Scheduled`, lifecycle methods are suppressed

### Fixed
- Django/DRF false positives: `Meta` inner classes, `urlpatterns`, `serializer_class`, `permission_classes`, `filterset_class`, migration attrs, and `AppConfig` subclasses are fixed (fixes [#115](https://github.com/duriantaco/skylos/issues/115))
- Added `django_filters` to framework detection

### Changed
- Quality table column renamed from "Function" to "Name"
- Duplicate string findings now show `repeated 5× (max 3)` instead of cryptic `5 (target ≤ 3)`
- Complexity findings now show `Complexity: 14 (max 10)` instead of bare `14 (target ≤ 10)`
- `skylos init` template now includes `duplicate_strings` option
- Post-scan hints replaced with context-aware nudges (1 per scan, based on results)
- Argparse epilog simplified — points to `skylos commands` and `skylos tour`

## [4.1.2] - 2026-03-20

### Added
- MCP `validate_code_change` — diff-level validation with security regression detection, dangerous pattern scanning, secret leak detection, and SQL injection checks
- CI/CD review integration with security regression detection from diffs
- Upload payload now includes `definitions` for Code City dashboard
- Auto-detect changed files from git for quality checks when no explicit diff base is provided

### Fixed
- Crash on systems without clipboard mechanism (Docker, headless Linux) — `pyperclip.PyperclipException` is now caught
- False positive on framework methods in nested classes
- Removed unused `DJANGO_SIGNAL_METHODS` import in penalties module

## [4.1.0] - 2026-03-20

### Added
- Security regression detection — SKY-L021 expanded to 13 categories: input validation, security headers, encryption, logging/audit, sanitization, permission checks. Findings include `control_type` field
- Web scanner — public scan page at `skylos.dev/scan`, paste a GitHub URL, get a vibe code risk score. No signup, rate-limited (10/IP/hr)
- MCP guardrails — `validate_code_change` (diff validation for regressions, dangerous patterns, secrets) and `get_security_context` (project security posture for agents)
- Community rules — `skylos rules install|list|remove|validate` for YAML rule packs from `duriantaco/skylos-rules` or any URL. Taint-flow pattern support in YAML rules
- AI provenance — `--provenance` flag annotates findings with AI authorship (cursor, copilot, claude, etc.). Per-agent and per-severity breakdowns
- TypeScript dead code detection — cross-file analysis with SKY-E003 (unused files with transitive propagation), SKY-E004 (unnecessary exports), wildcard re-export chain resolution, `.js`→`.ts` path resolution
- TypeScript export graph — aliased imports, default re-exports, namespace re-exports all tracked correctly
- Python vibe detection — phantom security calls/decorators now resolve imported local modules and package re-exports like `security.require_auth()` and `@guards.require_auth`
- Next.js security — SKY-D280 (missing auth in API routes), SKY-S102 (server secrets in `"use client"` files), SKY-D281 (SQL injection in `"use server"` actions)
- SKY-S102: Client-side secret exposure in `static/`, `public/`, `.next/`, `dist/`, `build/` paths
- D230 enhanced: catches `redirect(request.args.get("next", "/"))` with `urlparse`/`startswith` guard suppression
- SKY-Q306: Cognitive complexity (SonarQube S3776)
- SKY-L027 (duplicate strings), SKY-L028 (too many returns), SKY-L029 (boolean trap)
- Go quality rules (Q301, Q302, C303, C304) via tree-sitter-go
- Optional Rust accelerator (available through the [source build](./rust/README.md);
  the `skylos[fast]` pip extra was not shipped)
- `skylos provenance` — detect AI-authored code in PRs
- Agent-aware quality gate (`[tool.skylos.gate.agent]`)
- `skylos agent watch`, `agent pre-commit`, `agent verify --fix --pr`
- Grep-based verification pass with parallel workers, GrepCache, CWE tagging + SARIF taxonomy

### Changed
- Agent CLI consolidated from 16 to 8 commands
- TS definitions use `filename:name` as dict key (prevents collisions)

### Fixed
- `Definition.to_dict()` now includes `is_exported` flag
- TS def key collisions and cross-file import resolution

## [4.0.0] - 2026-03-15

### Added
- `-a` / `--all` flag — enables `--danger`, `--secrets`, `--quality`, and `--sca` in one shot
- `addopts` config — set default CLI flags in `pyproject.toml` under `[tool.skylos]`
- LLM verification agent — `skylos agent verify <path>` with 3-pass dead code verification
- Batch LLM calls — up to 8 findings per call
- Confidence feedback loop — auto-tunes heuristic weights across runs (`~/.skylos/feedback.json`)
- MCP `verify_dead_code` tool
- `--verification-mode` flag — `judge_all` and `production` modes
- AI defense cloud dashboard — `skylos defend . --upload` sends results to Skylos Cloud
- `skylos cicd init --defend` and `skylos-defend` pre-commit hook
- Public API detection — documented API symbols suppressed without LLM calls

### Changed
- Dead-code verifier defaults to `judge_all` mode
- Deterministic suppressors attached as verifier evidence

### Fixed
- Quality Gate step runs with `if: always()`
- `--upload` on empty project prints "skipping upload"

## [3.5.10] - 2026-03-10

### Changed
- Breaking: Removed `skylos . --fix`, `skylos agent fix`, `skylos agent analyze --fix` — use `skylos agent remediate`

### Fixed
- `LiteLLMAdapter.complete()` forwards `response_format` to litellm
- `create_llm_adapter()` passes `base_url` from `AgentConfig`
- Attribute context matching bug, `_mark_refs()` O(n) fallback replaced with lookup
- Narrowed broad `except Exception` blocks to specific types
- Git subprocess calls now have timeouts

## [3.5.9] - 2026-03-10

### Fixed
- `skylos cicd init` no longer crashes with `TypeError` on `generate_workflow()`

## [3.5.8] - 2026-03-10

### Fixed
- SKY-D260: multiline HTML comment duplicates, overly broad patterns, fenced code block exclusion, homoglyph false positives, single-line string regex
- SKY-Q301: counts comprehension `for`/`if` and match case guards; threshold `>=10` → `>10`

## [3.5.7] - 2026-03-09

### Added
- `skylos cicd init --upload` for cloud dashboard workflows
- SKY-L016 (undefined config), SKY-L023 (phantom decorator), SKY-L024 (stale mock), SKY-L026 (unfinished generation)
- SKY-D260: AI supply chain security — multi-file prompt injection scanner
- Vibe confidence metadata (`vibe_category`, `ai_likelihood`)
- `--llm` flag for LLM-optimized reports

### Fixed
- SKY-C401 clone detection false positives reduced

## [3.5.6] - 2026-03-07

### Added
- `--diff [BASE_REF]` — line-level precision filtering using unified diff hunk headers
- Git blame attribution on findings
- Auto-upload for linked projects (`--no-upload` to skip)
- SKY-L010 (security TODOs), SKY-L011 (disabled security controls), SKY-L012 (phantom calls), SKY-L013 (insecure randomness), SKY-L014 (hardcoded credentials), SKY-L017 (error info disclosure), SKY-L020 (overly broad permissions)
- Dynamic signal tracking (`inspect.getmembers`, `dir()`)
- Expanded default exclude folders for Go, TypeScript, VCS, IDE

### Fixed
- `--exclude-folder` with trailing slashes and CWD-relative paths

### Changed
- Table output is now the default (TUI opt-in via `--tui`)
- MCP credit checks fail-open on network errors

## [3.5.5] - 2026-03-04

### Added
- Claude Code Security integration — `skylos ingest claude-security` CLI subcommand
- `skylos cicd init --claude-security` generates 3-job GitHub Actions workflow
- Blue "Claude Security" badges on dashboard

### Changed
- Credit deduction is format-aware (2 credits for Claude Security, 1 for native)

## [3.5.4] - 2026-03-03

### Added
- LLM-generated code-level fix suggestions with before/after snippets
- PR inline comments with fenced code blocks, collapsible `<details>` in summary
- Rule-based text suggestion fallback when LLM not used

### Fixed
- Phase 3 matching for findings without `rule_id`
- `_merge_llm_findings` passes through `vulnerable_code` and `fixed_code`

## [3.5.3] - 2026-03-03

### Added
- CVE reachability analysis via ca9 engine — proves whether vulnerable deps are actually reachable
- `skylos whoami` command

### Fixed
- `--json -o <file>` writes to file instead of only stdout
- CI/CD workflow: `agent review` uses `--format json`, auto-adds `ANTHROPIC_API_KEY`
- PR review inline comments: absolute vs relative path mismatch fixed

## [3.5.2] - 2026-03-01

### Added
- Go dead code detection

### Fixed
- `engines/__init__.py` missing

## [3.5.1] - 2026-02-28

### Added
- TypeScript analysis 6.7x faster via batched tree-sitter queries
- 11 new TypeScript security rules: SKY-D245 through SKY-D253, SKY-D270, SKY-D271, SKY-D510
- SKY-Q305 (duplicate condition), SKY-Q402 (await in loop), SKY-UC002 (unreachable code)
- Shannon entropy-based secret detection
- Smarter attribute resolution, `__init__.py` re-export tracking
- Expanded Django/DRF framework dictionaries
- Go language support

### Fixed
- TUI category list focusable again

## [3.4.3] - 2026-02-25

### Added
- Multi-path CLI support (`skylos app/ tests/`)
- `@abstractmethod` suppression, framework dictionaries for Starlette, Flask-RESTful, Tornado, Marshmallow, SQLAlchemy, Celery, Click

### Fixed
- Pattern tracker double-counting, `private_name` penalty 80→60

## [3.4.2] - 2026-02-22

### Added
- Next.js/React TypeScript dead code detection (convention exports, route handlers, hooks)
- Dynamic dispatch: `getattr(module, f"prefix_{var}")` and `globals()` f-string detection
- `__init_subclass__` registry pattern detection, indirect enum inheritance

### Fixed
- Pattern tracker regex compilation, inline f-string handling, enum method/class variable detection

## [3.4.1] - 2026-02-21

### Added
- BFS from entry points through import graph for false positive elimination
- `__getattr__` package handling, relative import resolution
- `skylos credits` command, MCP server auth + rate limiting + credit deduction

### Fixed
- `--trace --json` and `--pytest-fixtures --json` producing invalid JSON

## [3.4.0] - 2026-02-18

### Added
- TypeScript: interface, enum, and type alias dead code detection
- TUI language display and severity bar chart
- CI/CD visibility: `skylos badge` command, "30-second setup" in README
- CBO coupling (SKY-Q701) and LCOM cohesion (SKY-Q702)
- Architecture metrics: SKY-Q802 (distance from Main Sequence), SKY-Q803 (Zone of Pain/Uselessness), SKY-Q804 (Dependency Inversion violations)

### Fixed
- TypeScript class name capture, `regex.exec()` false positives, lifecycle method exclusion
- `export default function`, `export { name }`, `extends Base` tracking
- Callbacks, array storage, object shorthand, return values, spread, type annotations as references

### Changed
- TypeScript scanner uses `Query()` constructor instead of deprecated `TS_LANG.query()`

## [3.3.0] - 2026-02-13

### Added
- Remediation agent — `skylos agent remediate` with `--dry-run`, `--max-fixes`, `--auto-pr`, `--test-cmd`, `--severity`
- CI/CD integration — `skylos cicd init|gate|annotate|review`
- MCP server — `analyze`, `security_scan`, `quality_check`, `secrets_scan`, `remediate` tools
- SKY-D230 (open redirect), SKY-D231 (CORS), SKY-D232 (JWT), SKY-D233 (deserialization), SKY-D234 (mass assignment)
- Sanitizer framework for taint analysis (XSS, CMD, URL, PATH)
- TypeScript security: SKY-D503 through SKY-D507, SKY-D240 through SKY-D244
- SKY-L005 (unused exception var), SKY-L006 (inconsistent return), SKY-Q501 (god class)
- TypeScript quality: SKY-Q601 through SKY-Q604
- Go language support via pluggable engine architecture
- Secrets scanning expanded to `.env`, `.yaml`, `.json`, `.toml`, `.ini`, `.cfg`, `.ts`, `.tsx`, `.js`, `.go`

### Fixed
- `import json` inside `main()` shadowing module-level import
- LLM false-aliving all `_`-prefixed dead code

### Changed
- Taint-flow scanners accept context-specific sanitizer sets
- `danger.py` shares parsed AST tree across scanners

## [3.2.5] - 2026-02-09

### Fixed
- `exclude_folders` wired through `run_pipeline` and `run_static_on_files`

## [3.2.4] - 2026-02-08

### Changed
- Agent analyze/review refactored from parallel execution to pipeline architecture (static analysis as source of truth, LLM verifies)
- LLM no longer independently discovers dead code

### Added
- `DeadCodeVerifierAgent` with call graph evidence and defs_map context
- `pipeline.py` with `run_pipeline` and `run_static_on_files`

### Fixed
- Circular dependency checker feeding `.ts`/`.go` files to `ast.parse()`

## [3.2.3] - 2026-02-07

### Fixed
- Hallucination detection PyPI "missing" status
- Dependency parsing for pyproject.toml and setup.py (extras, project name inclusion)

## [3.2.1] - 2026-02-05

### Fixed
- Import usage counting: aliases no longer mark the wrong module as used

## [3.2.0] - 2026-02-05

### Added
- `graph.py` for taint analysis, data flow, and context slicing
- `FalsePositiveFilterAgent` for LLM-based static finding verification
- CI auto-detection (GitHub Actions, Jenkins, CircleCI, GitLab CI) with PR number extraction
- Type2 clone detection, circular dependency display
- CLI entrypoint decorator patterns, post-scan upload CTA, upload prompt with "don't remind me" preference
- SKY-Q401 (async blocking)

### Changed
- `visitor.py` with call graph construction and dynamic string reference detection
- `analyzer.py` uses `CodeGraph` for deep security audits
- Hardened SKY-L001 (catches `list()`, `dict()`, `set()` constructors, comprehensions)

### Fixed
- Parent dir search for pyproject.toml/requirements.txt, dist-info name parsing, Python 3.13 AST compat

## [3.1.3] - 2026-01-27

### Added
- Centralized LLM runtime resolver with auto-detection from `--model`
- Symbol context tracking in taint visitors
- `skylos key` command

### Changed
- Two-level dependency hallucination: SKY-D222 (CRITICAL, confirmed hallucinated) and SKY-D223 (MEDIUM, exists but undeclared)

## [3.1.2] - 2026-01-25

### Added
- Console entrypoint parsing from `pyproject.toml` `[project.scripts]`
- `--pytest-fixtures` flag for unused fixture detection
- Dependency hallucination detection
- Custom rules and compliance from web app (beta)

### Changed
- CLI displays paths relative to CWD
- Switched to `uv` in CI workflows, `litellm` adapter, upload made optional

### Removed
- `cache.py` (unstable outputs), anthropic/openai adapters (replaced by litellm)

## [3.1.1] - 2026-01-20

### Added
- `--provider`, `--base-url` flags and env variable support for LLM providers
- Auto API key bypass for local endpoints
- LLM-assisted detection agent

### Fixed
- `--gate` uploads before exiting, pre-commit hook exit codes, Protocol interface false positives

### Changed
- `OpenAIAdapter` uses Chat Completions API, provider resolution priority chain

## [3.0.3] - 2026-01-10

### Added
- Protocol and ABC detection with duck typing (≥70% method overlap)
- Mixin, base class, and framework lifecycle method confidence penalties
- Data class field detection (dataclass, NamedTuple, Enum, attrs, Pydantic)
- Optional dependency import handling (`try`/`except ImportError`)

### Changed
- `# noqa` comment support for line-level suppression

## [3.0.1] - 2026-01-08

### Added
- `--trace` flag for runtime call tracing via `sys.settrace()`
- Progress indicator during analysis
- SKY-U002: dead file detection for empty Python files
- AST body masking, framework-aware entrypoint detection
- Config-based dead code suppression (`pyproject.toml` whitelists with patterns, reasons, expiration dates)
- `skylos whitelist` command
- Confidence column in output
- Expanded soft patterns (visitor, pytest hooks, plugins)

### Changed
- Replaced `--coverage` with `--trace`
- Penalty system: hard entrypoints (confidence=0), framework entrypoints (with context), soft patterns (proportional)

### Fixed
- Flask route detection, `@login_required` handling, Pydantic route type hints
- `ComplexityRule` visitor, Python 3.13 compat, `skylos init` duplicate config sections

## [2.7.1] - 2025-12-23

### Fixed
- Missing `skylos.visitors.languages` in package, `--version` crash, pre-commit gate script

## [2.7.0] - 2025-12-19

### Added
- Instance attribute type tracking, expanded dunder methods
- SKY-L004 (nested try blocks), SKY-U001 (unreachable code)
- `--coverage` flag, `ImplicitRefTracker` for dynamic patterns

### Fixed
- `Class(1).method()`, `self.attr.method()`, `super().method()` patterns
- Flask/FastAPI route false positives

## [2.6.0] - 2025-12-05

### Added
- TypeScript support (dead code, security, quality) via tree-sitter
- Language-specific config overrides in `pyproject.toml`
- Multi-provider AI adapters (OpenAI, Anthropic) with keyring credential storage
- AI-powered code repair (`--fix`)

## [2.5.3] - 2025-11-28

### Fixed
- Exclusion patterns ignored in analyzer, nested directory exclusion support

## [2.5.2] - 2025-11-24

### Added
- Quality gate (`--gate`) for CI/CD pipeline blocking
- Config support via `pyproject.toml` `[tool.skylos]`
- SKY-C303 (too many args), SKY-C304 (function too long), SKY-L001 (mutable default), SKY-L002 (bare except), SKY-L003 (dangerous comparison)

### Fixed
- Python 3.13 AST crash, JSON serialization of `pathlib.Path`, `DangerousComparisonRule` false positives

## [2.5.1] - 2025-11-19

### Added
- `--tree` flag for ASCII tree output
- Relative file paths in CLI

## [2.5.0] - 2025-11-12

### Added
- Code quality scanner: cyclomatic complexity and nesting depth rules

### Fixed
- Dataclass schema class false positives, multi-part module import detection

## [2.4.0] - 2025-10-14

### Added
- SKY-D211 (SQL injection), SKY-D217 (SQL raw API), SKY-D216 (SSRF), SKY-D215 (path traversal), SKY-D212 (command injection)

## [2.3.0] - 2025-09-22

### Added
- VSCode extension on marketplace
- Dangerous patterns scanner (SKY-D201 through D210), `--danger` flag, `--table` output

### Fixed
- Non-JSON prints breaking CI/CD, secrets regex false positives

## [2.2.3] - 2025-09-18

### Fixed
- Interactive remove/comment for dotted imports and class/async methods

## [2.2.2] - 2025-09-17

### Added
- Secrets scanning (SKY-S101): provider patterns + high entropy detection, `--secrets` flag
- GitHub Actions CI workflow

## [2.1.2] - 2025-08-27

### Added
- Dataclass field detection, `first_read_lineno` tracking, `visit_Global` binding

### Fixed
- Missing `_dataclass_stack` init, dataclass/global singleton false positives

## [2.1.1] - 2025-08-23

### Added
- Pre-commit hooks

## [2.1.0] - 2025-08-21

### Added
- CST-based safe edits for import/function removal via `libcst`

### Changed
- Visitor improvements: locals and types per function scope, constants handling

### Fixed
- `self.attr`/`cls.attr` false positives

## [2.0.1] - 2025-08-11

### Fixed
- Framework-aware pass: route endpoints no longer clamped to low confidence
- `_mark_refs()` rewritten for clarity

## [2.0.0] - 2025-07-14

### Added
- Front end integration (Skylos Cloud dashboard)

## [1.2.2] - 2025-07-03

### Fixed
- `self.ignored_lines` overwrite in loop

## [1.2.1] - 2025-07-03

### Added
- Comment directives: `# pragma: no skylos`, `# pragma: no cover`, `# noqa`
- `proc_file()` returns 7-tuple with ignored lines set

## [1.2.0] - 2025-06-12

### Added
- Framework detection (Flask, Django, FastAPI) with confidence scoring
- `--confidence` flag

### Fixed
- Flask/Django routes incorrectly flagged, test file exclusion improvements

## [1.1.12] - 2025-06-10

### Added
- Test file auto-detection (patterns, imports, decorators)

### Fixed
- Private item (`_`-prefix) and `__future__` import false positives

## [1.1.11] - 2025-06-08

### Added
- `--exclude-folder`, `--include-folder`, `--no-default-excludes`, `--list-default-excludes`

### Fixed
- Test class identification false positives

## [1.0.11] - 2025-05-27

### Added
- Unused parameter and variable detection

## [1.0.10] - 2025-05-24

### Changed
- Rewritten from Rust to Python (faster), benchmark infrastructure, confidence system
