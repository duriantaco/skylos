from __future__ import annotations

import json
import ntpath
import posixpath
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.base import Definition
from skylos.visitors.languages.typescript import esbuild_static
from skylos.visitors.languages.typescript import scan_typescript_file
from skylos.visitors.languages.typescript.analysis import (
    _discover_esbuild_config_entries,
    _discover_script_entry_candidates,
    _discover_vite_config_entries,
    _discover_vitest_config_entries,
    _esbuild_glob_matches,
    build_ts_import_graph,
)


def _raw_imports(path: Path) -> list[dict]:
    return scan_typescript_file(str(path))[12]


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, text, encoding="utf-8")


def _write_sources(tmp_path: Path, *names: str) -> dict[str, Path]:
    sources = {name: tmp_path / "src" / name for name in names}
    for path in sources.values():
        _write(path, "export {};\n")
    return sources


def _esbuild_entries(tmp_path: Path, code: str, *names: str) -> set[str]:
    sources = _write_sources(tmp_path, *names)
    build_file = tmp_path / "build.mjs"
    _write(build_file, code)
    matches = _discover_esbuild_config_entries(
        str(build_file),
        {str(path.resolve()) for path in sources.values()},
        str(tmp_path),
    )
    return {Path(path).name for path in matches}


def test_jsdoc_import_type_records_a_named_type_edge(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(source, "/** @typedef {import('./types.js').Greeting} Greeting */\n")

    assert _raw_imports(source) == [
        {
            "source": "./types.js",
            "names": ["Greeting"],
            "line": 1,
            "type_only": True,
        }
    ]


@pytest.mark.parametrize(
    ("comment", "expected"),
    [
        (
            "/**\n * @import {\n *   Greeting as G,\n *   Recipient\n"
            " * } from './types.js'\n */\n",
            {"names": ["Greeting", "Recipient"], "line": 2},
        ),
        (
            "/** @import Greeting from './types.js' */\n",
            {"names": ["default"], "line": 1},
        ),
        (
            "/** @import * as types from './types.js' */\n",
            {"names": [], "line": 1, "consume_all_exports": True},
        ),
        (
            "/** @import DefaultType, {Greeting, Recipient as R} "
            "from './types.js' */\n",
            {"names": ["default", "Greeting", "Recipient"], "line": 1},
        ),
        (
            "/** @import DefaultType, * as types from './types.js' */\n",
            {
                "names": ["default"],
                "line": 1,
                "consume_all_exports": True,
            },
        ),
        (
            "/** @import {Greeting,} from './types.js' */\n",
            {"names": ["Greeting"], "line": 1},
        ),
        (
            "/** @import DefaultType,\n{Greeting} from './types.js' */\n",
            {"names": ["default", "Greeting"], "line": 1},
        ),
        (
            "/** @type {import('./types.js')['Greeting']} */\n",
            {"names": ["Greeting"], "line": 1},
        ),
        (
            "/** @type {typeof import('./types.js')} */\n",
            {"names": [], "line": 1, "consume_all_exports": True},
        ),
        (
            "/** @type {import(\n * './types.js'\n * ).Greeting} */\n",
            {"names": ["Greeting"], "line": 1},
        ),
        (
            "/** @type {\nimport('./types.js').Greeting\n} */\n",
            {"names": ["Greeting"], "line": 2},
        ),
        (
            "/** @type {`prefix-${import('./types.js').Greeting}`} */\n",
            {"names": ["Greeting"], "line": 1},
        ),
        (
            "/** @type {!import('./types.js').Greeting} */\n",
            {"names": ["Greeting"], "line": 1},
        ),
        (
            "/** @type {()=>import('./types.js').Greeting} */\n",
            {"names": ["Greeting"], "line": 1},
        ),
    ],
)
def test_jsdoc_official_import_forms(comment, expected, tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(source, comment)

    finding = {
        "source": "./types.js",
        "type_only": True,
        **expected,
    }
    assert _raw_imports(source) == [finding]


def test_jsdoc_namespace_forms_consume_all_exports(tmp_path):
    main = tmp_path / "src" / "main.js"
    types = tmp_path / "src" / "types.js"
    main.parent.mkdir(parents=True)
    _write(main, "/** @import * as types from './types.js' */\n")
    _write(types, "export {};\n")
    definitions = {}
    for name in ("Greeting", "Recipient"):
        definition = Definition(name, "type", str(types), 1)
        definition.is_exported = True
        definitions[f"{types}:{name}"] = definition

    consumed, _, _ = build_ts_import_graph({str(main): _raw_imports(main)}, definitions)

    assert consumed[str(types)] == {"Greeting", "Recipient"}


@pytest.mark.parametrize(
    "comment",
    [
        "/** @example import('./dead.js').Value */\n",
        "/** @type {\"import('./dead.js').Value\"} */\n",
        "/** @type {`import('./dead.js').Value`} */\n",
        "/** @type {foo.import('./dead.js').Value} */\n",
        "/** @type {.import('./dead.js').Value} */\n",
        "/** @type {#import('./dead.js').Value} */\n",
        "/** @type {/import('./dead.js').Value} */\n",
        "/** @type {%import('./dead.js').Value} */\n",
        "/** @type {*import('./dead.js').Value} */\n",
        "/** @type {+import('./dead.js').Value} */\n",
        "/** @type {-import('./dead.js').Value} */\n",
        "/** @type {;import('./dead.js').Value} */\n",
        "/** @type {=import('./dead.js').Value} */\n",
        "/** @type {@import('./dead.js').Value} */\n",
        "/** @type {\\import('./dead.js').Value} */\n",
        "/** @type {^import('./dead.js').Value} */\n",
        "/** @type {~import('./dead.js').Value} */\n",
        "/** @type description {import('./dead.js').Value} */\n",
        "/** @returns description {import('./dead.js').Value} */\n",
        "/** value.@type {import('./dead.js').Value} */\n",
        "/** @TYPE {import('./dead.js').Value} */\n",
        "/** @IMPORT {Value} from './dead.js' */\n",
        "/** @import {Value} FROM './dead.js' */\n",
        "/** @import {,Value} from './dead.js' */\n",
        "/** @import {Value AS Alias} from './dead.js' */\n",
        "/** @import {TYPE Value} from './dead.js' */\n",
        "/** @import Value\n * from './dead.js' */\n",
        "/** @import Foo,\n * {Value} from './dead.js' */\n",
        "/** @import Foo\n * , {Value} from './dead.js' */\n",
        "/** @import Foo,\n * * as values from './dead.js' */\n",
        "/** @type {\n * import('./dead.js').Value\n * } */\n",
        "/** @import {Value} from\n * './dead.js' */\n",
        "/** {@link @type {import('./dead.js').Value}} */\n",
    ],
)
def test_jsdoc_invalid_or_non_type_text_does_not_create_edges(comment, tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(source, comment)

    assert _raw_imports(source) == []


@pytest.mark.parametrize(
    "comment",
    [
        "/** Description @type {import('./types.js').Value} */\n",
        "/** @param value {import('./types.js').Value} */\n",
        "/** @param [value] {import('./types.js').Value} */\n",
        "/** @param options.value {import('./types.js').Value} */\n",
        "/** {@LINK label @type {import('./types.js').Value}} */\n",
    ],
)
def test_jsdoc_valid_inline_and_name_first_types_create_edges(comment, tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(source, comment)

    assert _raw_imports(source) == [
        {
            "source": "./types.js",
            "names": ["Value"],
            "line": 1,
            "type_only": True,
        }
    ]


def test_jsdoc_quoted_tag_text_does_not_hide_a_real_union_import(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(
        source,
        "/** @type {\"hello @type\" | import('./live.js').Value} */\n"
        "/** @type {\"hello @type {import('./dead.js').Value}\"} */\n",
    )

    assert _raw_imports(source) == [
        {
            "source": "./live.js",
            "names": ["Value"],
            "line": 1,
            "type_only": True,
        }
    ]


def test_jsdoc_recovers_after_an_unclosed_type(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(
        source,
        "/**\n * @type {string\n * @type {import('./live.js').Value}\n */\n",
    )

    assert _raw_imports(source) == [
        {
            "source": "./live.js",
            "names": ["Value"],
            "line": 3,
            "type_only": True,
        }
    ]


def test_jsdoc_does_not_recover_tags_hidden_by_an_unclosed_template(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(
        source,
        "/** @type {`plain\n * @type {import('./dead.js').Value}\n */\n",
    )

    assert _raw_imports(source) == []


def test_jsdoc_recovers_a_tag_after_an_unclosed_template_interpolation(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(
        source,
        "/** @type {`${string\n * @type {import('./live.js').Value}\n */\n",
    )

    assert _raw_imports(source) == [
        {
            "source": "./live.js",
            "names": ["Value"],
            "line": 2,
            "type_only": True,
        }
    ]


def test_jsdoc_empty_named_import_is_valid_but_imports_no_names(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    _write(source, "/** @import {} from './types.js' */\n")

    assert _raw_imports(source) == [
        {
            "source": "./types.js",
            "names": [],
            "line": 1,
            "type_only": True,
        }
    ]


def test_jsdoc_many_closed_links_and_properties_stay_bounded(tmp_path):
    source = tmp_path / "src" / "main.js"
    source.parent.mkdir(parents=True)
    links = "\n".join(" * {@link Value}" for _ in range(5000))
    properties = "\n".join(
        f" * @property {{string}} value{index}" for index in range(5000)
    )
    _write(
        source,
        f"/**\n{links}\n * @typedef {{Object}} Options\n{properties}\n"
        " * @type {import('./types.js').Value}\n */\n",
    )

    assert _raw_imports(source)[-1]["source"] == "./types.js"


@pytest.mark.parametrize(
    ("import_line", "call", "expected"),
    [
        (
            "import { build } from 'esbuild';",
            "await build({ entryPoints: { worker: 'src/worker.js' } });",
            {"worker.js"},
        ),
        (
            "import { build as bundle } from 'esbuild';",
            "bundle({ entryPoints: ['src/worker.js'] });",
            {"worker.js"},
        ),
        (
            "import * as esbuild from 'esbuild';",
            "esbuild.buildSync({ entryPoints: ['src/worker.js'] });",
            {"worker.js"},
        ),
        (
            "import type { build } from 'esbuild';",
            "build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
        (
            "import { type build } from 'esbuild';",
            "build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
        (
            "import  type { build } from 'esbuild';",
            "build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
        (
            "import /* bundler */ type { build } from 'esbuild';",
            "build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
        (
            "import {\n  type\n  build,\n} from 'esbuild';",
            "build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
        (
            "import esbuild from 'esbuild';",
            "esbuild.build({ entryPoints: ['src/worker.js'] });",
            {"worker.js"},
        ),
        (
            "const esbuild = require('esbuild');",
            "esbuild.build({ entryPoints: ['src/dead.js'] });",
            set(),
        ),
    ],
)
def test_esbuild_only_uses_immutable_runtime_imports(
    tmp_path, import_line, call, expected
):
    assert (
        _esbuild_entries(
            tmp_path,
            f"{import_line}\n{call}\n",
            "worker.js",
            "dead.js",
        )
        == expected
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (
            (
                "import { dirname, join } from 'node:path';\n"
                "import { fileURLToPath } from 'node:url';\n"
                "import { build } from 'esbuild';\n"
                "const here = dirname(fileURLToPath(import.meta.url));\n"
                "const shared = { bundle: true };\n"
                "build({ ...shared, "
                "entryPoints: [join(here, 'src', 'worker.js')] });\n"
            ),
            {"worker.js"},
        ),
        (
            (
                "import path from 'node:path';\n"
                "import { fileURLToPath } from 'node:url';\n"
                "import { context } from 'esbuild';\n"
                "const filename = fileURLToPath(import.meta.url);\n"
                "const dirname = path.dirname(filename);\n"
                "context({ entryPoints: "
                "[path.resolve(dirname, 'src', 'worker.js')] });\n"
            ),
            {"worker.js"},
        ),
        (
            (
                "import path from 'node:path';\n"
                "import { build } from 'esbuild';\n"
                "const shared = { bundle: true };\n"
                "build({ ...shared, "
                "entryPoints: [path.join('src', 'worker.js')] });\n"
            ),
            {"worker.js"},
        ),
        (
            (
                "import { build } from 'esbuild';\n"
                "const sourceDir = 'src';\n"
                "build({ entryPoints: [`${sourceDir}/worker.js`] });\n"
            ),
            {"worker.js"},
        ),
        (
            (
                "import { dirname, join } from 'node:path';\n"
                "import { fileURLToPath } from 'node:url';\n"
                "import { build } from 'esbuild';\n"
                "const here = dirname(fileURLToPath(import.meta.url));\n"
                "build({ entryPoints: [join(here, '/src/worker.js')] });\n"
            ),
            {"worker.js"},
        ),
        (
            (
                "import * as esbuild from 'esbuild';\n"
                "const bundles = ['worker', 'admin'];\n"
                "esbuild.context({ entryPoints: "
                "bundles.map((name) => `src/${name}.js`) });\n"
            ),
            {"worker.js", "admin.js"},
        ),
        (
            (
                "import { dirname, resolve } from 'node:path';\n"
                "import { fileURLToPath } from 'node:url';\n"
                "import { build } from 'esbuild';\n"
                "const root = dirname(fileURLToPath(import.meta.url));\n"
                "build({ entryPoints: { "
                "worker: resolve(root, 'src/worker.js'), "
                "admin: resolve(root, 'src/admin.js') } });\n"
            ),
            {"worker.js", "admin.js"},
        ),
    ],
)
def test_esbuild_folds_static_computed_entries(tmp_path, code, expected):
    assert _esbuild_entries(tmp_path, code, "worker.js", "admin.js") == expected


@pytest.mark.parametrize(
    "setup",
    [
        "let sourceDir = 'src';\n",
        "const sourceDir = runtimeDir();\n",
        "const sourceDir = `${sourceDir}`;\n",
    ],
)
def test_esbuild_rejects_dynamic_template_bindings(tmp_path, setup):
    code = (
        "import { build } from 'esbuild';\n"
        f"{setup}"
        "build({ entryPoints: [`${sourceDir}/dead.js`] });\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


def test_esbuild_rejects_unproven_path_helpers(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "const root = 'src';\n"
        "const join = (...parts) => parts.join('/');\n"
        "build({ entryPoints: [join(root, 'dead.js')] });\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


@pytest.mark.parametrize(
    "path_import",
    [
        "import type { join } from 'node:path';",
        "import { type join } from 'node:path';",
        "import  type { join } from 'node:path';",
        "import /* paths */ type { join } from 'node:path';",
        "import {\n  type\n  join,\n} from 'node:path';",
    ],
)
def test_esbuild_rejects_type_only_path_helpers(tmp_path, path_import):
    code = (
        f"{path_import}\n"
        "import { build } from 'esbuild';\n"
        "build({ entryPoints: [join('src', 'dead.js')] });\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


@pytest.mark.parametrize(
    ("path_module", "expected"),
    [
        (posixpath, "/server/share/project/src/worker.js"),
        (ntpath, r"\\server\share\project\src\worker.js"),
    ],
    ids=["posix", "windows"],
)
def test_esbuild_join_squashes_a_doubled_slash_only_on_posix(
    monkeypatch, path_module, expected
):
    """A doubled leading slash roots a UNC share on Windows, nothing on POSIX."""
    # Change only this module's path operations, not the host OS.
    monkeypatch.setattr(
        esbuild_static, "os", SimpleNamespace(path=path_module, sep=path_module.sep)
    )

    folded = esbuild_static.path_call(
        None, "path.join", ["//server/share/project", "src", "worker.js"]
    )

    assert folded == expected


def test_esbuild_join_keeps_the_root_after_an_empty_segment(tmp_path):
    """`join` drops empty segments, so the next one still sets the root."""
    absolute = (tmp_path / "src" / "worker.js").resolve()
    code = (
        "import { join } from 'node:path';\n"
        "import { build } from 'esbuild';\n"
        "const prefix = '';\n"
        f"build({{ entryPoints: [join(prefix, '{absolute}')] }});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


def test_esbuild_folds_a_map_callback_without_parentheses(tmp_path):
    """A single arrow parameter binds to `parameter`, not `parameters`."""
    code = (
        "import { build } from 'esbuild';\n"
        "const bundles = ['worker', 'admin'];\n"
        "build({ entryPoints: bundles.map(name => `src/${name}.js`) });\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js", "admin.js") == {
        "worker.js",
        "admin.js",
    }


def test_esbuild_folds_exported_const_bindings(tmp_path):
    code = (
        "import { join } from 'node:path';\n"
        "import { build } from 'esbuild';\n"
        "export const here = 'src';\n"
        "build({ entryPoints: [join(here, 'worker.js')] });\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


def test_esbuild_map_parameter_does_not_leak_into_module_bindings(tmp_path):
    """`suffix` is evaluated in module scope, where `name` is still 'worker'."""
    code = (
        "import { build } from 'esbuild';\n"
        "const name = 'worker';\n"
        "const suffix = `src/${name}.js`;\n"
        "const bundles = ['admin'];\n"
        "build({ entryPoints: bundles.map((name) => suffix) });\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js", "admin.js") == {"worker.js"}


def test_esbuild_folds_literal_arrays_at_the_collection_limit(tmp_path):
    """Keep main's collection bound without dropping entries at that boundary."""
    literals = ", ".join(
        f"'src/filler{index}.js'" for index in range(esbuild_static._MAX_ITEMS - 1)
    )
    code = (
        "import { build } from 'esbuild';\n"
        f"build({{ entryPoints: [{literals}, 'src/worker.js'] }});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


@pytest.mark.parametrize(
    "link",
    ["const a{index} = a{previous};\n", "const a{index} = `${{a{previous}}}`;\n"],
    ids=["alias", "template"],
)
def test_esbuild_deeply_chained_bindings_abstain_without_recursing(tmp_path, link):
    """Depth, not step count, is what overflows the interpreter stack."""
    depth = 600
    chain = "".join(
        link.format(index=index, previous=index - 1) for index in range(1, depth)
    )
    code = (
        "import { build } from 'esbuild';\n"
        "const a0 = 'src/worker.js';\n"
        f"{chain}"
        f"build({{ entryPoints: [a{depth - 1}] }});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_deeply_chained_members_abstain_without_recursing(tmp_path):
    """Chain length is bounded by the config, not by the fold's depth budget."""
    code = (
        "import { build } from 'esbuild';\n"
        f"build({{ entryPoints: [a{'.b' * 1200}('src/worker.js')] }});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_deeply_chained_spreads_abstain_without_recursing(tmp_path):
    depth = 600
    chain = "".join(
        f"const o{index} = {{ ...o{index - 1} }};\n" for index in range(1, depth)
    )
    code = (
        "import { build } from 'esbuild';\n"
        "const o0 = { entryPoints: ['src/worker.js'] };\n"
        f"{chain}"
        f"build(o{depth - 1});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


@pytest.mark.parametrize(
    "mutation",
    [
        "options.entryPoints = ['src/new.js'];\nbuild(options);\n",
        "options['entryPoints'] = ['src/new.js'];\nbuild(options);\n",
        "build({ ...options });\n",
    ],
)
def test_esbuild_abstains_when_a_const_container_is_mutated(tmp_path, mutation):
    """`const` blocks rebinding, not mutation, so the initializer is not the value."""
    code = (
        "import { build } from 'esbuild';\n"
        "const options = { entryPoints: ['src/old.js'] };\n"
        "options.entryPoints = ['src/new.js'];\n"
        f"{mutation}"
    )

    assert _esbuild_entries(tmp_path, code, "old.js", "new.js") == set()


@pytest.mark.parametrize(
    "mutation",
    [
        "entries.push('src/new.js');\n",
        "entries.pop();\n",
        "entries.splice(0, 1);\n",
        "entries.reverse();\n",
        "entries[0] = 'src/new.js';\n",
    ],
)
def test_esbuild_abstains_when_a_const_entry_array_is_mutated(tmp_path, mutation):
    code = (
        "import { build } from 'esbuild';\n"
        "const entries = ['src/old.js'];\n"
        f"{mutation}"
        "build({ entryPoints: entries });\n"
    )

    assert _esbuild_entries(tmp_path, code, "old.js", "new.js") == set()


def test_esbuild_still_folds_non_mutating_methods_on_const_bindings(tmp_path):
    """`.map()` reads its receiver; only mutating methods disqualify a binding."""
    code = (
        "import { build } from 'esbuild';\n"
        "const bundles = ['worker', 'admin'];\n"
        "build({ entryPoints: bundles.map((name) => `src/${name}.js`) });\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js", "admin.js") == {
        "worker.js",
        "admin.js",
    }


@pytest.mark.parametrize("method", ["catch", "finally", "then"])
def test_esbuild_top_level_promise_chains_still_execute_the_build(tmp_path, method):
    code = (
        "import { build } from 'esbuild';\n"
        f"build({{ entryPoints: ['src/worker.js'] }}).{method}(() => {{}});\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


@pytest.mark.parametrize(
    "call",
    [
        "const result = await build({ entryPoints: ['src/worker.js'] });",
        "let result = await build({ entryPoints: ['src/worker.js'] });",
        "var result = build({ entryPoints: ['src/worker.js'] });",
        "export const result = build({ entryPoints: ['src/worker.js'] });",
        "export let result = build({ entryPoints: ['src/worker.js'] });",
        "const result = build({ entryPoints: ['src/worker.js'] }).catch(() => {});",
        "void build({ entryPoints: ['src/worker.js'] });",
        "let ctx = await context({ entryPoints: ['src/worker.js'] });",
    ],
)
def test_esbuild_top_level_initializers_execute_the_build(tmp_path, call):
    code = f"import {{ build, context }} from 'esbuild';\n{call}\n"

    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


@pytest.mark.parametrize(
    "call",
    [
        "function run() { build({ entryPoints: ['src/worker.js'] }); } run();",
        "esbuild['build']({ entryPoints: ['src/worker.js'] });",
    ],
)
def test_esbuild_discovers_invoked_helpers_and_static_bracket_calls(tmp_path, call):
    code = (
        "import { build } from 'esbuild';\n"
        "import * as esbuild from 'esbuild';\n"
        f"{call}\n"
    )

    assert _esbuild_entries(tmp_path, code, "worker.js", "dead.js") == {"worker.js"}


@pytest.mark.parametrize(
    "call",
    [
        "function run() { build({ entryPoints: ['src/dead.js'] }); }",
        "if (false) build({ entryPoints: ['src/dead.js'] });",
        "build({ get entryPoints() { return ['src/dead.js']; } });",
        "const method = runtimeMethod(); esbuild[method]({ entryPoints: ['src/dead.js'] });",
    ],
)
def test_esbuild_abstains_when_execution_or_options_are_not_static(tmp_path, call):
    code = (
        "import { build } from 'esbuild';\n"
        "import * as esbuild from 'esbuild';\n"
        "const entries = ['src/dead.js'];\n"
        "const entryPoints = entries;\n"
        "const options = { entryPoints };\n"
        f"{call}\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


@pytest.mark.parametrize(
    "call",
    [
        "build(options);",
        "build({ ...options });",
        "build({ entryPoints });",
        "build({ entryPoints: [...entries] });",
    ],
)
def test_esbuild_resolves_unmodified_constant_options(tmp_path, call):
    code = (
        "import { build } from 'esbuild';\n"
        "const entries = ['src/worker.js'];\n"
        "const entryPoints = entries;\n"
        "const options = { entryPoints };\n"
        f"{call}\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js", "dead.js") == {"worker.js"}


@pytest.mark.parametrize(
    ("setup", "options", "expected"),
    [
        (
            "import { dirname, join } from 'node:path';\n"
            "import { fileURLToPath } from 'node:url';\n"
            "const here = dirname(fileURLToPath(import.meta.url));\n"
            "const shared = { bundle: true, plugins: [makePlugin()] };\n",
            "{ ...shared, entryPoints: [join(here, 'src', 'worker.js')] }",
            {"worker.js"},
        ),
        (
            "import path from 'node:path';\n"
            "import { fileURLToPath } from 'node:url';\n"
            "const __filename = fileURLToPath(import.meta.url);\n"
            "const __dirname = path.dirname(__filename);\n",
            "{ entryPoints: [path.resolve(__dirname, 'src', 'worker.js')] }",
            {"worker.js"},
        ),
        (
            "import path from 'path';\nconst base = { bundle: true };\n",
            "{ ...base, entryPoints: [path.join('src', 'worker.js')] }",
            {"worker.js"},
        ),
        (
            "const root = 'src';\n",
            "{ entryPoints: [`${root}/worker.js`] }",
            {"worker.js"},
        ),
        (
            "const names = ['worker', 'popup'];\n",
            "{ entryPoints: names.map((name) => `src/${name}.js`) }",
            {"worker.js", "popup.js"},
        ),
        (
            "import { dirname, resolve } from 'path';\n"
            "import { fileURLToPath } from 'url';\n"
            "const root = dirname(fileURLToPath(import.meta.url));\n",
            "{ entryPoints: { worker: resolve(root, 'src/worker.js'), "
            "popup: resolve(root, 'src/popup.js') } }",
            {"worker.js", "popup.js"},
        ),
        (
            "import * as p from 'node:path';\n"
            "import * as u from 'node:url';\n"
            "const root = p.dirname(u.fileURLToPath(import.meta.url));\n",
            "{ absWorkingDir: root, entryPoints: [{ in: p.join('src', 'worker.js'), out: 'worker' }] }",
            {"worker.js"},
        ),
        (
            "import { join as pathJoin } from 'node:path';\n",
            "{ entryPoints: ['worker'].map(n => pathJoin('src', `${n}.js`)) }",
            {"worker.js"},
        ),
    ],
)
def test_esbuild_issue_852_static_expressions(tmp_path, setup, options, expected):
    code = f"import {{ build }} from 'esbuild';\n{setup}\nawait build({options});\n"
    assert (
        _esbuild_entries(tmp_path, code, "worker.js", "popup.js", "dead.js") == expected
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "entries.push('src/popup.js');",
        "entries[0] = 'src/popup.js';",
        "delete entries[0];",
        "entries.length--;",
        "const alias = entries; alias.pop();",
        "const container = { entries }; container.entries.pop();",
        "unknown(entries);",
        "new Unknown(entries);",
        "let alias = entries;",
        "globalThis.options = entries;",
        "function expose() { return entries; } expose().pop();",
    ],
)
def test_esbuild_does_not_assume_const_arrays_are_immutable(tmp_path, mutation):
    code = (
        "import { build } from 'esbuild';\n"
        "const entries = ['src/worker.js'];\n"
        f"{mutation}\n"
        "build({ entryPoints: entries });\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js", "popup.js") == set()


@pytest.mark.parametrize(
    ("setup", "options"),
    [
        ("let source = 'src';", "{ entryPoints: [`${source}/worker.js`] }"),
        (
            "const source = process.env.SOURCE;",
            "{ entryPoints: [`${source}/worker.js`] }",
        ),
        ("const source = ['src/worker.js'];", "{ ...unknown, entryPoints: source }"),
        ("const source = ['src/worker.js'];", "{ entryPoints: source, ...unknown }"),
        ("const source = ['src/worker.js'];", "{ [key]: true, entryPoints: source }"),
        ("const source = readdirSync('src');", "{ entryPoints: source }"),
        (
            "const source = later; const later = ['src/worker.js'];",
            "{ entryPoints: source }",
        ),
        ("const source = source;", "{ entryPoints: source }"),
        (
            "const join = (...args) => 'src/worker.js';",
            "{ entryPoints: [join('src', 'worker.js')] }",
        ),
        (
            "import { join } from 'other-package';",
            "{ entryPoints: [join('src', 'worker.js')] }",
        ),
        (
            "import type { join } from 'node:path';",
            "{ entryPoints: [join('src', 'worker.js')] }",
        ),
        (
            "import { type join } from 'node:path';",
            "{ entryPoints: [join('src', 'worker.js')] }",
        ),
        (
            "import path from 'node:path'; path.join = unknown;",
            "{ entryPoints: [path.join('src', 'worker.js')] }",
        ),
        (
            "import path from 'node:path';",
            "{ entryPoints: ['worker'].map(path => path.join('src', 'worker.js')) }",
        ),
        (
            "const source = ['worker'];",
            "{ entryPoints: source.map(async n => `src/${n}.js`) }",
        ),
        (
            "const source = ['worker'];",
            "{ entryPoints: source.map(async(n) => `src/${n}.js`) }",
        ),
        (
            "Array.prototype.map = unknown;",
            "{ entryPoints: ['worker'].map(n => `src/${n}.js`) }",
        ),
        (
            "const source = ['worker'];",
            "{ entryPoints: source.map(n => { return `src/${n}.js`; }) }",
        ),
        (
            "const source = ['worker'];",
            "{ entryPoints: source.map((n, i) => `src/${n}.js`) }",
        ),
        ("", "{ entryPoints: [unknown, 'src/worker.js'] }"),
        ("", r"{ entryPoints: ['src/\u0077orker.js'] }"),
    ],
)
def test_esbuild_abstains_on_unproven_static_expressions(tmp_path, setup, options):
    code = f"import {{ build }} from 'esbuild';\n{setup}\nbuild({options});\n"
    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_object_spreads_follow_javascript_overwrite_order(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "const first = { entryPoints: ['src/dead.js'] };\n"
        "const last = { entryPoints: ['src/worker.js'] };\n"
        "build({ ...first, entryPoints: ['src/dead.js'], ...last });\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js", "dead.js") == {"worker.js"}


def test_esbuild_path_join_does_not_reset_on_later_absolute_segment(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "import { join } from 'node:path';\n"
        "build({ entryPoints: [join('src', '/worker.js')] });\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js") == {"worker.js"}


def test_esbuild_constant_is_not_available_before_declaration(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "build({ entryPoints });\n"
        "const entryPoints = ['src/worker.js'];\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_constant_folding_is_bounded(tmp_path):
    aliases = "\n".join(f"const a{i} = a{i - 1};" for i in range(1, 200))
    entries = ",".join("'src/worker.js'" for _ in range(1025))
    code = (
        "import { build } from 'esbuild';\n"
        "const a0 = ['src/worker.js'];\n"
        f"{aliases}\n"
        f"build({{ entryPoints: a199 }});\nbuild({{ entryPoints: [{entries}] }});\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_abstains_when_working_directory_changes(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "import { resolve } from 'node:path';\n"
        "process.chdir('elsewhere');\n"
        "build({ entryPoints: [resolve('src', 'worker.js')] });\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_does_not_trust_a_replaced_namespace_method(tmp_path):
    code = (
        "import * as esbuild from 'esbuild';\n"
        "esbuild.build = unknown;\n"
        "esbuild.build({ entryPoints: ['src/worker.js'] });\n"
    )
    assert _esbuild_entries(tmp_path, code, "worker.js") == set()


def test_esbuild_computed_roots_keep_imports_live_without_hiding_dead_files(tmp_path):
    from skylos.analyzer import analyze

    _write(
        tmp_path / "package.json",
        json.dumps({"type": "module", "scripts": {"build": "node scripts/build.mjs"}}),
    )
    _write(
        tmp_path / "scripts" / "build.mjs",
        "import { dirname, resolve } from 'node:path';\n"
        "import { fileURLToPath } from 'node:url';\n"
        "import { build } from 'esbuild';\n"
        "const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');\n"
        "const names = ['worker', 'popup'];\n"
        "const shared = { bundle: true };\n"
        "build({ ...shared, entryPoints: names.map(n => resolve(root, `src/${n}.js`)) });\n",
    )
    _write(tmp_path / "src" / "worker.js", "import './helper.js';\n")
    _write(tmp_path / "src" / "popup.js", "console.log('popup');\n")
    _write(tmp_path / "src" / "helper.js", "console.log('helper');\n")
    _write(tmp_path / "src" / "dead.js", "console.log('unused');\n")

    result = json.loads(analyze(str(tmp_path), conf=0))

    assert result["analysis_errors"] == []
    assert {
        (Path(finding["file"]).name, finding["rule_id"])
        for finding in result["unused_files"]
    } == {("dead.js", "SKY-E003")}


def test_esbuild_static_advanced_entries_and_working_directory(tmp_path):
    worker = tmp_path / "web" / "src" / "worker.js"
    _write(worker, "export {};\n")
    build_file = tmp_path / "build.mjs"
    _write(
        build_file,
        "import { context } from 'esbuild';\n"
        "context({ absWorkingDir: 'web', "
        "entryPoints: [{ in: 'src/worker.js', out: 'worker' }] });\n",
    )

    assert _discover_esbuild_config_entries(
        str(build_file), {str(worker.resolve())}, str(tmp_path)
    ) == {str(worker.resolve())}


@pytest.mark.parametrize(
    "entry_points",
    [
        "'src/dead.js'",
        "[{ in: 'src/dead.js' }]",
        "[{ in: 'src/dead.js', out: 'dead', bogus: true }]",
        "[, 'src/dead.js']",
    ],
)
def test_esbuild_rejects_invalid_entry_point_shapes(tmp_path, entry_points):
    code = (
        "import { build } from 'esbuild';\n"
        f"build({{ entryPoints: {entry_points} }});\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


def test_esbuild_abstains_when_the_build_module_has_syntax_errors(tmp_path):
    code = (
        "import { build } from 'esbuild';\n"
        "build({ entryPoints: ['src/dead.js'] });\n"
        "const = ;\n"
    )

    assert _esbuild_entries(tmp_path, code, "dead.js") == set()


def test_esbuild_js_config_requires_an_esm_package(tmp_path):
    dead = _write_sources(tmp_path, "dead.js")["dead.js"]
    build_file = tmp_path / "build.js"
    _write(
        build_file,
        "import { build } from 'esbuild';\nbuild({ entryPoints: ['src/dead.js'] });\n",
    )
    files = {str(dead.resolve())}

    assert (
        _discover_esbuild_config_entries(str(build_file), files, str(tmp_path)) == set()
    )

    _write(tmp_path / "package.json", json.dumps({"type": "module"}))
    assert _discover_esbuild_config_entries(str(build_file), files, str(tmp_path)) == {
        str(dead.resolve())
    }


def test_esbuild_static_globs_use_esbuild_wildcards(tmp_path):
    sources = _write_sources(tmp_path, "one.js", "nested/two.js")
    build_file = tmp_path / "build.mjs"
    _write(
        build_file,
        "import { build } from 'esbuild';\nbuild({ entryPoints: ['src/**/*.js'] });\n",
    )

    assert _discover_esbuild_config_entries(
        str(build_file),
        {str(path.resolve()) for path in sources.values()},
        str(tmp_path),
    ) == {str(path.resolve()) for path in sources.values()}
    assert (
        _esbuild_glob_matches("*" + "a" * 200_000 + "b", "a" * 200_000 + "c") is False
    )


def test_esbuild_many_globs_reuse_the_file_inventory(tmp_path):
    count = 500
    files = {
        str((tmp_path / "src" / f"entry-{index}.js").resolve())
        for index in range(count)
    }
    patterns = ", ".join(f"'src/*-{index}.js'" for index in range(count))
    build_file = tmp_path / "build.mjs"
    _write(
        build_file,
        "import { build } from 'esbuild';\n"
        f"build({{ entryPoints: [{patterns}] }});\n",
    )

    started = time.perf_counter()
    result = _discover_esbuild_config_entries(str(build_file), files, str(tmp_path))

    assert result == files
    assert time.perf_counter() - started < 5


def test_esbuild_glob_budget_conservatively_keeps_files_in_working_dir(tmp_path):
    inside = {
        str((tmp_path / "web" / "entry.js").resolve()),
        str((tmp_path / "web" / "nested" / "worker.js").resolve()),
    }
    outside = str((tmp_path / "server" / "unused.js").resolve())
    patterns = ", ".join(f"'entry-{index}*.js'" for index in range(513))
    build_file = tmp_path / "build.mjs"
    _write(
        build_file,
        "import { build } from 'esbuild';\n"
        "build({ absWorkingDir: 'web', "
        f"entryPoints: [{patterns}] }});\n",
    )

    result = _discover_esbuild_config_entries(
        str(build_file), inside | {outside}, str(tmp_path)
    )

    assert result == inside


def test_existing_vite_and_vitest_glob_syntax_is_preserved(tmp_path):
    sources = _write_sources(
        tmp_path,
        "page1.js",
        "a.test.ts",
        "b.test.ts",
    )
    files = {str(path.resolve()) for path in sources.values()}
    vite_config = tmp_path / "vite.config.ts"
    _write(
        vite_config,
        "export default { optimizeDeps: { entries: ['src/page?.js'] } };\n",
    )
    vitest_config = tmp_path / "vitest.config.ts"
    _write(
        vitest_config,
        "export default { test: { include: ['src/[ab].test.ts'] } };\n",
    )

    assert _discover_vite_config_entries(str(vite_config), files, str(tmp_path)) == {
        str(sources["page1.js"].resolve())
    }
    assert _discover_vitest_config_entries(
        str(vitest_config), files, str(tmp_path)
    ) == {
        str(sources["a.test.ts"].resolve()),
        str(sources["b.test.ts"].resolve()),
    }


@pytest.mark.parametrize(
    ("command", "is_executable"),
    [
        ("node build.mjs", True),
        ("cross-env NODE_ENV=production node build.mjs", True),
        ("bun run build.mjs", True),
        ("bun --watch run build.mjs", True),
        ("pnpm tsx build.mjs", True),
        ("yarn tsx build.mjs", True),
        ("bunx tsx build.mjs", True),
        ("pnpx tsx build.mjs", True),
        ("bun -e build.mjs", False),
        ("bun --eval build.mjs", False),
        ("bun -p build.mjs", False),
        ("bun --print build.mjs", False),
        ("node --check build.mjs", False),
        ("node --help build.mjs", False),
        ("node --version build.mjs", False),
        ("node --v8-options build.mjs", False),
        ("node --definitely-invalid build.mjs", False),
        ("bun --help build.mjs", False),
        ("deno --help run build.mjs", False),
        ("deno run --definitely-invalid build.mjs", False),
        ("tsx --help build.mjs", False),
        ("ts-node --showConfig build.mjs", False),
        ("cross-env --definitely-invalid node build.mjs", False),
        ("cd web && node build.mjs", False),
        ("false && node build.mjs", False),
        ("true || node build.mjs", False),
        ("./node build.mjs", False),
        ("tools/node build.mjs", False),
        ("./npx node build.mjs", False),
        ("./cross-env node build.mjs", False),
        ("echo build.mjs", False),
    ],
)
def test_package_scripts_distinguish_executed_build_files(
    tmp_path, command, is_executable
):
    build_file = tmp_path / "build.mjs"
    _write(build_file, "export {};\n")
    _write(tmp_path / "package.json", json.dumps({"scripts": {"build": command}}))

    direct, executable, _ = _discover_script_entry_candidates(str(tmp_path))

    assert str(build_file.resolve()) in direct
    assert (str(build_file.resolve()) in executable) is is_executable


@pytest.mark.parametrize("suffix", ["?not-a-real-path", "#not-a-real-path"])
def test_package_script_paths_do_not_strip_query_or_fragment(suffix, tmp_path):
    build_file = tmp_path / "build.mjs"
    _write(build_file, "export {};\n")
    _write(
        tmp_path / "package.json",
        json.dumps({"scripts": {"build": f"node build.mjs{suffix}"}}),
    )

    direct, executable, _ = _discover_script_entry_candidates(str(tmp_path))

    assert direct == set()
    assert executable == set()


@pytest.mark.parametrize("command", ["pnpm vite", "yarn vite"])
def test_package_managers_preserve_custom_runner_configs(command, tmp_path):
    config = tmp_path / "custom.config.ts"
    _write(config, "export default {};\n")
    _write(
        tmp_path / "package.json",
        json.dumps({"scripts": {"test": f"{command} --config custom.config.ts"}}),
    )

    _, _, configs = _discover_script_entry_candidates(str(tmp_path))

    assert configs == {str(config.resolve()): ("vite", str(tmp_path))}


@pytest.mark.parametrize(
    "plugin_call",
    [
        "laravel({ input: ['resources/css/app.css', 'resources/js/app.js'] })",
        "laravel(['resources/js/app.js'])",
        "laravel('resources/js/app.js')",
    ],
)
def test_laravel_vite_plugin_inputs_are_vite_entries(tmp_path, plugin_call):
    app = tmp_path / "resources" / "js" / "app.js"
    other = tmp_path / "resources" / "js" / "other.js"
    _write(app, "import './bootstrap';\n")
    _write(other, "export {};\n")
    vite_config = tmp_path / "vite.config.js"
    _write(
        vite_config,
        "import { defineConfig } from 'vite';\n"
        "import laravel from 'laravel-vite-plugin';\n"
        f"export default defineConfig({{ plugins: [{plugin_call}] }});\n",
    )
    files = {str(app.resolve()), str(other.resolve())}

    assert _discover_vite_config_entries(str(vite_config), files, str(tmp_path)) == {
        str(app.resolve())
    }


def test_laravel_named_call_without_plugin_import_is_not_an_entry(tmp_path):
    app = tmp_path / "resources" / "js" / "app.js"
    _write(app, "export {};\n")
    vite_config = tmp_path / "vite.config.js"
    _write(
        vite_config,
        "import laravel from './local-plugin.js';\n"
        "export default { plugins: [laravel({ input: ['resources/js/app.js'] })] };\n",
    )

    assert (
        _discover_vite_config_entries(
            str(vite_config), {str(app.resolve())}, str(tmp_path)
        )
        == set()
    )


def test_nextjs_first_run_reports_only_real_dead_code(tmp_path):
    """vercel/commerce shape: every metadata route was reported dead."""
    from skylos.analyzer import analyze

    _write(
        tmp_path / "package.json",
        json.dumps({"private": True, "dependencies": {"next": "15.0.0"}}),
    )
    _write(
        tmp_path / "next.config.ts",
        "const nextConfig = { images: { formats: ['image/avif'] } };\n"
        "export default nextConfig;\n",
    )
    _write(
        tmp_path / "postcss.config.mjs",
        "const config = { plugins: { '@tailwindcss/postcss': {} } };\n"
        "export default config;\n",
    )
    _write(
        tmp_path / "app" / "robots.ts",
        "export default function robots() { return { rules: [] }; }\n",
    )
    _write(
        tmp_path / "app" / "sitemap.ts",
        "export const dynamic = 'force-dynamic';\n"
        "export default async function sitemap() { return []; }\n",
    )
    _write(
        tmp_path / "app" / "opengraph-image.tsx",
        "import OpengraphImage from '../components/opengraph-image';\n"
        "export const runtime = 'edge';\n"
        "export default async function Image() { return await OpengraphImage(); }\n",
    )
    _write(
        tmp_path / "components" / "opengraph-image.tsx",
        "export default async function OpengraphImage() { return null; }\n",
    )
    _write(
        tmp_path / "app" / "page.tsx",
        "async function getData() { return 1; }\n"
        "function deadChainTop() { return deadChainLeaf(); }\n"
        "function deadChainLeaf() { return 2; }\n"
        "export function unusedPageHelper() { return 1; }\n"
        "export default async function HomePage() { return await getData(); }\n",
    )
    _write(
        tmp_path / "components" / "orphan.tsx",
        "export function Orphan() { return null; }\n",
    )

    result = json.loads(analyze(str(tmp_path), conf=0))

    assert result["analysis_errors"] == []
    dead_symbols = {
        (Path(finding["file"]).name, finding["name"])
        for key in ("unused_functions", "unused_variables", "unused_classes")
        for finding in result[key]
    }
    # orphan.tsx is an unused file: Orphan is folded into that finding.
    dead_symbols.update(
        (Path(finding["file"]).name, folded["name"])
        for finding in result["unused_files"]
        for folded in finding.get("folded_findings", ())
    )
    # getData is called only by the page's default export, which Next.js
    # calls; the unused chain in the same file is still reported.
    assert dead_symbols == {
        ("page.tsx", "unusedPageHelper"),
        ("page.tsx", "deadChainTop"),
        ("page.tsx", "deadChainLeaf"),
        ("orphan.tsx", "Orphan"),
    }
    assert {Path(finding["file"]).name for finding in result["unused_files"]} == {
        "orphan.tsx"
    }


def _dead_function_names(tmp_path) -> set[tuple[str, str]]:
    from skylos.analyzer import analyze

    result = json.loads(analyze(str(tmp_path), conf=0))
    assert result["analysis_errors"] == []
    dead = {
        (
            Path(finding["file"]).relative_to(tmp_path.resolve()).as_posix(),
            finding["name"],
        )
        for finding in result["unused_functions"]
    }
    # Functions of an unused file are folded into its SKY-E003 finding.
    dead.update(
        (
            Path(finding["file"]).relative_to(tmp_path.resolve()).as_posix(),
            folded["name"],
        )
        for finding in result["unused_files"]
        for folded in finding.get("folded_findings", ())
        if folded["rule_id"] == "unused_functions"
    )
    return dead


def test_name_only_framework_marks_do_not_keep_helpers_live_in_nextjs(tmp_path):
    """Only files Next.js routes keep their callees alive (review l7-A)."""
    _write(
        tmp_path / "package.json",
        json.dumps({"dependencies": {"next": "15.0.0", "react": "19.0.0"}}),
    )
    _write(
        tmp_path / "app" / "page.tsx",
        "export default function Page() { return pageHelper(); }\n"
        "function pageHelper() { return 'home'; }\n",
    )
    _write(
        tmp_path / "src" / "middleware.ts",
        "export function middleware() { return mwHelper(); }\n"
        "function mwHelper() { return null; }\n",
    )
    # A private `_folder` is not routed; components/page.tsx is not a route.
    _write(
        tmp_path / "app" / "_lib" / "page.tsx",
        "function privateHelper() { return 5; }\n"
        "export default function PrivateNotARoute() { return privateHelper(); }\n",
    )
    _write(
        tmp_path / "components" / "page.tsx",
        "function componentPageHelper() { return 6; }\n"
        "export default function ComponentNamedPage() { return componentPageHelper(); }\n",
    )
    _write(
        tmp_path / "hooks" / "useThing.ts",
        "import { useState } from 'react';\n"
        "export function useThing() { useState(0); return thingHelper(); }\n"
        "function thingHelper() { return 8; }\n",
    )

    dead = _dead_function_names(tmp_path)

    assert {
        ("app/_lib/page.tsx", "privateHelper"),
        ("components/page.tsx", "componentPageHelper"),
        ("hooks/useThing.ts", "thingHelper"),
    } <= dead
    assert dead.isdisjoint(
        {("app/page.tsx", "pageHelper"), ("src/middleware.ts", "mwHelper")}
    )


def test_name_only_framework_marks_do_not_keep_helpers_live_outside_nextjs(tmp_path):
    _write(
        tmp_path / "package.json",
        json.dumps({"main": "src/main.tsx", "dependencies": {"react": "18.2.0"}}),
    )
    _write(
        tmp_path / "src" / "main.tsx",
        "import App from './App';\nconsole.log(App);\n",
    )
    _write(
        tmp_path / "src" / "App.tsx",
        "import React from 'react';\n"
        "export default function App() { return appTitle(); }\n"
        "function appTitle() { return 'app'; }\n",
    )
    _write(
        tmp_path / "src" / "hooks" / "useOrphan.ts",
        "import { useState } from 'react';\n"
        "export function useOrphan() { useState(0); return computeOrphan(); }\n"
        "function computeOrphan() { return 1; }\n",
    )
    _write(
        tmp_path / "src" / "components" / "error.tsx",
        "import React from 'react';\n"
        "function errorText() { return 'err'; }\n"
        "export default function ErrorBox() { return errorText(); }\n",
    )
    _write(
        tmp_path / "src" / "pages" / "Unrouted.tsx",
        "function buildUnrouted() { return 'u'; }\n"
        "export default function Unrouted() { return buildUnrouted(); }\n",
    )
    _write(
        tmp_path / "app" / "page.jsx",
        "function pageJsxHelper() { return 1; }\n"
        "export default function PageJsx() { return pageJsxHelper(); }\n",
    )
    _write(
        tmp_path / "middleware.js",
        "function mwJsHelper() { return 3; }\n"
        "export function middleware() { return mwJsHelper(); }\n",
    )
    # A tool config is loaded by its tool, Next.js or not.
    _write(
        tmp_path / "vite.config.ts",
        "function buildPlugins() { return []; }\n"
        "const config = { plugins: buildPlugins() };\n"
        "export default config;\n",
    )

    dead = _dead_function_names(tmp_path)

    assert {
        ("src/hooks/useOrphan.ts", "computeOrphan"),
        ("src/components/error.tsx", "errorText"),
        ("src/pages/Unrouted.tsx", "buildUnrouted"),
        ("app/page.jsx", "pageJsxHelper"),
        ("middleware.js", "mwJsHelper"),
    } <= dead
    assert ("src/App.tsx", "appTitle") not in dead
    assert ("vite.config.ts", "buildPlugins") not in dead


def test_src_router_dirs_shadowed_by_root_dirs_are_not_routed(tmp_path):
    """Next.js ignores src/pages and src/app when pages/ or app/ exist."""
    _write(tmp_path / "package.json", json.dumps({"dependencies": {"next": "14.2.0"}}))
    _write(
        tmp_path / "pages" / "index.tsx",
        "export default function Index() { return indexTitle(); }\n"
        "function indexTitle() { return 'home'; }\n",
    )
    _write(
        tmp_path / "src" / "pages" / "shadowed.tsx",
        "function shadowedHelper() { return 'never served'; }\n"
        "export default function Shadowed() { return shadowedHelper(); }\n",
    )
    _write(tmp_path / "app" / "page.tsx", "export default function P() { return 1; }\n")
    _write(
        tmp_path / "src" / "app" / "robots.ts",
        "function shadowedRules() { return {}; }\n"
        "export default function robots() { return shadowedRules(); }\n",
    )

    dead = _dead_function_names(tmp_path)

    assert {
        ("src/pages/shadowed.tsx", "shadowedHelper"),
        ("src/app/robots.ts", "shadowedRules"),
    } <= dead
    assert ("pages/index.tsx", "indexTitle") not in dead


def test_src_router_dirs_are_routed_without_root_dirs(tmp_path):
    _write(tmp_path / "package.json", json.dumps({"dependencies": {"next": "14.2.0"}}))
    _write(
        tmp_path / "src" / "pages" / "about.tsx",
        "function aboutTitle() { return 'about'; }\n"
        "export default function About() { return aboutTitle(); }\n",
    )
    _write(
        tmp_path / "src" / "app" / "robots.ts",
        "function robotsRules() { return {}; }\n"
        "export default function robots() { return robotsRules(); }\n",
    )

    dead = _dead_function_names(tmp_path)

    assert dead.isdisjoint(
        {("src/pages/about.tsx", "aboutTitle"), ("src/app/robots.ts", "robotsRules")}
    )


def test_literal_page_extensions_decide_which_files_are_pages(tmp_path):
    _write(tmp_path / "package.json", json.dumps({"dependencies": {"next": "14.2.0"}}))
    _write(
        tmp_path / "next.config.js",
        'module.exports = { pageExtensions: ["page.tsx", "api.ts"] };\n',
    )
    _write(
        tmp_path / "pages" / "components" / "Card.tsx",
        "function cardTitle() { return 'card'; }\n"
        "export default function Card() { return cardTitle(); }\n",
    )
    _write(
        tmp_path / "pages" / "index.page.tsx",
        "function indexTitle() { return 'home'; }\n"
        "export default function Index() { return indexTitle(); }\n",
    )
    _write(
        tmp_path / "app" / "layout.page.tsx",
        "function layoutTitle() { return 'l'; }\n"
        "export default function Layout() { return layoutTitle(); }\n",
    )
    _write(
        tmp_path / "app" / "route.jsx",
        "function routeHelper() { return 1; }\n"
        "export function GET() { return routeHelper(); }\n",
    )

    dead = _dead_function_names(tmp_path)

    assert {
        ("pages/components/Card.tsx", "cardTitle"),
        ("app/route.jsx", "routeHelper"),
    } <= dead
    assert dead.isdisjoint(
        {("pages/index.page.tsx", "indexTitle"), ("app/layout.page.tsx", "layoutTitle")}
    )


def test_non_literal_page_extensions_keep_default_pages(tmp_path):
    _write(tmp_path / "package.json", json.dumps({"dependencies": {"next": "14.2.0"}}))
    _write(
        tmp_path / "next.config.js",
        "const exts = ['tsx'];\nmodule.exports = { pageExtensions: [...exts] };\n",
    )
    _write(
        tmp_path / "pages" / "components" / "Card.tsx",
        "function cardTitle() { return 'card'; }\n"
        "export default function Card() { return cardTitle(); }\n",
    )

    assert ("pages/components/Card.tsx", "cardTitle") not in _dead_function_names(
        tmp_path
    )
