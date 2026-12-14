"""Imports whose module name is computed, and bundler prefixes and queries."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.visitors.languages.typescript.computed_imports import (
    ModuleIndex,
    expand_computed_imports,
)
from skylos.visitors.languages.typescript.core import TypeScriptCore

_MODULE = "export default function load() { return 1; }\n"
_COMMON = "module.exports = 1;\n"


def _unused(tmp_path, main, files, extra=None):
    sources = {"package.json": '{"name": "app", "main": "src/main.js"}', "src/main.js": main}
    sources.update({path: _MODULE if "import" in main else _COMMON for path in files})
    sources.update(extra or {})
    for path, source in sources.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60))
    root = tmp_path.resolve().as_posix() + "/"
    return {item["file"].replace(root, "") for item in result.get("unused_files", [])}


_NODE = "const fs = require('fs');\nconst path = require('path');\n"


@pytest.mark.parametrize(
    "main",
    [
        "export const f = (n) => import(`./panels/${n}.js`);\n",
        "export const f = (n) => import(`./panels/${n}`);\n",
        "export const f = (n) => import('./panels/' + n + '.js');\n",
        "exports.f = (n) => require(`./panels/${n}`);\n",
        "exports.f = (n) => require('./panels/' + n);\n",
        "exports.f = (n) => require(__dirname + '/panels/' + n);\n",
        "exports.f = (n) => require(`${__dirname}/panels/${n}`);\n",
        _NODE + "exports.f = (n) => require(path.resolve(__dirname, './panels', `${n}.js`));\n",
        _NODE + "fs.readdirSync(path.join(__dirname, 'panels')).forEach((f) => "
        "require(path.join(__dirname, 'panels', f)));\n",
        _NODE + "const folder = path.join(__dirname, 'panels');\n"
        "for (const f of fs.readdirSync(folder)) {\n  const file = path.join(folder, f);\n"
        "  require(file)();\n}\n",
        _NODE + "exports.f = (n) => require(path.join(process.cwd(), 'src/panels', n));\n",
        "const c = require.context('./panels', true, /\\.js$/);\nc.keys().forEach(c);\n",
        "const c = import.meta.glob('/src/panels/*.js');\nexport default c;\n",
    ],
)
def test_files_that_fit_the_name_are_used(tmp_path, main):
    files = ["src/panels/one.js", "src/other/two.js"]
    assert _unused(tmp_path, main, files) == {"src/other/two.js"}


def test_names_with_an_alias_a_parent_folder_and_a_typescript_source(tmp_path):
    config = '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}'
    extra = {
        "tsconfig.json": config,
        "src/app/index.js": "export const f = (n) => import(`../panels/${n}.js`);\n"
        "export const g = import.meta.glob('../screens/*.js');\n"
        "export const h = (n) => import(`@/parts/${n}.js`);\n",
    }
    files = ["src/panels/a.ts", "src/screens/b.js", "src/parts/c.js", "src/other/d.js"]
    main = "import { f, g, h } from './app/index.js';\nf(g, h);\n"
    assert _unused(tmp_path, main, files, extra) == {"src/other/d.js"}


def test_folder_that_a_module_reads_itself(tmp_path):
    extra = {
        "src/models/index.js": _NODE + "fs.readdirSync(__dirname).forEach((f) => "
        "require(path.join(__dirname, f)));\nmodule.exports = 1;\n"
    }
    files = ["src/models/user.js", "src/models/old/user.js", "src/other.js"]
    unused = _unused(tmp_path, "const m = require('./models');\nm();\n", files, extra)
    assert unused == {"src/models/old/user.js", "src/other.js"}


@pytest.mark.parametrize(
    "main",
    [
        "export const f = (n) => import(n);\n",
        "export const f = (n) => import(`${n}.js`);\n",
        "export const f = (n) => import(`dayjs/locale/${n}.js`);\n",
        "export const f = (n) => fetch(`./panels/${n}.js`, import.meta);\n",
        "const c = require.context('./screens', true, /\\.js$/);\nc.keys().forEach(c);\n",
        "const c = require.context('./panels', true, /\\.vue$/);\nc.keys().forEach(c);\n",
    ],
)
def test_names_that_fit_no_file_prove_nothing(tmp_path, main):
    assert _unused(tmp_path, main, ["src/panels/one.js"]) == {"src/panels/one.js"}


@pytest.mark.parametrize(
    "main",
    [
        "import Work from './one.js?worker';\nnew Work();\n",
        "const { default: Work } = await import('./one?worker&inline');\nnew Work();\n",
        "import text from './one.js?raw';\nconsole.log(text);\n",
        "import Work from 'worker-loader!./one';\nnew Work();\n",
    ],
)
def test_bundler_prefix_and_query(tmp_path, main):
    assert _unused(tmp_path, main, ["src/one.js", "src/two.js"]) == {"src/two.js"}


@pytest.mark.parametrize(
    ("call", "unused"),
    [
        (r"require.context('./panels', false, /\.js$/)", {"two.ts", "three.jsx", "old/index.js"}),
        ("import.meta.glob('/src/panels/*.js')", {"two.ts", "three.jsx", "old/index.js"}),
        ("import.meta.glob('/src/panels/*.{js,ts}')", {"three.jsx", "old/index.js"}),
        ("import(`./panels/${n}.ts`)", {"one.js", "three.jsx", "old/index.js"}),
    ],
)
def test_only_the_named_files_are_loaded(tmp_path, call, unused):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    folder = tmp_path / "src" / "panels"
    files = [folder / f for f in ("one.js", "two.ts", "three.jsx", "old/index.js")]
    owner = str(tmp_path / "src" / "main.js")
    core = TypeScriptCore(owner, f"export const f = (n) => {call};\n".encode())
    core.scan()
    imports = {owner: core.raw_imports}
    expand_computed_imports(imports, files, lambda *_: None)
    loaded = {edge["resolved_file"] for edge in imports[owner]}
    assert loaded == {str(file) for file in files} - {str(folder / f) for f in unused}


def test_computed_import_directly_below_an_alias(tmp_path):
    config = '{"compilerOptions": {"paths": {"@panels/*": ["src/panels/*"]}}}'
    main = "export const f = (n) => import(`@panels/${n}.js`);\n"
    files = ["src/panels/one.js", "src/other/one.js", "src/other/two.js"]
    assert _unused(tmp_path, main, files, {"tsconfig.json": config}) == set(files[1:])


def test_computed_import_uses_the_visible_constant(tmp_path):
    main = (
        "const base = './old';\n"
        "export function load(n) { const base = './panels'; return import(`${base}/${n}.js`); }\n"
    )
    files = ["src/panels/one.js", "src/old/one.js"]
    assert _unused(tmp_path, main, files) == {"src/old/one.js"}


def test_computed_import_uses_the_declaring_components_directory(tmp_path):
    owner = str(tmp_path / "main.ts")
    component = str(tmp_path / "src" / "Panel.vue")
    target = str(tmp_path / "src" / "local" / "display.ts")
    other = str(tmp_path / "local" / "display.ts")
    edge = {
        "source": "./local/*.ts",
        "names": ["*"],
        "line": 7,
        "consume_all_exports": True,
        "component_file": component,
    }
    imports = {owner: [{**edge, "pattern": edge["source"]}]}
    expand_computed_imports(imports, [target, other], lambda *_: None)
    assert imports[owner] == [{**edge, "resolved_file": target}]


def test_component_patterns_only_match_the_named_component_extension(tmp_path):
    from skylos.deadcode.component_imports import COMPONENT_SUFFIXES

    owner = str(tmp_path / "main.ts")
    target = str(tmp_path / "local" / "Panel.vue")
    files = [target, str(tmp_path / "local" / "Card.astro"), target + ".js"]
    item = {"pattern": "./local/*.vue"}
    assert ModuleIndex(files, None).matching(item, owner) == []
    modules = ModuleIndex(files, None, extensions=COMPONENT_SUFFIXES)
    assert modules.matching(item, owner) == [target]


def test_package_glob_only_keeps_included_paths(tmp_path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    owner = str(tmp_path / "src" / "main.ts")
    chosen = str(tmp_path / "src" / "panels" / "chosen.ts")
    ignored = str(tmp_path / "src" / "panels" / "ignored.ts")
    plain = {"source": "/src/panels/*.ts", "names": ["*"], "line": 3, "consume_all_exports": True}
    item = {
        **plain,
        "pattern": plain["source"],
        "is_glob": True,
        "glob_excludes": ["/src/panels/ignored.*"],
    }
    imports = {owner: [item]}
    expand_computed_imports(imports, [chosen, ignored], lambda *_: None)
    assert imports[owner] == [{**plain, "resolved_file": chosen}]
