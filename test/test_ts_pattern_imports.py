"""Imports whose module name is computed, and bundler prefixes and queries."""

import json

import pytest

from skylos.analyzer import analyze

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
