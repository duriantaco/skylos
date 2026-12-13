"""Request data handed to another file, or with the request object itself."""

import pytest

from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import scan_request_taint

_FS = 'const fs = require("fs");\n'
_READ = _FS + "function read(p) { return fs.readFileSync(p); }\n"
_CLASS = _FS + "class S { read(p) { return fs.readFileSync(p); } }\n"
_LIB = 'const lib = require("./lib");'


def _rules(tmp_path, files, imports, call):
    (tmp_path / "package.json").write_text('{"name": "app"}', encoding="utf-8")
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    file = tmp_path / "app.js"
    file.write_text(
        'const express = require("express");\nconst fs = require("fs");\n'
        f"const app = express();\n{imports}\n"
        f'app.get("/", (req, res) => {{ {call}; }});\n',
        encoding="utf-8",
    )
    source = file.read_bytes()
    root = TypeScriptCore(str(file), source).root_node
    findings = scan_request_taint(root, source, str(file)).findings
    return {finding["rule_id"] for finding in findings}


_FOLLOWED = {
    "object": (_READ + "module.exports = { read };", _LIB, "lib.read"),
    "destructured": (
        _READ + "module.exports = { read };",
        'const { read } = require("./lib");',
        "read",
    ),
    "exports_field": (_READ + "exports.read = read;", _LIB, "lib.read"),
    "module_exports_field": (_READ + "module.exports.read = read;", _LIB, "lib.read"),
    "own_name_for_exports": (
        _FS + "const me = module.exports;\n"
        "me.read = function (p) { return fs.readFileSync(p); };",
        _LIB,
        "lib.read",
    ),
    "object_filled_first": (
        _READ + "const me = {};\nme.read = read;\nmodule.exports = me;",
        _LIB,
        "lib.read",
    ),
    "the_function_itself": (
        _READ + "module.exports = read;",
        'const read = require("./lib");',
        "read",
    ),
    "method": (
        _FS + "module.exports = { read(p) { return fs.readFileSync(p); } };",
        _LIB,
        "lib.read",
    ),
    "class": (
        _CLASS + "module.exports = S;",
        'const S = require("./lib"); const s = new S();',
        "s.read",
    ),
    "shared_instance": (_CLASS + "module.exports = new S();", _LIB, "lib.read"),
    "default_import": (
        _READ + "module.exports = { read };",
        'import lib from "./lib";',
        "lib.read",
    ),
    "module_instance": (
        'import fs from "fs";\nclass S { read(p) { return fs.readFileSync(p); } }\n'
        "export default new S();",
        'import s from "./lib";',
        "s.read",
    ),
}
_UNKNOWN = {
    "written_twice": (
        _READ + "exports.read = read;\nexports.read = (p) => p.length;",
        _LIB,
        "lib.read",
    ),
    "written_under_a_condition": (
        _READ + "if (process.env.X) { exports.read = read; }",
        _LIB,
        "lib.read",
    ),
    "a_spread_may_replace_it": (
        _READ + 'module.exports = { read, ...require("./other") };',
        _LIB,
        "lib.read",
    ),
    "another_function": (
        _READ + "module.exports = { read: (p) => p.length, load: read };",
        _LIB,
        "lib.read",
    ),
}


@pytest.mark.parametrize("name", _FOLLOWED)
def test_commonjs_exports_are_followed(tmp_path, name):
    lib, imports, callee = _FOLLOWED[name]
    call = f"res.json({callee}(req.query.v))"
    assert _rules(tmp_path, {"lib.js": lib}, imports, call) == {"SKY-D215"}


@pytest.mark.parametrize("name", _UNKNOWN)
def test_an_unclear_export_is_not_guessed(tmp_path, name):
    lib, imports, callee = _UNKNOWN[name]
    call = f"res.json({callee}(req.query.v))"
    assert _rules(tmp_path, {"lib.js": lib}, imports, call) == set()


def test_an_export_passed_on_by_another_file_is_followed(tmp_path):
    files = {
        "impl.js": _READ + "module.exports = { read };",
        "lib.js": 'module.exports = require("./impl");',
    }
    call = "res.json(lib.read(req.query.v))"
    assert _rules(tmp_path, files, _LIB, call) == {"SKY-D215"}


def test_a_project_without_a_manifest_uses_the_repository_root(tmp_path):
    (tmp_path / ".git").mkdir()
    source = tmp_path / "src"
    source.mkdir()
    lib = _READ + "module.exports = { read };"
    call = "res.json(lib.read(req.query.v))"
    assert _rules(source, {"lib.js": lib}, _LIB, call) == {"SKY-D215"}
    (source / "package.json").unlink()
    app = source / "app.js"
    root = TypeScriptCore(str(app), app.read_bytes()).root_node
    assert scan_request_taint(root, app.read_bytes(), str(app)).findings


_OWN_CALLS = {
    "exports": (
        "exports.a = function (x) { exports.b(x); };\n"
        "exports.b = function (y) { fs.readFileSync(y); };",
        "exports.a(req.query.v)",
    ),
    "this_of_an_object": (
        "const s = { a(x) { this.b(x); }, b(y) { fs.readFileSync(y); } };",
        "s.a(req.query.v)",
    ),
    "request_under_another_name": (
        "function low(r) { return fs.readFileSync(r.query.v); }",
        "low(req)",
    ),
    "request_after_another_argument": (
        "function low(n, req, res) { res.json(fs.readFileSync(req.query.v)); }",
        "low(1, req, res)",
    ),
}
_OTHER_OBJECTS = {
    "shadowed_alias": (
        "const me = module.exports;\nme.b = function (y) { fs.readFileSync(y); };\n"
        "function g(me, v) { me.b(v); }",
        "g({ b() {} }, req.query.v)",
    ),
    "this_of_an_arrow": (
        "const s = { a: (x) => { this.b(x); }, b(y) { fs.readFileSync(y); } };",
        "s.a(req.query.v)",
    ),
    "request_field_checked_first": (
        'const NAMES = ["a"];\nfunction low(r) { return fs.readFileSync(r.query.v); }',
        "if (!NAMES.includes(req.query.v)) return; low(req)",
    ),
}


@pytest.mark.parametrize("name", _OWN_CALLS)
def test_calls_inside_the_file_are_followed(tmp_path, name):
    helper, call = _OWN_CALLS[name]
    assert _rules(tmp_path, {}, helper, call) == {"SKY-D215"}


@pytest.mark.parametrize("name", _OTHER_OBJECTS)
def test_other_objects_are_left_alone(tmp_path, name):
    helper, call = _OTHER_OBJECTS[name]
    assert _rules(tmp_path, {}, helper, call) == set()


_RESPONSES = {
    "html": ('function f(r, x) { r.send("<b>" + x + "</b>"); }', {"SKY-D228"}),
    "redirect": ("function f(r, x) { r.redirect(x); }", {"SKY-D230"}),
    "redirect_below_a_page": ('function f(r, x) { r.redirect("/a/" + x); }', set()),
    "json": ("function f(r, x) { r.json({ x }); }", set()),
}


@pytest.mark.parametrize("name", _RESPONSES)
def test_the_response_object_keeps_its_meaning_in_a_helper(tmp_path, name):
    helper, expected = _RESPONSES[name]
    assert _rules(tmp_path, {}, helper, "f(res, req.query.v)") == expected


def test_a_fixed_host_in_front_of_the_argument_is_kept(tmp_path):
    helper = 'const axios = require("axios");\nconst load = (u) => axios.get(u);'
    fixed = 'load("https://a.com/" + req.query.v)'
    assert _rules(tmp_path, {}, helper, fixed) == set()
    assert _rules(tmp_path, {}, helper, "load(req.query.v)") == {"SKY-D216"}
