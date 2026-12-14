"""Containment checks on paths, in the forms people write them."""

import pytest

from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import scan_request_taint

_NAMED = """import express from "express";
import { join, resolve, normalize, relative, sep, isAbsolute, basename } from "path";
import { realpath, writeFile } from "fs/promises";
"""
_MODULE = """const express = require("express");
const path = require("path");
const fs = require("fs");
"""
_APP = 'const ROOT = "/srv/data";\nconst app = express();\n'


def _rules(head, body, extra=""):
    text = (
        f"{head}{_APP}{extra}\n"
        f'app.get("/:n", async (req, res) => {{ const v = req.params.n; {body} }});\n'
    )
    source = text.encode()
    root = TypeScriptCore("/app/a.ts", source).root_node
    findings = scan_request_taint(root, source, "/app/a.ts").findings
    return [finding["rule_id"] for finding in findings]


def _stop(condition):
    return f"if ({condition}) return res.end();"


_NAMED_SAFE = {
    "resolve": "const p = resolve(ROOT, v);"
    + _stop("!p.startsWith(ROOT + sep)")
    + "await writeFile(p, 'x');",
    "normalize": "const p = normalize(join(ROOT, v));"
    + _stop("!p.startsWith(ROOT + sep)")
    + "await writeFile(p, 'x');",
    "in_the_condition": _stop("!resolve(ROOT, v).startsWith(ROOT + sep)")
    + "await writeFile(resolve(ROOT, v), 'x');",
    "relative": "const p = join(ROOT, v); const r = relative(ROOT, p);"
    + _stop('r.startsWith("..") || isAbsolute(r)')
    + "await writeFile(p, 'x');",
    "one_segment": _stop('v.includes("/")') + "await writeFile(join(ROOT, v), 'x');",
    "basename": "await writeFile(join(ROOT, basename(v)), 'x');",
    "realpath": "const p = await realpath(join(ROOT, v));"
    + _stop("!p.startsWith(ROOT + sep)")
    + "await writeFile(p, 'x');",
}
_NAMED_UNSAFE = {
    "no_check": "await writeFile(join(ROOT, v), 'x');",
    "no_separator": "const p = resolve(ROOT, v);"
    + _stop("!p.startsWith(ROOT)")
    + "await writeFile(p, 'x');",
    "resolve_restarts_at_a_slash": _stop('v.includes("..")')
    + "await writeFile(resolve(ROOT, v), 'x');",
    "own_function_of_that_name": 'const resolve = (a, b) => a + "/" + b;'
    "const p = resolve(ROOT, v);"
    + _stop("!p.startsWith(ROOT + sep)")
    + "await writeFile(p, 'x');",
    "realpath_without_a_check": "await writeFile(await realpath(join(ROOT, v)), 'x');",
}


@pytest.mark.parametrize("name", _NAMED_SAFE)
def test_functions_imported_by_name_prove_the_same(name):
    assert _rules(_NAMED, _NAMED_SAFE[name]) == []


@pytest.mark.parametrize("name", _NAMED_UNSAFE)
def test_functions_imported_by_name_prove_no_more(name):
    assert _rules(_NAMED, _NAMED_UNSAFE[name]) == ["SKY-D215"]


_JOINED = "const p = path.join(ROOT, v);"
_CHECK = _stop("!real.startsWith(ROOT + path.sep)")
_COPY_SAFE = {
    "resolve": _JOINED
    + "const real = path.resolve(p);"
    + _CHECK
    + "fs.writeFileSync(p, 'x');",
    "realpath": _JOINED
    + "const real = fs.realpathSync(p);"
    + _CHECK
    + "fs.writeFileSync(p, 'x');",
    "realpath_promise": _JOINED
    + "const real = await fs.promises.realpath(p);"
    + _CHECK
    + "fs.writeFileSync(p, 'x');",
    "root_itself_allowed": _JOINED
    + "const real = path.resolve(p);"
    + _stop("real !== ROOT && !real.startsWith(ROOT + path.sep)")
    + "fs.writeFileSync(p, 'x');",
    "file_below": _JOINED
    + "const real = path.resolve(p);"
    + _CHECK
    + "fs.writeFileSync(path.join(p, 'a.txt'), 'x');",
}
_COPY_UNSAFE = {
    "two_arguments": "const real = path.resolve(ROOT, v);"
    + _CHECK
    + "fs.writeFileSync(v, 'x');",
    "put_below_another_root": "const real = path.resolve(v);"
    + _CHECK
    + "fs.writeFileSync(path.join('/other', v), 'x');",
    "resolved_against_another_root": "const real = path.resolve(v);"
    + _CHECK
    + "fs.writeFileSync(path.resolve('/other', v), 'x');",
    "behind_text": "const real = path.resolve(v);"
    + _CHECK
    + "fs.writeFileSync('/other/' + v, 'x');",
    "replaced_before_the_check": "let p = path.join(ROOT, v);"
    "const real = path.resolve(p); p = path.join(ROOT, req.query.m);"
    + _CHECK
    + "fs.writeFileSync(p, 'x');",
    "replaced_after_the_check": "let p = path.join(ROOT, v);"
    "const real = path.resolve(p);"
    + _CHECK
    + "p = path.join(ROOT, req.query.m); fs.writeFileSync(p, 'x');",
    "no_separator": _JOINED
    + "const real = path.resolve(p);"
    + _stop("!real.startsWith(ROOT)")
    + "fs.writeFileSync(p, 'x');",
    "other_path": _JOINED
    + "const q = path.join(ROOT, req.query.q); const real = path.resolve(q);"
    + _CHECK
    + "fs.writeFileSync(p, 'x');",
    "more_request_text": _JOINED
    + "const real = path.resolve(p);"
    + _CHECK
    + "fs.writeFileSync(path.join(p, req.query.z), 'x');",
    "realpath_without_a_check": _JOINED
    + "fs.writeFileSync(fs.realpathSync(p), 'x');",
}


@pytest.mark.parametrize("name", _COPY_SAFE)
def test_a_check_of_the_resolved_copy_covers_the_path(name):
    assert _rules(_MODULE, _COPY_SAFE[name]) == []


@pytest.mark.parametrize("name", _COPY_UNSAFE)
def test_a_check_of_the_resolved_copy_covers_nothing_else(name):
    assert _rules(_MODULE, _COPY_UNSAFE[name]) == ["SKY-D215"]


_LAST = "path.join(ROOT, n)"
_FILE_BELOW = "path.join(ROOT, n, 'a.json')"
_CLEANED_SAFE = {
    "word_characters": (r'v.replace(/[^\w-]/g, "_")', _FILE_BELOW),
    "lower_case": (r'v.toLowerCase().replace(/[^a-z0-9]+/g, "-")', _FILE_BELOW),
    "ignoring_case": (r'v.replace(/[^a-z0-9]/gi, "")', _FILE_BELOW),
    "dots_stay_last": (r'v.replace(/[^\w.-]/g, "_")', _LAST),
    "dots_stay_with_a_suffix": (r'v.replace(/[^\w.-]/g, "_")', "`${ROOT}/${n}.png`"),
    "slashes": (r'v.replace(/[/\\]+/g, "_")', _LAST),
    "slash_text": ('v.replaceAll("/", "_")', _LAST),
    "split_and_joined": ('v.split("/").join("_")', _LAST),
    "last_piece": ('v.split("/").pop()', _LAST),
    "cleaned_then_cut": (r'v.replace(/[^\w.-]/g, "_").slice(0, 40)', _LAST),
}
_CLEANED_UNSAFE = {
    "dots_stay_then_a_file": (r'v.replace(/[^\w.-]/g, "_")', _FILE_BELOW),
    "dots_stay_in_the_working_directory": (r'v.replace(/[^\w.-]/g, "_")', "n"),
    "only_the_first": (r'v.replace(/[/\\]/, "_")', _LAST),
    "only_the_first_text": ('v.replace("/", "_")', _LAST),
    "dots_removed_once": (r'v.replace(/\.\.\//g, "")', _LAST),
    "class_keeps_the_slash": (r'v.replace(/[^\w./-]/g, "_")', _LAST),
    "range_keeps_the_slash": ('v.replace(/[^+-z]/g, "_")', _LAST),
    "slash_put_back": (r'v.replace(/[^\w-]/g, "_").replace(/_/g, "/")', "ROOT + n"),
    "encoded_slash_put_back": (
        'encodeURIComponent(v).replace(/%2F/g, "/")',
        "`${ROOT}/${n}`",
    ),
    "match_put_back": ('v.replace(/[/]/g, "$&")', _LAST),
    "function": ("v.replace(/[/]/g, (c) => c + c)", _LAST),
    "other_separator": ('v.split(".")[0]', _LAST),
}


@pytest.mark.parametrize("name", _CLEANED_SAFE)
def test_a_cleaned_name_stays_in_its_directory(name):
    cleaned, used = _CLEANED_SAFE[name]
    body = f"const n = {cleaned}; fs.writeFileSync({used}, 'x');"
    assert _rules(_MODULE, body) == []


@pytest.mark.parametrize("name", _CLEANED_UNSAFE)
def test_a_name_that_can_still_climb_is_reported(name):
    cleaned, used = _CLEANED_UNSAFE[name]
    body = f"const n = {cleaned}; fs.writeFileSync({used}, 'x');"
    assert _rules(_MODULE, body) == ["SKY-D215"]


def test_the_directory_above_matters_to_calls_that_take_a_directory():
    remove = "fs.rmSync(path.join(ROOT, n), { recursive: true });"
    dotted = r'const n = v.replace(/[^\w.-]/g, "_");'
    plain = r'const n = v.replace(/[^\w-]/g, "_");'
    assert _rules(_MODULE, dotted + remove) == ["SKY-D215"]
    assert _rules(_MODULE, plain + remove) == []


_EXEC = 'const { exec } = require("child_process");\n'
_OTHER_SINKS = {
    "command": (r"[^\w.-]", 'exec("ls " + n);', []),
    "command_with_spaces": (r"[^\w ;-]", 'exec("ls " + n);', ["SKY-D212"]),
    "command_without_slashes": ("[/]", 'exec("ls " + n);', ["SKY-D212"]),
    "html": ("[^a-zA-Z0-9 ]", 'res.send("<b>" + n + "</b>");', []),
    "html_without_ampersands": (
        "[&]",
        'res.send("<b>" + n + "</b>");',
        ["SKY-D228"],
    ),
}


@pytest.mark.parametrize("name", _OTHER_SINKS)
def test_other_sinks_need_their_own_characters_gone(name):
    pattern, use, expected = _OTHER_SINKS[name]
    body = f'const n = v.replace(/{pattern}/g, ""); {use}'
    assert _rules(_MODULE + _EXEC, body) == expected
