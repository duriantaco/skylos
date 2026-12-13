"""Checks that a project wrote itself, and how a value is used after them."""

import pytest

from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import scan_request_taint

_HEAD = """import express from "express";
import { exec } from "child_process";
import axios from "axios";
import fs from "fs";
import path from "path";
const app = express();
const ROOT = "/srv/data";
const NAMES = ["a.txt", "b.txt"];
const HOSTS = ["a.com"];
"""
_JOINED = "const v = path.join(ROOT, req.query.v);"
_RAW = "const v = req.query.v;"
_READ = "fs.readFileSync(v);"
_INSIDE = """function inside(base, p) {
  const full = path.resolve(base, p);
  return full === base || full.startsWith(base + path.sep);
}"""
_MUST = """function must(base, p) {
  if (!path.resolve(base, p).startsWith(base + path.sep)) throw new Error("no");
}"""


def _rules(tmp_path, helper, body):
    file = tmp_path / "app.ts"
    handler = f'app.get("/", async (req, res) => {{ {body} res.end(); }});\n'
    file.write_text(f"{_HEAD}{helper}\n{handler}", encoding="utf-8")
    source = file.read_bytes()
    root = TypeScriptCore(str(file), source).root_node
    findings = scan_request_taint(root, source, str(file)).findings
    return {finding["rule_id"] for finding in findings}


def _stop(condition):
    return f"if ({condition}) return res.end();"


_SAFE = {
    "equal_or_below": (_INSIDE, _JOINED + _stop("!inside(ROOT, v)") + _READ),
    "joined_after_the_check": (
        _INSIDE,
        _RAW + _stop("!inside(ROOT, v)") + "fs.readFileSync(path.join(ROOT, v));",
    ),
    "relative": (
        "const ok = (b, p) => { const r = path.relative(b, p);"
        ' return r === "" || (!r.startsWith("..") && !path.isAbsolute(r)); };',
        _JOINED + _stop("!ok(ROOT, v)") + _READ,
    ),
    "relative_in_place": (
        "",
        _JOINED
        + "const r = path.relative(ROOT, v);"
        + _stop('r.startsWith("..") || path.isAbsolute(r)')
        + _READ,
    ),
    "throws": (_MUST, _JOINED + "must(ROOT, v);" + _READ),
    "throws_awaited": ("async " + _MUST, _JOINED + "await must(ROOT, v);" + _READ),
    "throws_inside_a_try_that_ends": (
        _MUST,
        _JOINED + "try { must(ROOT, v); } catch (e) { return res.end(); }" + _READ,
    ),
    "returns_the_checked_path": (
        "function safe(b, p) { const full = path.resolve(b, p);"
        ' if (!full.startsWith(b + path.sep)) throw new Error("no"); return full; }',
        "const v = safe(ROOT, req.query.v);" + _READ,
    ),
    "answers_bad": (
        'function bad(p) { if (p.includes("..")) return true; return false; }',
        _RAW + _stop("bad(v)") + "fs.readFileSync(path.join(ROOT, v));",
    ),
    "list": (
        "const allowed = (n) => NAMES.includes(n);",
        _RAW + _stop("!allowed(v)") + 'exec("ls " + v);',
    ),
    "host": (
        "function known(s) { const u = new URL(s); return HOSTS.includes(u.hostname); }",
        _RAW + _stop("!known(v)") + "axios.get(v);",
    ),
    "one_of_two_values": (
        "",
        _RAW + _stop('!(v === "asc" || v === "desc")') + 'exec("sort " + v);',
    ),
}
_UNSAFE = {
    "inverted": (_INSIDE, _JOINED + _stop("inside(ROOT, v)") + _READ),
    "swapped": (_INSIDE, _JOINED + _stop("!inside(v, ROOT)") + _READ),
    "request_picks_the_root": (
        _INSIDE,
        _JOINED + _stop("!inside(req.query.r, v)") + _READ,
    ),
    "other_value": (
        _INSIDE,
        _JOINED + 'const w = "x";' + _stop("!inside(ROOT, w)") + _READ,
    ),
    "replaced_after_the_check": (
        _INSIDE,
        "let v = path.join(ROOT, req.query.v);"
        + _stop("!inside(ROOT, v)")
        + "v = path.join(ROOT, req.query.w);"
        + _READ,
    ),
    "checked_against_the_root_but_read_from_elsewhere": (
        _INSIDE,
        _RAW + _stop("!inside(ROOT, v)") + _READ,
    ),
    "join_hides_a_leading_slash": (
        "const ok = (b, p) => path.join(b, p).startsWith(b + path.sep);",
        _RAW + _stop("!ok(ROOT, v)") + "fs.readFileSync(path.resolve(ROOT, v));",
    ),
    "no_separator": (
        "const ok = (b, p) => path.resolve(b, p).startsWith(b);",
        _JOINED + _stop("!ok(ROOT, v)") + _READ,
    ),
    "skips_the_check": (
        _INSIDE + "const ok = (b, p) => p.length < 5 || inside(b, p);",
        _JOINED + _stop("!ok(ROOT, v)") + _READ,
    ),
    "promise_is_always_true": (
        "async " + _INSIDE,
        _JOINED + _stop("!inside(ROOT, v)") + _READ,
    ),
    "promise_is_not_awaited": ("async " + _MUST, _JOINED + "must(ROOT, v);" + _READ),
    "only_logs": (
        "function must(b, p) { if (!p.startsWith(b + path.sep)) console.log(p); }",
        _JOINED + "must(ROOT, v);" + _READ,
    ),
    "returns_before_the_check": (
        _MUST.replace("{\n", "{\n  if (process.env.X) { return; }\n", 1),
        _JOINED + "must(ROOT, v);" + _READ,
    ),
    "swallows_the_error": (
        _MUST,
        _JOINED + "try { must(ROOT, v); } catch (e) { console.log(e); }" + _READ,
    ),
    "answers_bad_with_a_hole": (
        "function bad(p) { if (p.length > 9) return;"
        ' return p.includes(".."); }',
        _RAW + _stop("bad(v)") + "fs.readFileSync(path.join(ROOT, v));",
    ),
    "parameter_is_replaced": (
        _INSIDE.replace("{\n", '{\n  p = "x";\n', 1),
        _JOINED + _stop("!inside(ROOT, v)") + _READ,
    ),
    "weak_host": (
        "function known(s) { const u = new URL(s);"
        ' return u.hostname.endsWith("a.com"); }',
        _RAW + _stop("!known(v)") + "axios.get(v);",
    ),
    "stale_relative": (
        "",
        "let v = path.join(ROOT, req.query.v); const r = path.relative(ROOT, v);"
        "v = path.join(ROOT, req.query.w);" + _stop('r.startsWith("..")') + _READ,
    ),
    "no_dotdot_but_absolute": (
        "",
        _RAW + _stop('v.includes("..")') + 'fs.readFileSync(v + ".txt");',
    ),
}


@pytest.mark.parametrize("name", _SAFE)
def test_a_sound_check_is_accepted(tmp_path, name):
    assert _rules(tmp_path, *_SAFE[name]) == set()


@pytest.mark.parametrize("name", _UNSAFE)
def test_a_weak_check_is_not(tmp_path, name):
    assert len(_rules(tmp_path, *_UNSAFE[name])) == 1


_SAFE_BRANCHES = {
    "written_in_the_other_branch": (
        'let x = "a"; if (a) { x = req.query.v; } else { exec(x); }'
    ),
    "written_before_leaving": (
        'let x = "a"; if (a) { x = req.query.v; return res.end(); } exec(x);'
    ),
}
_REACHING_BRANCHES = {
    "written_before_the_end_of_the_if": (
        'let x = "a"; if (a) { x = req.query.v; } exec(x);'
    ),
    "next_round_of_a_loop": (
        'let x = "a"; for (const i of l) { if (i) { x = req.query.v; } else { exec(x); } }'
    ),
    "leaves_only_sometimes": (
        'let x = "a"; if (a) { x = req.query.v; if (b) { return; } } exec(x);'
    ),
}


@pytest.mark.parametrize("name", _SAFE_BRANCHES)
def test_a_write_that_cannot_get_to_the_use_is_ignored(tmp_path, name):
    assert _rules(tmp_path, "", _SAFE_BRANCHES[name]) == set()


@pytest.mark.parametrize("name", _REACHING_BRANCHES)
def test_a_write_that_can_get_to_the_use_counts(tmp_path, name):
    assert _rules(tmp_path, "", _REACHING_BRANCHES[name]) == {"SKY-D212"}


_SAME_NAME_ELSEWHERE = {
    "parameter": "function other({0}) {{ return {0}; }}",
    "variable": "function other() {{ const {0} = 1; return {0}; }}",
    "written": "function other({0}) {{ {0}.k = 1; {0} = 2; return {0}; }}",
    "filled": "function other() {{ const {0} = []; {0}.push(q()); return {0}; }}",
}
_SINKS_BY_NAME = {
    "fs": _RAW + _READ,
    "axios": _RAW + "axios.get(v);",
    "exec": _RAW + 'exec("ls " + v);',
    "fetch": _RAW + "fetch(v);",
    "path": "const v = path.join(ROOT, req.query.v);" + _READ,
}
_GUARDS_BY_NAME = {
    "NAMES": _RAW + _stop("!NAMES.includes(v)") + 'exec("ls " + v);',
    "ROOT": "const v = path.resolve(ROOT, req.query.v);"
    + _stop("!v.startsWith(ROOT + path.sep)")
    + _READ,
    "path": "const v = path.resolve(ROOT, req.query.v);"
    + _stop("!v.startsWith(ROOT + path.sep)")
    + _READ,
}


@pytest.mark.parametrize("elsewhere", _SAME_NAME_ELSEWHERE)
@pytest.mark.parametrize("name", _SINKS_BY_NAME)
def test_a_same_name_in_another_function_hides_no_sink(tmp_path, name, elsewhere):
    other = _SAME_NAME_ELSEWHERE[elsewhere].format(name)
    assert len(_rules(tmp_path, other, _SINKS_BY_NAME[name])) == 1


@pytest.mark.parametrize("elsewhere", _SAME_NAME_ELSEWHERE)
@pytest.mark.parametrize("name", _GUARDS_BY_NAME)
def test_a_same_name_in_another_function_breaks_no_guard(tmp_path, name, elsewhere):
    other = _SAME_NAME_ELSEWHERE[elsewhere].format(name)
    assert _rules(tmp_path, other, _GUARDS_BY_NAME[name]) == set()


def test_a_list_that_is_filled_later_proves_nothing(tmp_path):
    filled = "NAMES.push(process.env.EXTRA);"
    assert _rules(tmp_path, filled, _GUARDS_BY_NAME["NAMES"]) == {"SKY-D212"}


_STORED_BY_THE_SERVER = {
    "single": "fs.readFileSync(req.file.path);",
    "one_of_many": "fs.readFileSync(req.files[0].path);",
    "variable": "const f = req.file; fs.readFileSync(f.path);",
    "destructured": "const { path: p } = req.file; fs.readFileSync(p);",
    "helper": "load(req.file);",
    "helper_options": "const f = req.files[0]; load({ path: f.path, width: 1 });",
}
_NAMED_BY_THE_CLIENT = {
    "original_name": 'fs.writeFileSync("/up/" + req.file.originalname, "x");',
    "body_field": "fs.readFileSync(req.body.path);",
    "helper_body_field": "load(req.body);",
    "command": 'exec("convert " + req.file.path);',
}
_LOAD = "function load(f) { return fs.readFileSync(f.path); }"


@pytest.mark.parametrize("name", _STORED_BY_THE_SERVER)
def test_the_stored_path_of_an_upload_is_no_traversal(tmp_path, name):
    assert _rules(tmp_path, _LOAD, _STORED_BY_THE_SERVER[name]) == set()


@pytest.mark.parametrize("name", _NAMED_BY_THE_CLIENT)
def test_client_text_of_an_upload_is_reported(tmp_path, name):
    assert len(_rules(tmp_path, _LOAD, _NAMED_BY_THE_CLIENT[name])) == 1
