"""Request data handed to a function, method or shell of the same file."""

import pytest

from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import scan_request_taint

_HEAD = """import express from "express";
import { exec, execFile, spawn } from "child_process";
import fs from "fs";
import path from "path";
const app = express();
"""


def _rules(tmp_path, helper, call):
    body = f'{helper}\napp.get("/", (req, res) => {{ {call}; res.end(); }});\n'
    file = tmp_path / "app.ts"
    file.write_text(_HEAD + body, encoding="utf-8")
    source = file.read_bytes()
    root = TypeScriptCore(str(file), source).root_node
    findings = scan_request_taint(root, source, str(file)).findings
    return [(finding["rule_id"], finding["line"]) for finding in findings]


_RUN = 'function run(a) { exec("ls " + a); }'
_REACHED = {
    "function": (_RUN, "run(req.query.n)"),
    "arrow": ('const run = (a) => exec("ls " + a);', "run(req.query.n)"),
    "default_value": ('function run(a = "x") { exec("ls " + a); }', "run(req.query.n)"),
    "class_method": (
        'class S { run(a) { exec("ls " + a); } }\nconst s = new S();',
        "s.run(req.query.n)",
    ),
    "static_method": (
        'class S { static run(a) { exec("ls " + a); } }',
        "S.run(req.query.n)",
    ),
    "method_of_a_method": (
        'class S { a(x) { this.b(x); } b(y) { exec("ls " + y); } }\nconst s = new S();',
        "s.a(req.query.n)",
    ),
    "object_method": (
        'const s = { run(a) { exec("ls " + a); } };',
        "s.run(req.query.n)",
    ),
    "second_parameter": (
        "function run(a, b) { exec(a + b); }",
        'run("ls ", req.query.n)',
    ),
    "field_of_options": (
        'function run({ cmd, name }) { exec("x " + cmd); console.log(name); }',
        'run({ cmd: req.query.n, name: "a" })',
    ),
    "renamed_field": (
        'function run(o) { const { cmd: c } = o; exec("x " + c); }',
        "run({ cmd: req.query.n })",
    ),
    "two_fields": (
        "function run(o) { exec(o.a + o.b); }",
        'run({ a: "ls ", b: req.query.n })',
    ),
    "spread_may_replace_the_field": (
        'function run(o) { exec("x " + o.cmd); }',
        'run({ cmd: "ls", ...req.body })',
    ),
    "whole_body": ('function run(o) { exec("x " + o.cmd); }', "run(req.body)"),
    "helper_that_picks_the_input": (
        "const pick = (r) => r.query.n;",
        'exec("ls " + pick(req))',
    ),
    "shell_by_name": ("", 'spawn("sh", ["-c", "ls " + req.query.n])'),
    "login_shell": ("", 'execFile("/bin/bash", ["-lc", `ls ${req.query.n}`])'),
    "windows_shell": ("", 'spawn("cmd.exe", ["/c", "dir " + req.query.n])'),
    "program": ("", "spawn(req.query.n)"),
}
_NOT_REACHED = {
    "number": (_RUN, "run(Number(req.query.n))"),
    "constant": (_RUN, 'run("a")'),
    "other_argument": (
        'function run(a, b) { exec("ls " + a); console.log(b); }',
        'run("x", req.query.n)',
    ),
    "other_field": (
        'function run({ cmd, name }) { exec("x " + cmd); console.log(name); }',
        'run({ cmd: "ls", name: req.query.n })',
    ),
    "other_field_of_a_variable": (
        'function run(o) { exec("x " + o.cmd); }',
        'const o = { cmd: "ls", name: req.query.n }; run(o)',
    ),
    "field_set_after_the_spread": (
        'function run(o) { exec("x " + o.cmd); }',
        'run({ ...req.body, cmd: "ls" })',
    ),
    "checked_in_the_helper": (
        "function run(a) { if (!/^[a-z]+$/.test(a)) throw new Error(); "
        'exec("ls " + a); }',
        "run(req.query.n)",
    ),
    "checked_by_the_caller": (
        _RUN,
        'if (!["a", "b"].includes(req.query.n)) return; run(req.query.n)',
    ),
    "base_name": (
        'function run(a) { return fs.readFileSync("/d/" + path.basename(a)); }',
        "run(req.query.n)",
    ),
    "name_declared_again_inside": (
        _RUN,
        "function run(a) { return a; } run(req.query.n)",
    ),
    "replaced_function": (
        'let run = (a) => { exec("ls " + a); };\nrun = (a) => a;',
        "run(req.query.n)",
    ),
    "helper_that_returns_a_number": (
        "const pick = (r) => Number(r.query.n);",
        'exec("ls " + pick(req))',
    ),
    "argument_without_a_shell": ("", 'spawn("ls", ["-l", req.query.n])'),
    "argument_of_a_fixed_script": (
        "",
        'spawn("sh", ["-c", "ls \\"$1\\"", "x", req.query.n])',
    ),
    "argument_of_a_script_file": ("", 'spawn("sh", ["run.sh", "-c", req.query.n])'),
    "allowed_program": (
        "",
        'if (!["git", "ls"].includes(req.query.n)) return; spawn(req.query.n, ["a"])',
    ),
}


@pytest.mark.parametrize("case", _REACHED)
def test_request_data_reaches_the_sink(tmp_path, case):
    assert _rules(tmp_path, *_REACHED[case])


@pytest.mark.parametrize("case", _NOT_REACHED)
def test_request_data_does_not_reach_the_sink(tmp_path, case):
    assert _rules(tmp_path, *_NOT_REACHED[case]) == []


def test_the_dangerous_line_is_reported_once_for_two_callers(tmp_path):
    found = _rules(tmp_path, _RUN, "run(req.query.a); run(req.query.b)")

    assert found == [("SKY-D212", 6)]
