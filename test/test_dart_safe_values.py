"""Which Dart values can carry chosen text into a dangerous call.

Every case hands one value to a shell, a file path and an HTTP request. The
safe shapes sit next to look-alikes that are still injectable.
"""

from __future__ import annotations

import pytest

from skylos.visitors.languages.dart import scan_dart_file

pytest.importorskip(
    "tree_sitter_dart_orchard", reason='needs the optional "skylos[dart]" extra'
)

_COMMAND, _PATH, _URL = "SKY-D212", "SKY-D215", "SKY-D216"
_EVERY = {_COMMAND, _PATH, _URL}
_HEADER = """
import 'dart:io';
import 'package:http/http.dart' as http;

const allowed = {'a', 'b'};
const columns = {'a': 'name', 'b': 'age'};
const base = 'https://api.example.com';
const scheme = 'https';
class Own { static const names = ['a', 'b']; static var open = ['a', 'b']; }
"""
_SINKS = """
  await Process.run('sh', ['-c', x]);
  print(File('/srv/$x').readAsStringSync());
  await http.get(Uri.parse(x));
"""


@pytest.fixture
def rules(tmp_path):
    def run(body, items=""):
        """The rules that report ``x``. ``SINKS`` marks where it is used; by
        default that is the end of the function."""
        if "SINKS" not in body and "File(" not in body and "http." not in body:
            body += "\nSINKS"
        source = (
            f"{_HEADER}{items}\n"
            "Future<String?> handle(String path, String name) async {\n"
            f"{body.replace('SINKS', _SINKS)}\nreturn null;\n}}\n"
        )
        file = tmp_path / "main.dart"
        file.write_text(source, encoding="utf-8")
        return {f["rule_id"] for f in scan_dart_file(str(file), {})[7]} & _EVERY

    return run


_GUARD = "if (!allowed.contains(x)) return null;\n"
_CHECKED = "var x = path;\n" + _GUARD

_SAFE = {
    "allowlist_return": _CHECKED,
    "allowlist_inside": "final x = path; if (allowed.contains(x)) { SINKS }",
    "allowlist_throws": "final x = path; if (!allowed.contains(x)) throw 'no';",
    "allowlist_and": (
        "final x = path; if (allowed.contains(x) && name.isEmpty) { SINKS }"
    ),
    "allowlist_else_returns": (
        "final x = path; if (allowed.contains(x)) { print('ok'); } else { return null; }"
    ),
    "allowlist_in_class": "final x = path; if (!Own.names.contains(x)) return null;",
    "allowlist_local": (
        "final x = path; final list = ['a', 'b']; if (!list.contains(x)) return null;"
    ),
    "allowlist_skips_loop_item": (
        "for (var i = 0; i < 3; i++)"
        " { final x = path; if (!allowed.contains(x)) continue; SINKS }"
    ),
    "equal_to_constant": "final x = path; if (x != 'a') return null;",
    "conditional_checked": "final x = allowed.contains(path) ? path : 'b';",
    "conditional_and_checked": (
        "final x = name.isEmpty && allowed.contains(path) ? path : 'b';"
    ),
    "conditional_constants": "final x = path == 'z' ? 'a' : 'b';",
    "comparison": "final x = path.length > 3;",
    "switch_constants": (
        "String x; switch (path) { case 'a': x = 'b'; break; default: x = 'c'; }"
    ),
    "switch_rejects": (
        "final x = path;"
        " switch (x) { case 'a': case 'b': break; default: return null; }"
    ),
    "switch_expression": "final x = switch (path) { 'a' || 'b' => path, _ => 'c' };",
    "map_default": "final x = columns[path] ?? 'name';",
    "map_not_null": "final x = columns[path]!;",
    "first_where": (
        "final x = allowed.firstWhere((a) => a == path, orElse: () => 'a');"
    ),
    "number": "final x = int.parse(path).toString();",
    "number_default": "final x = int.tryParse(path) ?? 0;",
    "checked_then_built": _CHECKED + "x = '/data/$x';",
    "checked_before_both_operators": (
        "final x = path;"
        " if (allowed.contains(x) && name.isEmpty || x == 'a') { SINKS }"
    ),
}


@pytest.mark.parametrize("body", _SAFE.values(), ids=_SAFE.keys())
def test_value_without_chosen_text_is_quiet(body, rules):
    assert rules(body) == set()


_UNSAFE = {
    "set_in_branch": "var x = 'a'; if (name.isEmpty) x = path;",
    "set_before_exception": (
        "var x = 'a'; try { x = path; run(); x = 'b'; } catch (e) { print(e); }"
    ),
    "set_before_break": (
        "var x = 'a'; while (true) { x = path; if (name.isEmpty) break; x = 'b'; }"
    ),
    "check_only_logs": "final x = path; if (!allowed.contains(x)) { print('no'); }",
    "failing_branch": "final x = path; if (!allowed.contains(x)) { SINKS }",
    "or_instead_of_and": (
        "final x = path; if (allowed.contains(x) || name.isEmpty) { SINKS }"
    ),
    "and_before_or": (
        "final x = path;"
        " if (allowed.contains(x) && name.isEmpty || name == 'a') { SINKS }"
    ),
    "and_return": (
        "final x = path; if (!allowed.contains(x) && name.isEmpty) return null;"
    ),
    "check_in_assert": "final x = path; assert(allowed.contains(x));",
    "check_in_function": (
        "final x = path; void check() { if (!allowed.contains(x)) return; } check();"
    ),
    "check_of_other_variable": (
        "final x = path; if (!allowed.contains(name)) return null;"
    ),
    "check_ignores_case": (
        "final x = path; if (!allowed.contains(x.toLowerCase())) return null;"
    ),
    "text_contains": "final x = path; if (!'abc'.contains(x)) return null;",
    "reassigned": _CHECKED + "x = name;",
    "reassigned_in_branch": _CHECKED + "if (name.isEmpty) { x = name; }",
    "reassigned_in_loop": _CHECKED + "for (var i = 0; i < 3; i++) { SINKS x = name; }",
    "reassigned_by_function": _CHECKED + "void f() { x = name; } f();",
    "grown": _CHECKED + "x += name;",
    "list_from_request": (
        "final x = path; final list = [name]; if (!list.contains(x)) return null;"
    ),
    "list_grown": (
        "final x = path; final list = ['a']; list.add(name);"
        " if (!list.contains(x)) return null;"
    ),
    "list_grown_by_cascade": (
        "final x = path; final list = ['a']; list..add(name);"
        " if (!list.contains(x)) return null;"
    ),
    "list_grown_through_alias": (
        "final x = path; final list = ['a']; final other = list; other.add(name);"
        " if (!list.contains(x)) return null;"
    ),
    "list_shadows_constant": (
        "final x = path; final allowed = name.split(',');"
        " if (!allowed.contains(x)) return null;"
    ),
    "list_can_be_replaced": (
        "final x = path; if (!Own.open.contains(x)) return null;"
    ),
    "conditional_other_side": "final x = allowed.contains(path) ? 'b' : path;",
    "conditional_or_checked": (
        "final x = name.isEmpty || allowed.contains(path) ? path : 'b';"
    ),
    "conditional_and_or_checked": (
        "final x = allowed.contains(path) && name.isEmpty || name == 'a' ? path : 'b';"
    ),
    "conditional_after_or": "final x = name.isEmpty || path.isEmpty ? path : 'b';",
    "switch_default_returns_input": (
        "String x; switch (path) { case 'a': x = 'b'; break; default: x = path; }"
    ),
    "switch_without_default": (
        "final x = path; switch (x) { case 'a': return null; }"
    ),
    "switch_expression_input": "final x = switch (path) { 'a' => 'b', _ => path };",
    "switch_expression_binding": "final x = switch (path) { 'a' => 'b', var p => p };",
    "case_binding": "if (path case final x) { SINKS }",
    "map_default_input": "final x = columns[path] ?? path;",
    "map_with_chosen_value": "final map = {'a': name}; final x = map[path] ?? 'b';",
    "map_changed": (
        "final map = {'a': 'b'}; map['b'] = name; final x = map[path] ?? 'b';"
    ),
    "first_where_fallback": (
        "final x = allowed.firstWhere((a) => a == path, orElse: () => path);"
    ),
    "number_or_input": "final x = int.tryParse(path)?.toString() ?? path;",
    "number_to_character": "final x = String.fromCharCode(int.parse(path));",
    "number_selects_text": "final x = name.split(',')[int.parse(path)];",
    "adjacent_strings": "final x = 'a' 'b$path';",
    "joined": "final x = [path, 'a'].join('/');",
    "open_host": "final x = 'https://$name/items';",
    "host_suffix": "final x = 'https://api.$name';",
    "host_after_user": "final x = 'https://api.example.com@$name';",
    "constant_base_without_slash": "final x = '$base$name';",
    "constant_scheme": "final x = '$scheme://$name/a';",
}


@pytest.mark.parametrize("body", _UNSAFE.values(), ids=_UNSAFE.keys())
def test_value_with_chosen_text_is_reported(body, rules):
    assert rules(body) == _EVERY


def test_class_named_like_a_number_proves_nothing(rules):
    own = "class int { static String parse(String s) => s; }"
    assert rules("final x = int.parse(path);", own) == _EVERY


@pytest.mark.parametrize(
    "value, expected",
    [
        ("'https://api.example.com/items/$name'", {_COMMAND, _PATH}),
        ("'$base/items/$name'", {_COMMAND, _PATH}),
        ("base + '/items/' + name", {_COMMAND, _PATH}),
        ("'http://${int.parse(path)}/'", {_URL}),
        ("'https://api.example.com/${int.parse(path)}'", set()),
    ],
)
def test_fixed_host_and_number_only_matter_to_some_rules(value, expected, rules):
    assert rules(f"final x = {value};") == expected


@pytest.mark.parametrize(
    "statement, expected",
    [
        ("await http.post(Uri.parse('https://a.example'), body: {'p': path});", set()),
        ("await http.post(Uri.parse(path), body: {'p': name});", {_URL}),
        ("await File('/srv/a').writeAsString(path);", set()),
        ("await File(path).writeAsString(name);", {_PATH}),
        ("print('${File(path).lengthSync()}');", {_PATH}),
        ("final f = name.isEmpty ? File(path) : null;", {_PATH}),
        ("final f = new File(path);", {_PATH}),
        ("final f = path.split(',').map((p) => File(p));", {_PATH}),
        ("path.split(',').forEach((p) { File(p); });", {_PATH}),
        ("final f = allowed.map((p) => File(p));", set()),
        ("final f = http.get(Uri.parse('https://a.example/path'));", set()),
    ],
)
def test_only_the_argument_that_matters_is_checked(statement, expected, rules):
    assert rules(statement) == expected


def test_statement_in_a_closure_is_reported_once(tmp_path):
    file = tmp_path / "main.dart"
    file.write_text(
        "import 'dart:io';\n"
        "Future<void> save(String path) {\n"
        "  return pool.withResource(() async {\n"
        "    await File(path).create();\n"
        "  });\n}\n",
        encoding="utf-8",
    )
    findings = scan_dart_file(str(file), {})[7]
    assert [(f["rule_id"], f["line"]) for f in findings] == [(_PATH, 4)]
