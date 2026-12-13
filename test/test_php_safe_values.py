"""Which PHP values are proven safe, and for which uses."""

from __future__ import annotations

import pytest

from skylos.visitors.languages.php import scan_php_file

# use -> (rule, PHP code that uses the value)
_USES = {
    "path": ("SKY-D215", "readfile($x);"),
    "folder": ("SKY-D215", "readfile('/srv/data/' . $x);"),
    "include": ("SKY-D255", "include '/srv/pages/' . $x . '.php';"),
    "ssrf": ("SKY-D216", "$c = curl_init($x); curl_exec($c);"),
    "host": ("SKY-D216", "$c = curl_init('http://' . $x); curl_exec($c);"),
    "cmd": ("SKY-D212", "system('ls ' . $x);"),
    "sql": ("SKY-D211", '$db->query("SELECT * FROM t WHERE n = \'" . $x . "\'");'),
    "sqlnum": ("SKY-D211", "$db->query('SELECT * FROM t WHERE id = ' . $x);"),
    "order": ("SKY-D211", '$db->query("SELECT * FROM t ORDER BY " . $x);'),
    "html": ("SKY-D228", "echo '<b>' . $x . '</b>';"),
}
_ALL = tuple(_USES)
# (how $x is set, code, uses that are safe, uses that stay reported)
_VALUES = [
    ("direct", "$x = $_GET['v'];", (), _ALL),
    ("int_cast", "$x = (int) $_GET['v'];", _ALL, ()),
    ("intval", "$x = intval($_GET['v']);", _ALL, ()),
    ("floatval", "$x = floatval($_GET['v']);", _ALL, ()),
    ("settype", "$x = $_GET['v']; settype($x, 'integer');", _ALL, ()),
    ("plus0", "$x = $_GET['v'] + 0;", _ALL, ()),
    ("abs", "$x = abs($_GET['v']);", _ALL, ()),
    ("min_max", "$x = max(1, min(10, (int) $_GET['v']));", _ALL, ()),
    ("max_one", "$x = max(1, (int) $_GET['v']);", _ALL, ()),
    ("max_raw", "$x = max('a', $_GET['v']);", (), _ALL),
    ("int_then_str", "$n = (int) $_GET['v']; $x = \"$n\";", _ALL, ()),
    ("strval_int", "$x = strval((int) $_GET['v']);", _ALL, ()),
    ("filter_int", "$x = filter_input(INPUT_GET, 'v', FILTER_VALIDATE_INT);", _ALL, ()),
    ("filter_var_int", "$x = filter_var($_GET['v'], FILTER_VALIDATE_INT);", _ALL, ()),
    ("filter_default", "$x = filter_input(INPUT_GET, 'v');", (), _ALL),
    (
        "filter_var_email",
        "$x = filter_var($_GET['v'], FILTER_VALIDATE_EMAIL);",
        (),
        ("sql", "cmd"),
    ),
    ("digit_exit", "$x = $_GET['v']; if (!ctype_digit($x)) { exit; }", _ALL, ()),
    (
        "digit_exit_call",
        "$x = $_GET['v']; if (!ctype_digit($x)) { exit('no'); }",
        _ALL,
        (),
    ),
    ("digit_die", "$x = $_GET['v']; if (!ctype_digit($x)) die('no');", _ALL, ()),
    (
        "digit_throw",
        "$x = $_GET['v']; if (!ctype_digit($x)) { throw new Exception('no'); }",
        _ALL,
        (),
    ),
    ("digit_return", "$x = $_GET['v']; if (!ctype_digit($x)) { return; }", _ALL, ()),
    ("digit_reset", "$x = $_GET['v']; if (!ctype_digit($x)) { $x = '1'; }", _ALL, ()),
    (
        "digit_log",
        "$x = $_GET['v']; if (!ctype_digit($x)) { error_log('bad'); }",
        (),
        _ALL,
    ),
    (
        "digit_other",
        "$x = $_GET['v']; $y = $_GET['w']; if (!ctype_digit($y)) { exit; }",
        (),
        _ALL,
    ),
    ("digit_wrong_way", "$x = $_GET['v']; if (ctype_digit($x)) { exit; }", (), _ALL),
    (
        "digit_rewrite",
        "$x = $_GET['v']; if (!ctype_digit($x)) { exit; } $x = $_GET['w'];",
        (),
        _ALL,
    ),
    (
        "digit_or",
        "$x = $_GET['v']; if (!isset($x) || !ctype_digit($x)) { exit; }",
        _ALL,
        (),
    ),
    ("digit_and", "$x = $_GET['v']; if (!ctype_digit($x) && $on) { exit; }", (), _ALL),
    ("digit_ternary", "$x = ctype_digit($_GET['v']) ? $_GET['v'] : '1';", _ALL, ()),
    (
        "digit_ternary_var",
        "$y = $_GET['v']; $x = ctype_digit($y) ? $y : '1';",
        _ALL,
        (),
    ),
    (
        "digit_ternary_neg",
        "$y = $_GET['v']; $x = !ctype_digit($y) ? '1' : $y;",
        _ALL,
        (),
    ),
    (
        "digit_ternary_bad",
        "$y = $_GET['v']; $x = ctype_digit($y) ? '1' : $y;",
        (),
        _ALL,
    ),
    ("is_numeric", "$x = $_GET['v']; if (!is_numeric($x)) { exit; }", _ALL, ()),
    (
        "alnum",
        "$x = $_GET['v']; if (!ctype_alnum($x)) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_words",
        "$x = $_GET['v']; if (!preg_match('/^[a-z0-9_]+$/i', $x)) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_words_D",
        "$x = $_GET['v']; if (!preg_match('/^[a-z0-9_-]+$/D', $x)) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_words_z",
        "$x = $_GET['v']; if (preg_match('/\\A[a-z]+\\z/', $x) !== 1) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_words_group",
        "$x = $_GET['v']; if (!preg_match('/^(?:asc|desc)$/', $x)) { exit; }",
        _ALL,
        (),
    ),
    (
        "regex_words_altern",
        "$x = $_GET['v']; if (!preg_match('/^(asc|desc)$/i', $x)) { exit; }",
        _ALL,
        (),
    ),
    (
        "regex_words_uuid",
        "$x = $_GET['v']; if (!preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}$/', $x)) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_eq0",
        "$x = $_GET['v']; if (preg_match('/^[a-z]+$/', $x) === 0) { exit; }",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "regex_open",
        "$x = $_GET['v']; if (!preg_match('/[a-z]+/', $x)) { exit; }",
        (),
        _ALL,
    ),
    (
        "regex_openend",
        "$x = $_GET['v']; if (!preg_match('/^[a-z]+/', $x)) { exit; }",
        (),
        _ALL,
    ),
    (
        "regex_multiline",
        "$x = $_GET['v']; if (!preg_match('/^[a-z]+$/m', $x)) { exit; }",
        (),
        _ALL,
    ),
    (
        "regex_dot",
        "$x = $_GET['v']; if (!preg_match('/^.+$/', $x)) { exit; }",
        (),
        _ALL,
    ),
    (
        "regex_altopen",
        "$x = $_GET['v']; if (!preg_match('/^a|b$/', $x)) { exit; }",
        (),
        _ALL,
    ),
    (
        "strip_words",
        "$x = preg_replace('/[^a-z0-9_]/i', '', $_GET['v']);",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "strip_words_plus",
        "$x = preg_replace('/[^a-zA-Z0-9_-]+/', '_', $_GET['v']);",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "strip_W",
        "$x = preg_replace('/\\W/', '', $_GET['v']);",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "strip_D",
        "$x = preg_replace('/\\D/', '', $_GET['v']);",
        ("folder", "include", "cmd", "sql", "sqlnum", "order", "html"),
        (),
    ),
    (
        "strip_one_bad",
        "$x = preg_replace('/[^a-z.\\/;\\'\" <>]/', '', $_GET['v']);",
        (),
        _ALL,
    ),
    (
        "strip_replace_raw",
        "$x = preg_replace('/[^a-z]/', $_GET['w'], $_GET['v']);",
        (),
        _ALL,
    ),
    ("strip_limit", "$x = preg_replace('/[^a-z]/', '', $_GET['v'], 1);", (), _ALL),
    (
        "in_array",
        "$x = $_GET['v']; if (!in_array($x, ['a','b'], true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_pos",
        "$x = $_GET['v']; if (in_array($x, ['a','b'], true) === false) { return; }",
        _ALL,
        (),
    ),
    (
        "in_array_var",
        "$ok = ['a','b']; $x = $_GET['v']; if (!in_array($x, $ok, true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_default",
        "$x = $_GET['v']; if (!in_array($x, ['a','b'], true)) { $x = 'a'; }",
        _ALL,
        (),
    ),
    (
        "in_array_loose",
        "$x = $_GET['v']; if (!in_array($x, ['a','b'])) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_loose_num",
        "$x = $_GET['v']; if (!in_array($x, [0, 1])) { exit; }",
        (),
        ("sql",),
    ),
    (
        "in_array_lower",
        "$x = $_GET['v']; if (!in_array(strtolower($x), ['asc','desc'], true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_assign_lower",
        "$x = strtolower($_GET['v']); if (!in_array($x, ['asc','desc'], true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_tainted_list",
        "$x = $_GET['v']; if (!in_array($x, $_GET['l'], true)) { exit; }",
        (),
        _ALL,
    ),
    (
        "in_array_ternary",
        "$x = in_array($_GET['v'], ['a','b'], true) ? $_GET['v'] : 'a';",
        _ALL,
        (),
    ),
    (
        "in_array_coalesce",
        "$y = $_GET['v'] ?? 'a'; $x = in_array($y, ['a','b'], true) ? $y : 'a';",
        _ALL,
        (),
    ),
    (
        "in_array_const_list",
        "$x = $_GET['v']; if (!in_array($x, self::OK, true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_const_global",
        "$x = $_GET['v']; if (!in_array($x, OK, true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "in_array_keys",
        "$m = ['a'=>1]; $x = $_GET['v']; if (!in_array($x, array_keys($m), true)) { exit; }",
        _ALL,
        (),
    ),
    (
        "key_exists",
        "$m = ['a'=>1,'b'=>2]; $x = $_GET['v']; if (!array_key_exists($x, $m)) { exit; }",
        _ALL,
        (),
    ),
    (
        "isset_key",
        "$m = ['a'=>1,'b'=>2]; $x = $_GET['v']; if (!isset($m[$x])) { exit; }",
        _ALL,
        (),
    ),
    ("lookup", "$m = ['a'=>'x','b'=>'y']; $x = $m[$_GET['v']] ?? 'x';", _ALL, ()),
    ("lookup_var", "$m = ['a'=>'x','b'=>'y']; $k = $_GET['v']; $x = $m[$k];", _ALL, ()),
    ("lookup_const", "$x = self::MAP[$_GET['v']] ?? 'x';", _ALL, ()),
    (
        "lookup_fallback_raw",
        "$m = ['a'=>'x']; $x = $m[$_GET['v']] ?? $_GET['v'];",
        (),
        _ALL,
    ),
    ("lookup_inline", "$x = ['a'=>'x','b'=>'y'][$_GET['v']] ?? 'x';", _ALL, ()),
    ("lookup_tainted_map", "$m = ['a'=>$_GET['w']]; $x = $m['a'];", (), _ALL),
    ("array_search", "$x = array_search($_GET['v'], ['a','b'], true);", _ALL, ()),
    (
        "match",
        "$x = match ($_GET['v']) { 'a' => 'x', 'b' => 'y', default => 'z' };",
        _ALL,
        (),
    ),
    (
        "match_true",
        "$x = match (true) { $_GET['v'] === 'a' => 'x', default => 'z' };",
        _ALL,
        (),
    ),
    (
        "match_default_raw",
        "$x = match ($_GET['v']) { 'a' => 'x', default => $_GET['v'] };",
        (),
        _ALL,
    ),
    (
        "switch",
        "switch ($_GET['v']) { case 'a': $x = 'x'; break; default: $x = 'y'; }",
        _ALL,
        (),
    ),
    (
        "switch_default_raw",
        "switch ($_GET['v']) { case 'a': $x = 'x'; break; default: $x = $_GET['v']; }",
        (),
        _ALL,
    ),
    (
        "switch_same",
        "$x = $_GET['v']; switch ($x) { case 'a': case 'b': break; default: exit; }",
        _ALL,
        (),
    ),
    (
        "if_chain",
        "if ($_GET['v'] === 'a') { $x = 'x'; } elseif ($_GET['v'] === 'b') { $x = 'y'; } else { $x = 'z'; }",
        _ALL,
        (),
    ),
    ("ternary_const", "$x = $_GET['v'] === 'a' ? 'x' : 'y';", _ALL, ()),
    (
        "ternary_desc",
        "$x = strtolower($_GET['v'] ?? '') === 'desc' ? 'DESC' : 'ASC';",
        _ALL,
        (),
    ),
    (
        "equal_exit",
        "$x = $_GET['v']; if ($x !== 'a' && $x !== 'b') { exit; }",
        _ALL,
        (),
    ),
    (
        "equal_exit_or",
        "$x = $_GET['v']; if ($x !== 'a' || $x !== 'b') { exit; }",
        _ALL,
        (),
    ),
    ("equal_loose", "$x = $_GET['v']; if ($x != 'a') { exit; }", _ALL, ()),
    ("not_equal_bad", "$x = $_GET['v']; if ($x === 'a') { exit; }", (), _ALL),
    (
        "basename",
        "$x = basename($_GET['v']);",
        ("folder",),
        ("sql", "cmd", "ssrf", "host", "html"),
    ),
    (
        "basename_inline_ext",
        "$x = basename($_GET['v']) . '.txt';",
        ("folder",),
        ("sql", "cmd", "ssrf", "host", "html"),
    ),
    (
        "pathinfo_name",
        "$x = pathinfo($_GET['v'], PATHINFO_FILENAME);",
        ("folder",),
        ("sql", "cmd", "ssrf", "host", "html"),
    ),
    (
        "pathinfo_dir",
        "$x = pathinfo($_GET['v'], PATHINFO_DIRNAME);",
        (),
        ("path", "folder"),
    ),
    ("dirname", "$x = dirname($_GET['v']);", (), ("path", "folder")),
    (
        "realpath_prefix",
        "$x = realpath('/srv/data/' . $_GET['v']); if ($x === false || strpos($x, '/srv/data/') !== 0) { exit; }",
        ("path",),
        ("cmd", "sql"),
    ),
    (
        "realpath_starts",
        "$x = realpath('/srv/data/' . $_GET['v']); if (!str_starts_with($x, '/srv/data/')) { exit; }",
        ("path",),
        ("cmd", "sql"),
    ),
    (
        "realpath_starts_base",
        "$b = realpath('/srv/data') . DIRECTORY_SEPARATOR; $x = realpath($b . $_GET['v']); if ($x === false || !str_starts_with($x, $b)) { exit; }",
        ("path",),
        ("cmd",),
    ),
    (
        "realpath_strncmp",
        "$b = '/srv/data/'; $x = realpath($b . $_GET['v']); if (strncmp($x, $b, strlen($b)) !== 0) { exit; }",
        ("path",),
        ("cmd",),
    ),
    (
        "realpath_substr",
        "$b = '/srv/data/'; $x = realpath($b . $_GET['v']); if (substr($x, 0, strlen($b)) !== $b) { exit; }",
        ("path",),
        ("cmd",),
    ),
    (
        "realpath_if_pos",
        "$x = realpath('/srv/data/' . $_GET['v']); if (!$x || 0 !== strpos($x, '/srv/data/')) { exit; }",
        ("path",),
        ("cmd",),
    ),
    ("realpath_only", "$x = realpath('/srv/data/' . $_GET['v']);", (), ("path", "cmd")),
    (
        "realpath_log",
        "$x = realpath('/srv/data/' . $_GET['v']); if (strpos($x, '/srv/data/') !== 0) { error_log('x'); }",
        (),
        ("path",),
    ),
    (
        "realpath_not_false",
        "$x = realpath('/srv/data/' . $_GET['v']); if (strpos($x, '/srv/data/') === false) { exit; }",
        (),
        (),
    ),
    (
        "prefix_no_realpath",
        "$x = '/srv/data/' . $_GET['v']; if (strpos($x, '/srv/data/') !== 0) { exit; }",
        (),
        ("path",),
    ),
    (
        "realpath_tainted_base",
        "$x = realpath($_GET['v']); if (strpos($x, $_GET['b']) !== 0) { exit; }",
        (),
        ("path",),
    ),
    (
        "no_dots",
        "$x = $_GET['v']; if (strpos($x, '..') !== false) { exit; }",
        (),
        ("path",),
    ),
    (
        "htmlspecialchars",
        "$x = htmlspecialchars($_GET['v']);",
        ("html",),
        ("path", "cmd", "ssrf", "sqlnum", "order"),
    ),
    (
        "htmlspecialchars_q",
        "$x = htmlspecialchars($_GET['v'], ENT_QUOTES, 'UTF-8');",
        ("html",),
        ("path", "cmd", "ssrf", "order"),
    ),
    (
        "strip_tags",
        "$x = strip_tags($_GET['v']);",
        ("html",),
        ("path", "cmd", "sql", "ssrf"),
    ),
    (
        "escapeshellarg",
        "$x = escapeshellarg($_GET['v']);",
        ("cmd",),
        ("path", "sql", "html"),
    ),
    (
        "real_escape",
        "$x = mysqli_real_escape_string($l, $_GET['v']);",
        ("sql",),
        ("sqlnum", "order", "cmd", "path", "html"),
    ),
    ("pdo_quote", "$x = $db->quote($_GET['v']);", ("sqlnum",), ("cmd", "path", "html")),
    ("addslashes", "$x = addslashes($_GET['v']);", ("sql",), ("sqlnum", "cmd")),
    ("md5", "$x = md5($_GET['v']);", _ALL, ()),
    (
        "sha_file",
        "$x = hash('sha256', $_GET['v']) . '.json';",
        ("path", "folder", "sql", "cmd", "html"),
        (),
    ),
    ("json_encode", "$x = json_encode($_GET['v']);", (), ("path", "sqlnum", "ssrf")),
    (
        "url_fixed_host",
        "$x = 'https://api.example.com/' . $_GET['v'];",
        ("ssrf",),
        ("cmd", "sql"),
    ),
    (
        "url_fixed_host_q",
        "$x = 'https://api.example.com/?q=' . urlencode($_GET['v']);",
        ("ssrf",),
        (),
    ),
    ("url_host_open", "$x = 'https://api.example.com' . $_GET['v'];", (), ("ssrf",)),
    (
        "url_host_check",
        "$x = $_GET['v']; if (parse_url($x, PHP_URL_HOST) !== 'api.example.com') { exit; }",
        ("ssrf",),
        ("cmd", "sql"),
    ),
    (
        "url_host_list",
        "$x = $_GET['v']; if (!in_array(parse_url($x, PHP_URL_HOST), ['api.example.com'], true)) { exit; }",
        ("ssrf",),
        ("cmd", "sql"),
    ),
    (
        "url_host_list_var",
        "$x = $_GET['v']; $h = parse_url($x, PHP_URL_HOST); if (!in_array($h, ['api.example.com'], true)) { exit; }",
        ("ssrf",),
        ("cmd", "sql"),
    ),
    (
        "url_scheme_only",
        "$x = $_GET['v']; if (parse_url($x, PHP_URL_SCHEME) !== 'https') { exit; }",
        (),
        ("ssrf",),
    ),
    ("filter_url", "$x = filter_var($_GET['v'], FILTER_VALIDATE_URL);", (), ("ssrf",)),
    ("bool", "$x = (bool) $_GET['v'];", _ALL, ()),
    ("date_fmt", "$x = date('Y-m-d', strtotime($_GET['v']));", _ALL, ()),
    ("datetime", "$x = (new DateTime($_GET['v']))->format('Y-m-d');", _ALL, ()),
    ("enum_tryfrom", "$x = Status::tryFrom($_GET['v'])?->value ?? 'a';", _ALL, ()),
    ("sprintf_d", "$x = sprintf('%d', $_GET['v']);", _ALL, ()),
    ("sprintf_s", "$x = sprintf('%s', $_GET['v']);", (), _ALL),
    ("number_format", "$x = number_format((float) $_GET['v'], 2);", _ALL, ()),
    ("uniqid", "$x = uniqid() . '.png';", _ALL, ()),
    (
        "array_map_int",
        "$x = implode(',', array_map('intval', $_GET['ids']));",
        _ALL,
        (),
    ),
    ("array_map_trim", "$x = implode(',', array_map('trim', $_GET['ids']));", (), _ALL),
    (
        "array_fill_q",
        "$x = implode(',', array_fill(0, count($_GET['ids']), '?'));",
        _ALL,
        (),
    ),
    ("count", "$x = count($_GET['ids']);", _ALL, ()),
    ("strlen", "$x = strlen($_GET['v']);", _ALL, ()),
    ("foreach_raw", "$x = ''; foreach ($_GET['ids'] as $i) { $x .= $i; }", (), _ALL),
    (
        "foreach_int",
        "$x = ''; foreach ($_GET['ids'] as $i) { $x .= (int) $i; }",
        _ALL,
        (),
    ),
    ("foreach_key", "$x = ''; foreach ($_GET as $k => $i) { $x .= $k; }", (), _ALL),
    ("list_assign", "[$x, $y] = explode(',', $_GET['v']);", (), _ALL),
    ("compact_null", "$x = $_GET['v']; $x = null;", _ALL, ()),
    ("unset", "$x = $_GET['v']; unset($x); $x = 'a';", _ALL, ()),
]
_LAYOUTS = {
    "page": "<?php\n%s\n",
    "method": (
        "<?php\nclass C {\n  const OK = ['a', 'b'];\n  const MAP = ['a' => 'x'];\n"
        "  function f($db, $l, $on) {\n%s\n  }\n}\n"
    ),
}


def _reported_uses(tmp_path, layout: str, code: str, uses: tuple[str, ...]) -> set[str]:
    found = set()
    for use in uses:
        rule, sink = _USES[use]
        path = tmp_path / f"{use}.php"
        path.write_text(_LAYOUTS[layout] % f"{code}\n{sink}", encoding="utf-8")
        if any(f["rule_id"] == rule for f in scan_php_file(str(path), {})[7]):
            found.add(use)
    return found


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize(
    ("code", "safe", "unsafe"),
    [value[1:] for value in _VALUES],
    ids=[value[0] for value in _VALUES],
)
def test_value_is_safe_only_for_its_uses(tmp_path, layout, code, safe, unsafe):
    if layout == "page" and "self::" in code:
        pytest.skip("self:: needs a class")
    assert _reported_uses(tmp_path, layout, code, safe) == set()
    assert _reported_uses(tmp_path, layout, code, unsafe) == set(unsafe)
