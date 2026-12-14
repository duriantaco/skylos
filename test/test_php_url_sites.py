"""Who chooses the site of a URL that PHP code builds."""

from __future__ import annotations

import pytest

from skylos.visitors.languages.php import scan_php_file

_LAYOUTS = {
    "page": "<?php\n%s\n",
    "method": "<?php\nclass C { function f($base, $on, $n, $scheme) {\n%s\n} }\n",
}
# (rule, whether it is reported, PHP code)
_CASES = [
    ("SKY-D216", False, "$b='https://api.a.com/'; curl_init($b . $_GET['x']);"),
    ("SKY-D216", False, "$b='https://api.a.com'; curl_init($b . '/u/' . $_GET['x']);"),
    ("SKY-D216", True, "$b='https://api.a.com'; curl_init($b . $_GET['x']);"),
    ("SKY-D216", False, "$u='https://api.a.com/'; $u .= $_GET['x']; curl_init($u);"),
    ("SKY-D216", True, "$u='https://'; $u .= $_GET['x']; curl_init($u);"),
    ("SKY-D216", True, "$u=''; $u .= $_GET['x']; curl_init($u);"),
    ("SKY-D216", False, "curl_init(API . '/u/' . $_GET['x']);"),
    ("SKY-D216", False, "curl_init(self::API . '/u/' . $_GET['x']);"),
    ("SKY-D216", False, "curl_init($this->base . '/u/' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init($scheme . '://' . $_GET['x']);"),
    ("SKY-D216", False, "curl_init($scheme . '://a.com/' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init($scheme . '://a.' . $_GET['x'] . '/x');"),
    ("SKY-D216", True, "curl_init($_GET['x'] . '/u');"),
    ("SKY-D216", True, "curl_init('http://' . $_GET['x'] . '/u');"),
    ("SKY-D216", False, "curl_init('a.com/' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init('http:/' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init('http:' . $_GET['x']);"),
    ("SKY-D216", False, "curl_init('https://a.com/?u=' . $_GET['x']);"),
    ("SKY-D216", False, "curl_init($base . '?u=' . $_GET['x']);"),
    ("SKY-D216", True, "$u=$on ? $_GET['x'] : 'https://a.com/'; curl_init($u);"),
    (
        "SKY-D216",
        False,
        "curl_init($on ? 'https://a.com/' . $_GET['x'] : 'https://b.com/' . $_GET['x']);",
    ),
    ("SKY-D216", True, "curl_init($_GET['x'] ?? 'https://a.com/');"),
    ("SKY-D216", True, "$u=$_GET['x']; $u .= '/a'; curl_init($u);"),
    ("SKY-D216", True, "$b='https://a.com/'; $b=$_GET['x']; curl_init($b);"),
    (
        "SKY-D216",
        True,
        "$b='https://a.com/'; if ($on) $b=''; curl_init($b . $_GET['x']);",
    ),
    (
        "SKY-D216",
        False,
        "$b='https://a.com/'; if ($on) $b='https://b.com/'; curl_init($b . $_GET['x']);",
    ),
    (
        "SKY-D216",
        False,
        "$u='https://a.com/v1'; if ($on) { $u .= '/x/'; } $u .= '?a=' . $_GET['x']; curl_init($u);",
    ),
    ("SKY-D216", False, "$u=\"https://a.com/v1/{$_GET['x']}\"; curl_init($u);"),
    ("SKY-D216", True, "$u=sprintf('http://%s/a', $_GET['x']); curl_init($u);"),
    ("SKY-D216", False, "$u=sprintf('http://a.com/%s', $_GET['x']); curl_init($u);"),
    ("SKY-D216", False, "$u=sprintf('%s/a/%s', BASE, $_GET['x']); curl_init($u);"),
    ("SKY-D216", True, "curl_init('user@' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init('http://a.com@' . $_GET['x']);"),
    ("SKY-D216", True, "curl_init('http://a.com:80' . $_GET['x']);"),
    (
        "SKY-D230",
        False,
        "$u='admin.php'; if ($n) { $u .= '?' . implode('&', [$_GET['p']]); } header('Location: ' . $u);",
    ),
    (
        "SKY-D230",
        False,
        "$u=root().'admin.php?p=1'; $u .= '&a=' . $_GET['x']; header('Location: ' . $u);",
    ),
    ("SKY-D230", False, "$u='a.php?x='; $u .= $_GET['x']; header('Location: ' . $u);"),
    ("SKY-D230", True, "$u=''; $u .= $_GET['x']; header('Location: ' . $u);"),
    (
        "SKY-D230",
        False,
        "header('Location: ' . (empty($_GET['x']) ? home() : root() . $_GET['x']));",
    ),
    (
        "SKY-D230",
        True,
        "header('Location: ' . (empty($_GET['x']) ? '/' : $_GET['x']));",
    ),
    ("SKY-D230", True, "$u=$_GET['x']; if (!$u) $u='/'; header('Location: ' . $u);"),
    ("SKY-D230", False, "$u='/a/' . $_GET['x']; header('Location: ' . $u);"),
    ("SKY-D230", True, "$u='https://'; $u .= $_GET['x']; header('Location: ' . $u);"),
    ("SKY-D230", False, "$u=$base . $_GET['x']; header('Location: ' . $u);"),
    ("SKY-D230", True, "$u=$_GET['x'] . '/a'; header('Location: ' . $u);"),
    ("SKY-D230", False, "header('Location: ' . strtok($_GET['x'], '?') . '/x');"),
    ("SKY-D230", True, "header('Location: ' . trim($_GET['x']));"),
    ("SKY-D230", False, "$u=strtolower('A/' . $_GET['x']); header('Location: ' . $u);"),
    ("SKY-D230", False, "header('Location: ' . '/' . ltrim($_GET['x'], '/'));"),
    ("SKY-D230", True, "header('Location: ' . $u=$_GET['x']);"),
    ("SKY-D230", True, "header('Location: ' . ($_GET['x']));"),
    ("SKY-D230", True, "header(\"Location: {$_GET['x']}\");"),
    ("SKY-D230", True, 'header("Location: $_GET[x]");'),
]


def _rules(tmp_path, source: str) -> set[str]:
    path = tmp_path / "page.php"
    path.write_text(source, encoding="utf-8")
    return {finding["rule_id"] for finding in scan_php_file(str(path), {})[7]}


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize(("rule", "reported", "code"), _CASES)
def test_site_of_a_built_url(tmp_path, layout, rule, reported, code):
    assert (rule in _rules(tmp_path, _LAYOUTS[layout] % code)) is reported


# Each one changes $b, which starts as a fixed address, in an indirect way.
_INDIRECT_CHANGES = {
    "foreach": "foreach ($_GET['l'] as $b) { curl_init($b); }",
    "foreach-key": "foreach ($_GET as $b => $v) { curl_init($b); }",
    "foreach-unknown": "foreach ($on as $b) {} curl_init($b . $_GET['x']);",
    "list": "[$b] = $on; curl_init($b . $_GET['x']);",
    "next-foreach-turn": "foreach ($on as $i) { curl_init($b . $_GET['x']); $b=''; }",
    "next-while-turn": "while ($on) { curl_init($b . $_GET['x']); $b=''; }",
    "next-do-turn": "do { curl_init($b . $_GET['x']); $b=''; } while ($on);",
    "next-for-turn": "for ($i=0;$i<3;$i++) { curl_init($b . $_GET['x']); $b=''; }",
    "catch": "try { run(); } catch (E $b) {} curl_init($b . $_GET['x']);",
    "written-by-builtin": "preg_match('/a/', $on, $b); curl_init($b . $_GET['x']);",
    "closure": "$f=function() use (&$b) { $b=''; }; $f(); curl_init($b . $_GET['x']);",
    "reference": "$r=&$b; $r=''; curl_init($b . $_GET['x']);",
    "global": "global $b; curl_init($b . $_GET['x']);",
    "unset": "unset($b); curl_init($b . $_GET['x']);",
    "variable-name": "$$on=''; curl_init($b . $_GET['x']);",
    "extract": "extract($on); curl_init($b . $_GET['x']);",
}


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize("change", _INDIRECT_CHANGES)
def test_fixed_address_ends_with_an_indirect_change(tmp_path, layout, change):
    code = "$b='https://a.com/'; " + _INDIRECT_CHANGES[change]
    assert "SKY-D216" in _rules(tmp_path, _LAYOUTS[layout] % code)


def test_fixed_address_ends_when_a_function_of_the_file_writes_it(tmp_path):
    source = (
        "<?php\nfunction load(&$to) { $to=''; }\n"
        "$b='https://a.com/'; load($b); curl_init($b . $_GET['x']);"
    )
    assert "SKY-D216" in _rules(tmp_path, source)


@pytest.mark.parametrize("layout", _LAYOUTS)
@pytest.mark.parametrize(
    "loop",
    [
        "foreach ($on as $i) { curl_init($b . $_GET['x']); }",
        "while ($on) { $c=''; curl_init($b . $_GET['x']); }",
        "for ($i=0;$i<3;$i++) { curl_init($b . $i . $_GET['x']); }",
        "foreach ($on as $i) { $b .= $i; curl_init($b . $_GET['x']); }",
    ],
)
def test_fixed_address_stays_fixed_in_a_loop(tmp_path, layout, loop):
    code = "$b='https://a.com/'; " + loop
    assert "SKY-D216" not in _rules(tmp_path, _LAYOUTS[layout] % code)


_REFERENCES = """<?php
class Box {
    public static function &shared(array &$to, &...$rest) { $to = $_GET; return $to; }
    public function run($db, $name) {
        global $base; static $seen = 1;
        $make = function &($a) use (&$base) { $base = $a; return $a; };
        $short = fn &(&$b) => $b;
        foreach ($_GET /* all */ as $key => &$value) { $base .= $key; $seen++; }
        for ($i = 0; $i < 3; $i++) { $url = "https://a.com/$i"; unset($url); }
        try { $this->$name($value); self::shared($base); } catch (E | F) { } catch (E $e) { }
        [$one, 'k' => [$two]] = $_POST; $$name = $one; extract($two);
        $db->query("SELECT * FROM t WHERE n = '" . $_GET['n'] . "'");
    }
}
function &load($id) { return $GLOBALS[$id]; }
"""


def test_reference_returning_functions_are_read(tmp_path):
    assert "SKY-D211" in _rules(tmp_path, _REFERENCES)


def test_unfinished_code_does_not_stop_the_scan(tmp_path):
    for end in range(0, len(_REFERENCES), 3):
        _rules(tmp_path, _REFERENCES[:end])
        _rules(tmp_path, "<?php " + _REFERENCES[end:])
