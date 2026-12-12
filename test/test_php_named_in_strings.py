"""PHP reaches functions, methods and classes through strings and inheritance."""

import json
import logging

import pytest

pytest.importorskip("tree_sitter_php")

from skylos.analyzer import analyze


def unused(folder):
    logging.getLogger("Skylos").setLevel(logging.WARNING)
    report = json.loads(analyze(str(folder), conf=60, grep_verify=True))
    return {
        item["name"].rsplit(".", 1)[-1]
        for kind in ("functions", "classes", "variables")
        for item in report[f"unused_{kind}"]
    }


def scan(tmp_path, source, **files):
    (tmp_path / "app.php").write_text(f"<?php\n{source}\n", encoding="utf-8")
    for name, text in files.items():
        (tmp_path / f"{name}.php").write_text(f"<?php\n{text}\n", encoding="utf-8")
    return unused(tmp_path)


FUNCTIONS = "function kept($v = 1) { return $v; }\nfunction idle($v = 1) { return $v; }\n"


@pytest.mark.parametrize(
    "use",
    [
        "add_action('init', 'kept');",
        'add_action("init", "kept", 10, 2);',
        "echo implode(array_map('kept', [1]));",
        "echo implode(array_map('\\\\kept', [1]));",
        "spl_autoload_register('kept');",
        "$hooks = ['save' => 'kept']; foreach ($hooks as $hook) { $hook(); }",
        "$act = 'ke' . 'pt'; $act();",
        "call_user_func('KEPT');",
        "kept(...);",
    ],
)
def test_a_function_named_by_a_string_is_used(tmp_path, use):
    assert scan(tmp_path, FUNCTIONS + use) == {"idle"}


@pytest.mark.parametrize(
    "use",
    [
        "echo 'the idle function is gone';",
        "echo 'idle()';",
        "// add_action('init', 'idle');",
    ],
)
def test_text_about_a_function_does_not_use_it(tmp_path, use):
    assert "idle" in scan(tmp_path, FUNCTIONS + "kept();\n" + use)


def test_the_guard_around_a_declaration_does_not_use_it(tmp_path):
    source = (
        "if (!function_exists('idle')) { function idle() { return 1; } }\n"
        "if (!class_exists('Idle_Box')) { class Idle_Box {} }\n"
    )
    assert scan(tmp_path, source) == {"idle", "Idle_Box"}


def test_a_function_that_prints_its_own_name_is_not_used(tmp_path):
    assert scan(tmp_path, "function idle() { error_log('idle'); }") == {"idle"}


def test_namespaced_names_match_exactly(tmp_path):
    source = (
        "namespace App;\nfunction one() {}\nfunction two() {}\nfunction idle() {}\n"
        "add_action('a', 'App\\\\one');\nadd_action('b', __NAMESPACE__ . '\\\\two');\n"
        "add_action('c', 'idle');"
    )
    assert scan(tmp_path, source) == {"idle"}


def methods(use, extra=""):
    return (
        "class Box {\n  private function kept($v = 1) { return $v; }\n"
        "  private static function idle($v = 1) { return $v; }\n"
        f"  public function go($items, $name = '') {{ {use} }}\n{extra}}}\n"
        "(new Box())->go([1]);"
    )


@pytest.mark.parametrize(
    "use",
    [
        "usort($items, [$this, 'kept']);",
        "usort($items, array($this, 'kept'));",
        "usort($items, array(&$this, 'kept'));",
        "usort($items, [self::class, 'kept']);",
        "usort($items, [static::class, 'kept']);",
        "usort($items, [__CLASS__, 'kept']);",
        "usort($items, ['Box', 'kept']);",
        "usort($items, 'Box::kept');",
        "usort($items, 'self::kept');",
        "usort($items, [$this, $name ? 'kept' : 'strlen']);",
        "usort($items, $this->kept(...));",
        "$steps = ['a' => 'kept']; foreach ($steps as $step) { $this->$step(); }",
        "$steps = ['a' => 'kept']; call_user_func([$this, $steps['a']]);",
        "$this->{'ke' . $name}();",
        "$this->{\"{$name}pt\"}();",
        "$step = 'k' . $name . 'pt'; $this->$step();",
        "(new ReflectionMethod($this, 'kept'))->invoke($this);",
    ],
)
def test_a_method_named_by_a_string_is_used(tmp_path, use):
    assert scan(tmp_path, methods(use)) == {"idle"}


@pytest.mark.parametrize(
    "use",
    [
        "return ['idle' => 1];",
        "return 'idle';",
        "return $this->labels['idle'] . 'x';",
        "return ['Other', 'idle'];",
    ],
)
def test_a_string_without_dynamic_calls_does_not_use_a_method(tmp_path, use):
    found = scan(tmp_path, methods(use, "public function all() { $this->kept(); }\n"))
    assert "idle" in found


def test_a_callback_named_only_by_dead_code_is_dead(tmp_path):
    source = (
        "class Box {\n  public function go($items) { usort($items, [$this, 'first']); }\n"
        "  private function first($a, $b) { usort($a, [$this, 'second']); return 1; }\n"
        "  private function second($a, $b) { return 1; }\n"
        "  private function idle($items) { usort($items, [$this, 'helper']); }\n"
        "  private function helper($a, $b) { return 1; }\n}\n(new Box())->go([1]);"
    )
    assert scan(tmp_path, source) == {"idle", "helper"}


def test_tests_can_reach_a_private_method_by_name(tmp_path):
    use = "$this->invokeMethod(new Box(), 'kept');"
    assert scan(tmp_path, methods("return 1;"), helper=use) == {"idle"}


@pytest.mark.parametrize(
    "use",
    [
        "$map = ['a' => 'Mail_Report']; return new $map['a']();",
        "register_widget('Mail_Report');",
        "$class = 'Mail_' . $type; return new $class();",
        "$class = \"{$type}_Report\"; return new $class();",
    ],
)
def test_a_class_named_by_a_string_is_used(tmp_path, use):
    source = (
        "class Mail_Report { public $a = 1; }\nclass Idle { public $a = 1; }\n"
        f"function make($type) {{ {use} }}\nmake('x');"
    )
    assert scan(tmp_path, source) == {"Idle"}


def test_a_computed_class_is_looked_up_in_its_namespace(tmp_path):
    source = (
        "namespace App;\nfunction make($t) { $c = 'App\\\\Jobs\\\\' . $t; return new $c(); }\n"
        "make('x');"
    )
    found = scan(
        tmp_path,
        source,
        job="namespace App\\Jobs;\nclass Mail { public $a = 1; }",
        other="namespace App\\Jobs\\Old;\nclass Fax { public $a = 1; }",
    )
    assert found == {"Fax"}


PARENT = (
    "abstract class Base {\n  const SLUG = 'base';\n  const IDLE = 1;\n"
    "  public function slug() { return static::SLUG; }\n}\n"
)


def test_late_static_binding_reads_the_childs_constant(tmp_path):
    source = (
        PARENT + "class Child extends Base { const SLUG = 'c'; const SPARE = 2; }\n"
        "class Grandchild extends Child { const SLUG = 'g'; }\n"
        "class Stranger { const SLUG = 's'; }\n"
        "echo (new Grandchild())->slug(), (new Stranger()) ? 1 : 2;"
    )
    report = scan(tmp_path, source)
    assert report == {"IDLE", "SPARE", "SLUG"}
    names = json.loads(analyze(str(tmp_path), conf=60))["unused_variables"]
    lines = [item["line"] for item in names if item["name"].endswith("SLUG")]
    assert lines == [9]


def test_self_reads_only_its_own_constant(tmp_path):
    source = (
        PARENT.replace("static::SLUG", "self::SLUG")
        + "class Child extends Base { const SLUG = 'c'; }\necho (new Child())->slug();"
    )
    assert scan(tmp_path, source) == {"IDLE", "SLUG"}


def test_the_supplier_of_a_type_can_find_its_classes(tmp_path):
    source = (
        "use Acme\\Sniffs\\Sniff;\nclass Spacing implements Sniff {}\n"
        "abstract class Local {}\nclass Plain extends Local {}\n"
        "class Failure extends \\RuntimeException {}\nclass Alone {}\n"
    )
    assert scan(tmp_path, source) == {"Plain", "Failure", "Alone"}


def test_framework_base_keeps_a_class_only_when_it_can_be_built(tmp_path):
    source = (
        "<?php\nnamespace App;\nuse Vendor\\Widget;\n"
        "class Clock extends Widget { public function draw() { return 1; } }\n"
        "abstract class Shape extends Widget { public function draw() { return 1; } }\n"
        "abstract class Panel extends Widget { public function draw() { return 1; } }\n"
        "class SidePanel extends Panel { public function draw() { return 2; } }\n"
    )
    (tmp_path / "widgets.php").write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), conf=60, grep_verify=True))
    names = {item["full_name"] for item in result["unused_classes"]}
    assert names == {"App.Shape"}
