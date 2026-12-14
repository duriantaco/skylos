import json

import pytest

from skylos.analyzer import analyze


def _scan(tmp_path, source, **options):
    module = tmp_path / "operations.py"
    module.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), **options))
    assert not result.get("analysis_errors")
    return {
        (item["simple_name"], item["line"])
        for section in ("unused_imports", "unused_functions")
        for item in result.get(section, [])
        if item["file"].endswith("operations.py")
    }


@pytest.mark.parametrize("grep_verify", [True, False])
def test_importer_reads_last_definition_and_its_import(tmp_path, grep_verify):
    (tmp_path / "main.py").write_text(
        "from operations import load\nprint(load())\n", encoding="utf-8"
    )
    found = _scan(
        tmp_path,
        "from collections import deque\n"
        "from typing import Optional\n"
        "def load(limit: Optional[int] = None):\n"
        "    return []\n"
        "from collections import deque\n"
        "from typing import Optional\n"
        "def load(limit: Optional[int] = None):\n"
        "    return deque(maxlen=limit)\n",
        grep_verify=grep_verify,
    )
    assert found == {("deque", 1), ("load", 3)}


@pytest.mark.parametrize(
    "body",
    [
        "def work(): pass\nsaved = work\ndef work(): pass\nsaved(); work()",
        "def work(): pass\nwork()\ndef work(): pass\nwork()",
        "def work(): pass\ndef work(original=work): return original()\nwork()",
        "@register\ndef work(): pass\ndef work(): pass\nwork()",
        "def work(): pass\n@register\ndef work(): pass\nwork()",
        "if flag:\n    def work(): pass\nelse:\n    def work(): pass\nwork()",
        "import math\nprint(math.pi)\nimport math\nprint(math.pi)",
        "import math as a\nimport math as b\nprint(a.pi,b.pi)",
        "import math\nif flag:\n    import math\nprint(math.pi)",
        "import math\ndef work(value=math.pi): return value\nimport math\nprint(work(),math.pi)",
        "import math\nexec(code)\nimport math\nprint(math.pi)",
        "def work(): pass\nimport extension\ndef work(): pass\nwork()\nprint(extension)",
    ],
)
def test_observable_or_conditional_bindings_stay_live(tmp_path, body):
    assert _scan(tmp_path, body + "\n") == set()


def test_suppression_applies_only_to_the_matching_binding(tmp_path):
    assert _scan(
        tmp_path,
        "import math  # noqa: F401 - initialization belongs to this statement\n"
        "import math\n",
    ) == {("math", 2)}


def test_custom_subscription_can_observe_earlier_function(tmp_path):
    assert (
        _scan(
            tmp_path,
            "class Hook:\n"
            "    def __class_getitem__(cls, key): return work()\n"
            "def work(): return str\n"
            "def work(value: Hook[int]): return value\n"
            "work(1)\n",
        )
        == set()
    )


def test_project_module_shadows_stdlib_import(tmp_path):
    (tmp_path / "calendar.py").write_text(
        "from operations import work\nwork()\n", encoding="utf-8"
    )
    assert (
        _scan(
            tmp_path,
            "def work(): pass\nimport calendar\ndef work(): pass\nwork()\nprint(calendar)\n",
        )
        == set()
    )


def test_subscription_can_hash_a_user_defined_type(tmp_path):
    assert not _scan(
        tmp_path,
        "class Meta(type):\n"
        "    def __hash__(cls):\n"
        "        global saved\n"
        "        saved = work\n"
        "        return 1\n"
        "class Token(metaclass=Meta): pass\n"
        "from typing import List\n"
        "def work(): return 1\n"
        "def consume(value=List[Token]): return value\n"
        "def work(): return 2\n"
        "print(saved(), work(), consume())\n",
    )


def test_effectful_import_is_not_split(tmp_path):
    assert not _scan(tmp_path, "import readline\nimport rlcompleter\nimport readline\n")


def test_repeated_import_on_same_line_as_capture(tmp_path):
    found = _scan(
        tmp_path,
        "import math\n"
        "def work(): return 1\n"
        "import math; saved = work\n"
        "def work(): return 2\n"
        "print(saved(), work(), math)\n",
    )
    assert ("work", 2) not in found


@pytest.mark.parametrize("grep_verify", [True, False])
def test_import_used_only_before_script_guard(tmp_path, grep_verify):
    assert _scan(
        tmp_path,
        "import math\n"
        "print(math.pi)\n"
        "if __name__ == '__main__':\n"
        "    import math, json\n"
        "    print(json.loads('1'))\n",
        grep_verify=grep_verify,
    ) == {("math", 4)}


@pytest.mark.parametrize(
    ("before", "inside", "after"),
    [
        ("", "print(math)", ""),
        ("", "pass", "print(math)"),
        ("def f(): return math.pi", "print(f())", ""),
        ("f = lambda: math.pi", "print(f())", ""),
        ("f = (math.pi for _ in range(2))", "print(next(f))", ""),
        ("", "print(globals()[key])", ""),
        ("__all__ = ['math']", "pass", ""),
        ("x: 'math.pi'", "pass", ""),
        ("x: math.pi", "pass", ""),
        ("math = 5", "pass", ""),
        ("del math", "pass", ""),
        ("", "pass", "print('math' in locals())"),
        ("__lazy_modules__ = ['math']", "pass", ""),
    ],
)
def test_guarded_reimport_may_be_observed(tmp_path, before, inside, after):
    result = _scan(
        tmp_path,
        "import math\n"
        "print(math.pi)\n"
        f"{before}\n"
        "if __name__ == '__main__':\n"
        "    import math\n"
        f"    {inside}\n"
        f"{after}\n",
    )
    assert not any(name == "math" for name, _line in result)


@pytest.mark.parametrize(
    "source",
    [
        "import math\nprint(math)\nif __name__ == '__main__':\n    import math as math",
        "import math\nprint(math)\nif __name__ == '__main__':\n    import math as target\n    print(target)",
        "import math\nprint(math)\nif __name__ == '__main__':\n    import math; print(math)",
        "import math\nprint(math)\nif __name__ == '__main__':\n    import math  # noqa: F401 - register before the CLI starts",
        "import readline\nprint(readline)\nif __name__ == '__main__':\n    import readline",
    ],
)
def test_script_import_aliases_effects_and_suppression(tmp_path, source):
    assert not _scan(tmp_path, source + "\n")


def test_script_import_project_shadow(tmp_path):
    (tmp_path / "calendar.py").write_text("print('loaded')\n", encoding="utf-8")
    assert not _scan(
        tmp_path,
        "import calendar\nprint(calendar)\nif __name__ == '__main__':\n    import calendar\n",
    )
