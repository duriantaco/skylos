"""Regression tests for language-aware duplication token boundaries."""

from __future__ import annotations

from pathlib import Path

import pytest

from skylos.duplication import evaluate_duplication, tokenize_source


def test_python_indentation_changes_control_flow_and_clone_tokens(tmp_path: Path):
    original = (
        "def compute(records, threshold):\n"
        "    total = 0\n"
        "    for record in records:\n"
        "        amount = record.amount * record.weight\n"
        "        normalized = amount / 100\n"
        "        if normalized > threshold:\n"
        "            total = total + normalized\n"
        "            total = total * 2\n"
        "            total = total + 20\n"
        "    return round(total, 2)\n"
    )
    dedented = original.replace(
        "            total = total * 2", "        total = total * 2"
    )
    dedented = dedented.replace(
        "            total = total + 20", "        total = total + 20"
    )
    for name, source in (("guarded.py", original), ("unguarded.py", dedented)):
        (tmp_path / name).write_text(source, encoding="utf-8")
    report = evaluate_duplication(tmp_path, max_duplication=100)
    assert report["overall"]["total_lines"] == 20
    assert all(block["end_a"] < 10 or block["end_b"] < 10 for block in report["blocks"])
    assert (
        tokenize_source("one.py", original).tokens
        != tokenize_source("two.py", dedented).tokens
    )


def test_python_keeps_logical_statement_separators():
    assert (
        tokenize_source("one.py", "answer\n+2\n").tokens
        != tokenize_source("two.py", "answer +2\n").tokens
    )


def test_python_strips_only_actual_docstrings_and_imports():
    source = (
        '("docs" " more docs")\n'
        "from package import (\n    helper,\n)\n"
        'import other; namespace = "name"\n'
        "def f():\n"
        '    "actual function docstring"\n'
        '    "important".lower()\n'
        "    helper()\n"
    )
    result = tokenize_source("whole.py", source)
    control = tokenize_source(
        "whole.py",
        'namespace = "name"\ndef f():\n    "important".lower()\n    helper()\n',
    )
    assert result.tokens == control.tokens
    assert result.meaningful_lines == {5, 6, 8, 9}


def test_python_type2_normalizes_f_string_text():
    assert (
        tokenize_source("one.py", 'f"Pay {total} now"\n', ignore_literals=True).tokens
        == tokenize_source(
            "two.py", 'f"Bill {total} today"\n', ignore_literals=True
        ).tokens
    )


def test_csharp_using_declarations_remain_executable_clone_lines(tmp_path: Path):
    statements = "".join(
        f"    using var ledger{i} = OpenLedger({i});\n" for i in range(12)
    )
    for name in ("One", "Two"):
        (tmp_path / f"{name}.cs").write_text(
            f"public class {name} {{\n  static void Save() {{\n{statements}  }}\n}}\n",
            encoding="utf-8",
        )
    report = evaluate_duplication(tmp_path, max_duplication=0)
    assert report["status"] == "fail"
    assert report["overall"]["duplicated_lines"] >= 24


@pytest.mark.parametrize(
    ("path", "headers"),
    [
        ("main.c", ("#include <sys/types.h>\n", "# include<sys/types.h>\n")),
        ("main.cs", ("using System;\n", "global using\nSystem; ")),
        (
            "main.go",
            ('package demo\nimport (\n "fmt"\n)\n', 'package demo; import("fmt"); '),
        ),
        (
            "main.ts",
            ('import { x,\n y } from "./one";\n', 'import type {x,y} from "./two"; '),
        ),
        ("main.rs", ("use util::{a, b};\n", "pub(crate) use util::{\n a, b\n}; ")),
    ],
)
def test_removes_complete_header_and_preserves_code_on_same_line(path, headers):
    body = "run(1);\n"
    expected = tokenize_source(path, body).tokens
    assert all(
        tokenize_source(path, header + body).tokens == expected for header in headers
    )


def test_typescript_multiline_imports_do_not_fill_duplicate_threshold(tmp_path: Path):
    imports = (
        "import {\n"
        + "".join(f"  Symbol{i},\n" for i in range(26))
        + '} from "./schema";\n'
    )
    (tmp_path / "first.ts").write_text(
        imports + "export const first = 1;\n", encoding="utf-8"
    )
    (tmp_path / "second.ts").write_text(
        imports + "export const second = false;\n", encoding="utf-8"
    )
    report = evaluate_duplication(tmp_path, max_duplication=0)
    assert report["status"] == "pass"
    assert report["overall"]["total_lines"] == 2


@pytest.mark.parametrize(
    ("path", "left", "right"),
    [
        (
            "app.ts",
            'async function a() {\nimport ("./a").then(register);\n}\n',
            'async function a() {\nimport ("./b").then(register);\n}\n',
        ),
        (
            "app.cs",
            "void f() {\nusing Resource item = OpenSummary();\n}\n",
            "void f() {\nusing Resource item = OpenDetail();\n}\n",
        ),
        (
            "app.ts",
            "const x = `First line\n// label A\nLast line`;\n",
            "const x = `First line\n// label B\nLast line`;\n",
        ),
        (
            "app.go",
            "var detail = `First line\n// label A\nLast line`\n",
            "var detail = `First line\n// label B\nLast line`\n",
        ),
        (
            "app.cs",
            'var detail = @"First line\n// label A\nLast line";\n',
            'var detail = @"First line\n// label B\nLast line";\n',
        ),
        (
            "app.go",
            "func run() string { return 月 }\n",
            "func run() string { return 日 }\n",
        ),
    ],
)
def test_exact_mode_preserves_code_literal_and_unicode_differences(path, left, right):
    assert tokenize_source(path, left).tokens != tokenize_source(path, right).tokens


def test_tokenizes_code_after_multiline_comment_and_ignores_comment_text():
    with_comment = "/* Arbitrary text\n// still in the block */ const value = 1;\n"
    result = tokenize_source("app.ts", with_comment)
    assert result.tokens == tokenize_source("app.ts", "const value = 1;\n").tokens
    assert result.meaningful_lines == {2}
