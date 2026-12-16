from __future__ import annotations

import sys
from pathlib import Path

import pytest

from skylos.remediation.fixgen import (
    RemovalPatch,
    _build_dependency_dag,
    _compute_safety_score,
    _find_block_end,
    _find_import_range,
    _topological_sort,
    _validate_with_tempfile,
    apply_patches,
    generate_fix_summary,
    generate_removal_plan,
    generate_unified_diff,
    validate_patches,
)


class TestRemovalPatch:
    def test_line_count_single(self):
        p = RemovalPatch("f.py", (5, 5), "", "foo", "function")
        assert p.line_count == 1

    def test_line_count_multi(self):
        p = RemovalPatch("f.py", (3, 10), "", "bar", "class")
        assert p.line_count == 8


class TestBuildDependencyDag:
    def test_no_findings(self):
        assert _build_dependency_dag([], {}) == {}

    def test_simple_deps(self):
        findings = [
            {"full_name": "a", "name": "a"},
            {"full_name": "b", "name": "b"},
        ]
        defs_map = {
            "a": {"calls": ["b"]},
            "b": {"calls": []},
        }
        dag = _build_dependency_dag(findings, defs_map)
        assert dag == {"a": ["b"], "b": []}

    def test_ignores_external_calls(self):
        findings = [{"full_name": "a"}]
        defs_map = {"a": {"calls": ["external_func"]}}
        dag = _build_dependency_dag(findings, defs_map)
        assert dag == {"a": []}

    def test_ignores_self_calls(self):
        findings = [{"full_name": "a"}]
        defs_map = {"a": {"calls": ["a"]}}
        dag = _build_dependency_dag(findings, defs_map)
        assert dag == {"a": []}

    def test_falls_back_to_name(self):
        findings = [{"name": "x"}]
        defs_map = {"x": {"calls": []}}
        dag = _build_dependency_dag(findings, defs_map)
        assert dag == {"x": []}

    def test_skips_empty_names(self):
        findings = [{}]
        dag = _build_dependency_dag(findings, {})
        assert dag == {}

    def test_non_dict_info(self):
        findings = [{"full_name": "a"}]
        defs_map = {"a": "not_a_dict"}
        dag = _build_dependency_dag(findings, defs_map)
        assert dag == {"a": []}


class TestTopologicalSort:
    def test_empty(self):
        assert _topological_sort({}) == []

    def test_single_node(self):
        assert _topological_sort({"a": []}) == ["a"]

    def test_linear_chain(self):
        dag = {"a": ["b"], "b": ["c"], "c": []}
        result = _topological_sort(dag)
        assert result.index("a") < result.index("b") < result.index("c")

    def test_independent_nodes(self):
        dag = {"a": [], "b": [], "c": []}
        result = _topological_sort(dag)
        assert set(result) == {"a", "b", "c"}

    def test_cycle_still_included(self):
        dag = {"a": ["b"], "b": ["a"]}
        result = _topological_sort(dag)
        assert set(result) == {"a", "b"}

    def test_diamond(self):
        dag = {"d": ["b", "c"], "b": ["a"], "c": ["a"], "a": []}
        result = _topological_sort(dag)
        assert result.index("d") < result.index("b")
        assert result.index("d") < result.index("c")
        assert result.index("b") < result.index("a")
        assert result.index("c") < result.index("a")


class TestComputeSafetyScore:
    def test_import(self):
        assert _compute_safety_score({"type": "import"}) == 0.95

    def test_function(self):
        assert _compute_safety_score({"type": "function"}) == 0.9

    def test_variable(self):
        assert _compute_safety_score({"type": "variable"}) == 0.85

    def test_class(self):
        assert _compute_safety_score({"type": "class"}) == 0.7

    def test_method(self):
        assert _compute_safety_score({"type": "method"}) == 0.6

    def test_unknown_type(self):
        assert _compute_safety_score({"type": "other"}) == 1.0

    def test_no_type(self):
        assert _compute_safety_score({}) == 1.0

    def test_llm_verified_boost(self):
        score = _compute_safety_score(
            {"type": "function", "_llm_verdict": "TRUE_POSITIVE"}
        )
        assert score == 0.95

    def test_high_confidence_boost(self):
        score = _compute_safety_score({"type": "function", "confidence": 95})
        assert score == 0.95

    def test_both_boosts(self):
        score = _compute_safety_score(
            {
                "type": "import",
                "_llm_verdict": "TRUE_POSITIVE",
                "confidence": 95,
            }
        )
        assert score == 1.0

    def test_low_confidence_no_boost(self):
        score = _compute_safety_score({"type": "function", "confidence": 60})
        assert score == 0.9

    def test_non_numeric_confidence(self):
        score = _compute_safety_score({"type": "function", "confidence": "high"})
        assert score == 0.9


class TestFindBlockEnd:
    def test_simple_function(self):
        lines = [
            "def foo():",
            "    return 1",
            "",
            "x = 10",
        ]
        assert _find_block_end(lines, 0) == 2

    def test_nested_function(self):
        lines = [
            "def foo():",
            "    x = 1",
            "    def bar():",
            "        return x",
            "    return bar",
            "other = 1",
        ]
        assert _find_block_end(lines, 0) == 4

    def test_class_block(self):
        lines = [
            "class Foo:",
            "    x = 1",
            "    def method(self):",
            "        pass",
            "",
            "y = 2",
        ]
        assert _find_block_end(lines, 0) == 4

    def test_start_beyond_file(self):
        lines = ["x = 1"]
        assert _find_block_end(lines, 5) == 5

    def test_indented_block(self):
        lines = [
            "class Outer:",
            "    def inner(self):",
            "        x = 1",
            "        y = 2",
            "    other = 3",
        ]
        assert _find_block_end(lines, 1) == 3

    def test_block_with_comments(self):
        lines = [
            "def foo():",
            "    x = 1",
            "    # comment",
            "    y = 2",
            "z = 3",
        ]
        assert _find_block_end(lines, 0) == 3

    def test_single_line_at_eof(self):
        lines = ["def foo():", "    pass"]
        assert _find_block_end(lines, 0) == 1


class TestFindImportRange:
    def test_single_line_import(self):
        lines = ["import os", "x = 1"]
        assert _find_import_range(lines, 0) == 0

    def test_multi_line_parens(self):
        lines = [
            "from os import (",
            "    path,",
            "    getcwd,",
            ")",
            "x = 1",
        ]
        assert _find_import_range(lines, 0) == 3

    def test_backslash_continuation(self):
        lines = [
            "from os import path, \\",
            "    getcwd",
            "x = 1",
        ]
        assert _find_import_range(lines, 0) == 1

    def test_start_beyond_file(self):
        lines = ["import os"]
        assert _find_import_range(lines, 5) == 5

    def test_single_line_from_import(self):
        lines = ["from os import path"]
        assert _find_import_range(lines, 0) == 0

    def test_parens_same_line(self):
        lines = ["from os import (path, getcwd)", "x = 1"]
        assert _find_import_range(lines, 0) == 0


class TestGenerateRemovalPlan:
    def test_basic_plan(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("def dead():\n    pass\n\nx = 1\n")
        findings = [
            {
                "full_name": "dead",
                "name": "dead",
                "type": "function",
                "file": str(src),
                "line": 1,
                "confidence": 95,
            }
        ]
        patches = generate_removal_plan(findings, {"dead": {"calls": []}}, tmp_path)
        assert len(patches) == 1
        p = patches[0]
        assert p.finding_name == "dead"
        assert p.finding_type == "function"
        assert p.line_range == (1, 3)
        assert p.replacement == ""

    def test_comment_mode(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("import os\n\nx = 1\n")
        findings = [{"full_name": "os", "type": "import", "file": str(src), "line": 1}]
        patches = generate_removal_plan(
            findings, {"os": {"calls": []}}, tmp_path, mode="comment"
        )
        assert len(patches) == 1
        assert "# DEAD CODE:" in patches[0].replacement

    def test_min_safety_filters(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("def f():\n    pass\n")
        findings = [{"full_name": "f", "type": "method", "file": str(src), "line": 1}]
        patches = generate_removal_plan(
            findings, {"f": {"calls": []}}, tmp_path, min_safety=0.8
        )
        assert len(patches) == 0

    def test_ordering_deps(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("def a():\n    b()\n\ndef b():\n    pass\n")
        findings = [
            {"full_name": "a", "type": "function", "file": str(src), "line": 1},
            {"full_name": "b", "type": "function", "file": str(src), "line": 4},
        ]
        defs_map = {"a": {"calls": ["b"]}, "b": {"calls": []}}
        patches = generate_removal_plan(findings, defs_map, tmp_path)
        assert len(patches) == 2
        assert patches[0].finding_name == "b"
        assert patches[1].finding_name == "a"

    def test_decorator_inclusion(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("@decorator\n@another\ndef f():\n    pass\n\nx = 1\n")
        findings = [{"full_name": "f", "type": "function", "file": str(src), "line": 3}]
        patches = generate_removal_plan(findings, {"f": {"calls": []}}, tmp_path)
        assert len(patches) == 1
        assert patches[0].line_range[0] == 1

    def test_skips_missing_file(self, tmp_path):
        findings = [
            {
                "full_name": "f",
                "type": "function",
                "file": str(tmp_path / "nope.py"),
                "line": 1,
            }
        ]
        patches = generate_removal_plan(findings, {"f": {"calls": []}}, tmp_path)
        assert len(patches) == 0

    def test_skips_no_line(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("x = 1\n")
        findings = [{"full_name": "f", "type": "function", "file": str(src), "line": 0}]
        patches = generate_removal_plan(findings, {"f": {"calls": []}}, tmp_path)
        assert len(patches) == 0

    def test_variable_multiline(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("DEAD = 1 + \\\n    2 + \\\n    3\nother = 4\n")
        findings = [
            {"full_name": "DEAD", "type": "variable", "file": str(src), "line": 1}
        ]
        patches = generate_removal_plan(findings, {"DEAD": {"calls": []}}, tmp_path)
        assert len(patches) == 1
        assert patches[0].line_range == (1, 3)

    def test_import_multiline(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("from os import (\n    path,\n    getcwd,\n)\nx = 1\n")
        findings = [
            {"full_name": "os_import", "type": "import", "file": str(src), "line": 1}
        ]
        patches = generate_removal_plan(
            findings, {"os_import": {"calls": []}}, tmp_path
        )
        assert len(patches) == 1
        assert patches[0].line_range == (1, 4)

    def test_relative_file_path(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("import os\n")
        findings = [{"full_name": "os", "type": "import", "file": "mod.py", "line": 1}]
        patches = generate_removal_plan(findings, {"os": {"calls": []}}, tmp_path)
        assert len(patches) == 1

    def test_multifile_plan_output_is_stable(self, tmp_path):
        py_file = tmp_path / "mod.py"
        py_file.write_text(
            "@dec\n"
            "def dead():\n"
            "    helper()\n"
            "\n"
            "def helper():\n"
            "    return 1\n"
            "\n"
            "VALUE = 1 + \\\n"
            "    2\n"
        )
        import_file = tmp_path / "imports.py"
        import_file.write_text(
            "from os import (\n    path,\n    getcwd,\n)\nvalue = 1\n"
        )
        findings = [
            {
                "full_name": "dead",
                "name": "dead",
                "type": "function",
                "file": str(py_file),
                "line": 2,
                "confidence": 95,
            },
            {
                "full_name": "helper",
                "name": "helper",
                "type": "function",
                "file": str(py_file),
                "line": 5,
            },
            {
                "full_name": "VALUE",
                "name": "VALUE",
                "type": "variable",
                "file": str(py_file),
                "line": 8,
            },
            {
                "full_name": "os_import",
                "name": "os_import",
                "type": "import",
                "file": str(import_file),
                "line": 1,
            },
        ]
        defs_map = {
            "dead": {"calls": ["helper"]},
            "helper": {"calls": []},
            "VALUE": {"calls": []},
            "os_import": {"calls": []},
        }

        patches = generate_removal_plan(findings, defs_map, tmp_path)

        assert [
            {
                "file_path": Path(p.file_path).name,
                "line_range": p.line_range,
                "replacement": p.replacement,
                "finding_name": p.finding_name,
                "finding_type": p.finding_type,
                "depends_on": p.depends_on,
                "safety_score": p.safety_score,
            }
            for p in patches
        ] == [
            {
                "file_path": "imports.py",
                "line_range": (1, 4),
                "replacement": "",
                "finding_name": "os_import",
                "finding_type": "import",
                "depends_on": [],
                "safety_score": 0.95,
            },
            {
                "file_path": "mod.py",
                "line_range": (8, 9),
                "replacement": "",
                "finding_name": "VALUE",
                "finding_type": "variable",
                "depends_on": [],
                "safety_score": 0.85,
            },
            {
                "file_path": "mod.py",
                "line_range": (5, 7),
                "replacement": "",
                "finding_name": "helper",
                "finding_type": "function",
                "depends_on": [],
                "safety_score": 0.9,
            },
            {
                "file_path": "mod.py",
                "line_range": (1, 4),
                "replacement": "",
                "finding_name": "dead",
                "finding_type": "function",
                "depends_on": ["helper"],
                "safety_score": 0.95,
            },
        ]

    def test_comment_mode_output_is_stable(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("@dec\ndef dead():\n    helper()\n\nvalue = 1\n")
        findings = [
            {
                "full_name": "dead",
                "name": "dead",
                "type": "function",
                "file": str(src),
                "line": 2,
            }
        ]

        patches = generate_removal_plan(
            findings, {"dead": {"calls": []}}, tmp_path, mode="comment"
        )

        assert [(patch.line_range, patch.replacement) for patch in patches] == [
            (
                (1, 4),
                (
                    "# DEAD CODE: @dec\n"
                    "# DEAD CODE: def dead():\n"
                    "# DEAD CODE:     helper()\n"
                    "# DEAD CODE: "
                ),
            )
        ]


class TestGenerateUnifiedDiff:
    def test_basic_diff(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("def dead():\n    pass\n\nx = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 2),
            replacement="",
            finding_name="dead",
            finding_type="function",
        )
        diff = generate_unified_diff([patch], tmp_path)
        assert "--- a/mod.py" in diff
        assert "+++ b/mod.py" in diff
        assert "-def dead():" in diff

    def test_comment_mode_diff(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("import os\nx = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 1),
            replacement="# DEAD CODE: import os",
            finding_name="os",
            finding_type="import",
        )
        diff = generate_unified_diff([patch], tmp_path)
        assert "+# DEAD CODE: import os" in diff

    def test_missing_file(self, tmp_path):
        patch = RemovalPatch(
            file_path=str(tmp_path / "nope.py"),
            line_range=(1, 1),
            replacement="",
            finding_name="x",
            finding_type="variable",
        )
        diff = generate_unified_diff([patch], tmp_path)
        assert diff == ""

    def test_empty_patches(self, tmp_path):
        diff = generate_unified_diff([], tmp_path)
        assert diff == ""

    def test_multiline_import_diff_is_stable(self, tmp_path):
        src = tmp_path / "imports.py"
        src.write_text("from os import (\n    path,\n    getcwd,\n)\nvalue = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 4),
            replacement="",
            finding_name="os_import",
            finding_type="import",
        )

        diff = generate_unified_diff([patch], tmp_path)

        assert diff == (
            "--- a/imports.py\n"
            "+++ b/imports.py\n"
            "@@ -1,5 +1 @@\n"
            "-from os import (\n"
            "\n"
            "-    path,\n"
            "\n"
            "-    getcwd,\n"
            "\n"
            "-)\n"
            "\n"
            " value = 1\n"
        )


class TestApplyPatches:
    def test_dry_run(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\nx = 1\n")
        original = src.read_bytes()
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 1),
            replacement="",
            finding_name="os",
            finding_type="import",
        )
        result = apply_patches([patch], tmp_path, dry_run=True)
        assert str(src) in result
        assert result[str(src)] == "x = 1\n"
        assert src.read_bytes() == original

    def test_actual_apply(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\nx = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 1),
            replacement="",
            finding_name="os",
            finding_type="import",
        )
        apply_patches([patch], tmp_path, dry_run=False, backup=True)
        assert src.read_bytes() == b"x = 1\n"
        assert (tmp_path / "mod.py.bak").exists()

    def test_apply_no_backup(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\nx = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 1),
            replacement="",
            finding_name="os",
            finding_type="import",
        )
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == b"x = 1\n"
        assert not (tmp_path / "mod.py.bak").exists()

    def test_apply_with_replacement(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("import os\nx = 1\n")
        patch = RemovalPatch(
            file_path=str(src),
            line_range=(1, 1),
            replacement="# DEAD CODE: import os",
            finding_name="os",
            finding_type="import",
        )
        result = apply_patches([patch], tmp_path, dry_run=True)
        assert "# DEAD CODE: import os" in result[str(src)]

    def test_missing_file(self, tmp_path):
        patch = RemovalPatch(
            file_path=str(tmp_path / "nope.py"),
            line_range=(1, 1),
            replacement="",
            finding_name="x",
            finding_type="variable",
        )
        result = apply_patches([patch], tmp_path, dry_run=True)
        assert result == {}

    def test_multiple_patches_same_file(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\nimport sys\nx = 1\n")
        p1 = RemovalPatch(str(src), (1, 1), "", "os", "import")
        p2 = RemovalPatch(str(src), (2, 2), "", "sys", "import")
        result = apply_patches([p1, p2], tmp_path, dry_run=True)
        assert result[str(src)] == "x = 1\n"


class TestApplyPatchesLineEndings:
    """A patch keeps the line endings of every line it does not replace."""

    def test_lf_file_keeps_lf_line_endings(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\nimport sys\nprint(sys)\n")
        patch = RemovalPatch(str(src), (1, 1), "", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == b"import sys\nprint(sys)\n"

    def test_crlf_file_keeps_crlf_line_endings(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\r\nimport sys\r\nprint(sys)\r\n")
        patch = RemovalPatch(str(src), (1, 1), "", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == b"import sys\r\nprint(sys)\r\n"

    def test_mixed_file_keeps_each_line_ending(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\r\nimport sys\nprint(sys)\n")
        patch = RemovalPatch(str(src), (1, 1), "", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == b"import sys\nprint(sys)\n"

    def test_replacement_lines_keep_the_file_line_endings(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\r\nimport sys\r\nprint(sys)\r\n")
        patch = RemovalPatch(str(src), (1, 1), "# DEAD CODE: import os", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == (
            b"# DEAD CODE: import os\r\nimport sys\r\nprint(sys)\r\n"
        )

    def test_replacement_line_keeps_its_own_ending_in_a_mixed_file(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\r\nimport sys\nprint(sys)\n")
        patch = RemovalPatch(
            str(src), (2, 2), "# DEAD CODE: import sys", "sys", "import"
        )
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == (
            b"import os\r\n# DEAD CODE: import sys\nprint(sys)\n"
        )

    def test_cr_only_file_keeps_cr_line_endings(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\rimport sys\rprint(sys)\r")
        patch = RemovalPatch(str(src), (1, 1), "# DEAD CODE: import os", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == (b"# DEAD CODE: import os\rimport sys\rprint(sys)\r")

    def test_dry_run_reports_the_unchanged_endings(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os\r\nimport sys\r\nprint(sys)\r\n")
        patch = RemovalPatch(str(src), (1, 1), "", "os", "import")
        result = apply_patches([patch], tmp_path, dry_run=True)
        assert result[str(src)] == "import sys\r\nprint(sys)\r\n"

    @pytest.mark.parametrize("last", [b"", b"\r", b"\n", b"\r\n"])
    def test_comment_block_preserves_each_ending_and_eof(self, tmp_path, last):
        src = tmp_path / "mod.py"
        original = b"def dead():\r\n    x = 1\n    return x" + last
        src.write_bytes(original)
        findings = [{"name": "dead", "type": "function", "file": src.name, "line": 1}]
        patches = generate_removal_plan(findings, {}, tmp_path, mode="comment")
        expected = (
            b"# DEAD CODE: def dead():\r\n"
            b"# DEAD CODE:     x = 1\n"
            b"# DEAD CODE:     return x" + last
        )
        assert apply_patches(patches, tmp_path)[str(src)].encode() == expected
        assert validate_patches(patches, tmp_path) == []
        apply_patches(patches, tmp_path, dry_run=False)
        assert src.read_bytes() == expected
        assert (tmp_path / "mod.py.bak").read_bytes() == original

    def test_comment_only_line_without_final_newline(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_bytes(b"import os")
        patch = RemovalPatch(str(src), (1, 1), "# DEAD CODE: import os", "os", "import")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == b"# DEAD CODE: import os"

    @pytest.mark.parametrize(
        "original,span,replacement,expected",
        [
            (b"x = 1\r\ny = 2", (2, 2), "# one\n# two", b"x = 1\r\n# one\r\n# two"),
            (b"x = 1\r\ny = 2\nz = 3", (1, 2), "# both", b"# both\nz = 3"),
        ],
    )
    def test_resized_replacement_keeps_the_boundary(
        self, tmp_path, original, span, replacement, expected
    ):
        src = tmp_path / "mod.py"
        src.write_bytes(original)
        patch = RemovalPatch(str(src), span, replacement, "y", "variable")
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == expected

    @pytest.mark.parametrize("separator", ["\f", "\u2028"])
    def test_only_physical_newlines_count_for_removals(self, tmp_path, separator):
        src = tmp_path / "mod.py"
        kept = f"# heading{separator}continued\r\nimport sys\n".encode()
        src.write_bytes(kept + b"from os import (\r\n    getcwd,\n)\r\nprint(sys)")
        findings = [{"name": "os", "type": "import", "file": src.name, "line": 3}]
        patches = generate_removal_plan(findings, {}, tmp_path)
        assert [patch.line_range for patch in patches] == [(3, 5)]
        diff = generate_unified_diff(patches, tmp_path)
        assert "-from os import (" in diff
        assert "-import sys" not in diff
        apply_patches(patches, tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == kept + b"print(sys)"


class TestValidatePatches:
    def test_external_validator_receives_exact_patch_bytes(self, tmp_path):
        src = tmp_path / "mod.js"
        expected = b'const kept = "first\\\r\nsecond";\r\nconsole.log(kept);\n'
        src.write_bytes(b"const unused = 1;\r\n" + expected)
        patch = RemovalPatch(str(src), (1, 1), "", "unused", "variable")
        preview = apply_patches([patch], tmp_path)[str(src)]
        observed = tmp_path / "validator-input.js"
        errors = _validate_with_tempfile(
            str(src),
            preview,
            tool=sys.executable,
            suffix=".js",
            command=[
                sys.executable,
                "-c",
                "import shutil, sys; shutil.copyfile(sys.argv[2], sys.argv[1])",
                str(observed),
            ],
            label="JS",
        )
        assert errors == []
        assert observed.read_bytes() == expected
        apply_patches([patch], tmp_path, dry_run=False, backup=False)
        assert src.read_bytes() == expected

    def test_valid_removal(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("import os\nx = 1\n")
        patch = RemovalPatch(str(src), (1, 1), "", "os", "import")
        errors = validate_patches([patch], tmp_path)
        assert errors == []

    def test_syntax_error_after_removal(self, tmp_path):
        src = tmp_path / "mod.py"
        src.write_text("if True:\n    pass\n")
        patch = RemovalPatch(str(src), (2, 2), "", "pass_stmt", "variable")
        errors = validate_patches([patch], tmp_path)
        assert len(errors) == 1
        assert "syntax error" in errors[0].lower()

    def test_non_python_file_skipped(self, tmp_path):
        src = tmp_path / "data.txt"
        src.write_text("hello\nworld\n")
        patch = RemovalPatch(str(src), (1, 1), "", "hello", "variable")
        errors = validate_patches([patch], tmp_path)
        assert errors == []

    def test_empty_patches(self, tmp_path):
        errors = validate_patches([], tmp_path)
        assert errors == []

    @pytest.mark.parametrize("ending", [b"\n", b"\r\n", b"\r"])
    def test_invalid_python_error_text_is_stable(self, tmp_path, ending):
        src = tmp_path / "broken.py"
        src.write_bytes(b"if True:" + ending + b"    pass" + ending)
        patch = RemovalPatch(str(src), (2, 2), "", "pass_stmt", "variable")

        assert (
            apply_patches([patch], tmp_path)[str(src)].encode() == b"if True:" + ending
        )
        errors = validate_patches([patch], tmp_path)

        assert errors == [
            f"{src}: Python syntax error after removal: expected an indented block after 'if' statement on line 1 ({src.name}, line 1)"
        ]


class TestGenerateFixSummary:
    def test_empty(self):
        summary = generate_fix_summary([])
        assert summary == {
            "total_patches": 0,
            "files_affected": 0,
            "total_lines_removed": 0,
            "by_type": {},
            "avg_safety_score": 0.0,
        }

    def test_basic_summary(self):
        patches = [
            RemovalPatch("a.py", (1, 5), "", "f", "function", safety_score=0.9),
            RemovalPatch("a.py", (10, 12), "", "g", "function", safety_score=0.8),
            RemovalPatch("b.py", (1, 1), "", "os", "import", safety_score=0.95),
        ]
        summary = generate_fix_summary(patches)
        assert summary["total_patches"] == 3
        assert summary["files_affected"] == 2
        assert summary["total_lines_removed"] == 5 + 3 + 1  # 9
        assert summary["by_type"] == {"function": 2, "import": 1}
        expected_avg = round((0.9 + 0.8 + 0.95) / 3, 2)
        assert summary["avg_safety_score"] == expected_avg

    def test_single_patch(self):
        patches = [RemovalPatch("x.py", (3, 3), "", "v", "variable", safety_score=0.85)]
        summary = generate_fix_summary(patches)
        assert summary["total_patches"] == 1
        assert summary["files_affected"] == 1
        assert summary["total_lines_removed"] == 1
        assert summary["by_type"] == {"variable": 1}
        assert summary["avg_safety_score"] == 0.85
