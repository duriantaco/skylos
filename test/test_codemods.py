import re
import textwrap

import pytest

from skylos.remediation.codemods import (
    remove_unused_import_cst,
    remove_unused_function_cst,
    comment_out_unused_import_cst,
    comment_out_unused_function_cst,
    remove_unused_class_cst,
    remove_unused_variable_cst,
)


def _line_no(code: str, startswith: str) -> int:
    for i, line in enumerate(code.splitlines(), start=1):
        if line.lstrip().startswith(startswith):
            return i
    raise AssertionError(f"Line starting with {startswith!r} not found")


def test_remove_simple_import_entire_line():
    code = "import os\nprint(1)\n"
    ln = _line_no(code, "import os")
    new, changed = remove_unused_import_cst(code, "os", ln)
    assert changed is True
    assert "import os" not in new
    assert "print(1)" in new


def test_remove_one_name_from_multi_import():
    code = "import os, sys\n"
    ln = _line_no(code, "import os, sys")
    new, changed = remove_unused_import_cst(code, "os", ln)
    assert changed is True
    assert new.strip() == "import sys"


def test_remove_from_import_keeps_other_names():
    code = "from a import b, c\n"
    ln = _line_no(code, "from a import")
    new, changed = remove_unused_import_cst(code, "b", ln)
    assert changed is True
    assert new.strip() == "from a import c"


def test_remove_from_import_with_alias_uses_bound_name():
    code = "from a import b as c, d\n"
    ln = _line_no(code, "from a import")
    new, changed = remove_unused_import_cst(code, "c", ln)
    assert changed is True
    assert new.strip() == "from a import d"


def test_parenthesized_multiline_from_import_preserves_formatting():
    code = textwrap.dedent(
        """\
        from x.y import (
            a,
            b,  # keep me
            c,
        )
        use = b
        """
    )
    ln = _line_no(code, "from x.y import")
    new, changed = remove_unused_import_cst(code, "a", ln)
    assert changed is True
    assert "a," not in new
    assert "b,  # keep me" in new
    assert "c," in new


@pytest.mark.parametrize(
    ("code", "name", "expected"),
    [
        ("from a import b, c\n", "c", "from a import b\n"),
        ("from a import b, c, d\n", "d", "from a import b, c\n"),
        ("from a import b as x, c as y\n", "c", "from a import b as x\n"),
        ("from a import b, c  # note\n", "c", "from a import b  # note\n"),
        ("from a import b, \\\n    c\n", "c", "from a import b\n"),
        ("import os, sys\n", "sys", "import os\n"),
        ("import os.path as p, sys\n", "sys", "import os.path as p\n"),
    ],
)
def test_removing_last_name_leaves_no_trailing_comma(code, name, expected):
    new, changed = remove_unused_import_cst(code, name, 1)
    assert changed is True
    assert new == expected

    commented, changed = comment_out_unused_import_cst(code, name, 1)
    assert changed is True
    comment, rest = commented.split("\n", 1)
    assert comment.startswith("# SKYLOS DEADCODE: ")
    assert rest == expected


def test_removing_last_name_before_semicolon_leaves_no_trailing_comma():
    new, changed = remove_unused_import_cst("from a import b, c; x = 1\n", "c", 1)
    assert changed is True
    assert new == "from a import b; x = 1\n"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("from a import (b, c)\n", "from a import (b, )\n"),
        ("from a import (b, c,)\n", "from a import (b, )\n"),
        (
            "from a import (\n    b,  # keep\n    c,\n)\n",
            "from a import (\n    b,  # keep\n    )\n",
        ),
    ],
)
def test_removing_last_name_keeps_comma_inside_parentheses(code, expected):
    new, changed = remove_unused_import_cst(code, "c", 1)
    assert changed is True
    assert new == expected


def test_import_star_is_noop():
    code = "from x import *\n"
    ln = _line_no(code, "from x import *")
    new, changed = remove_unused_import_cst(code, "*", ln)
    assert changed is False
    assert new == code


def test_dotted_import_requires_bound_leftmost_segment():
    code = "import pkg.sub\n"
    ln = _line_no(code, "import pkg.sub")
    new, changed = remove_unused_import_cst(code, "pkg", ln)
    assert changed is True
    assert "import pkg.sub" not in new

    new2, changed2 = remove_unused_import_cst(code, "sub", ln)
    assert changed2 is False
    assert new2 == code


def test_import_idempotency():
    code = "import os, sys\n"
    ln = _line_no(code, "import os, sys")
    new, changed = remove_unused_import_cst(code, "os", ln)
    assert changed is True
    new2, changed2 = remove_unused_import_cst(new, "os", ln)
    assert changed2 is False
    assert new2 == new


def test_remove_simple_function_block():
    code = textwrap.dedent(
        """\
        def unused():
            x = 1
            return x

        def used():
            return 42
        """
    )
    ln = _line_no(code, "def unused")
    new, changed = remove_unused_function_cst(code, "unused", ln)
    assert changed is True
    assert "def unused" not in new
    assert "def used" in new


def test_remove_decorated_function_removes_decorators_too():
    code = textwrap.dedent(
        """\
        @dec1
        @dec2(arg=1)
        def target():
            return 1

        def other():
            return 2
        """
    )
    ln = _line_no(code, "def target")
    new, changed = remove_unused_function_cst(code, "target", ln)
    assert changed is True
    assert "@dec1" not in new and "@dec2" not in new
    assert "def target" not in new
    assert "def other" in new


def test_function_wrong_line_noop():
    code = "def f():\n    return 1\n"
    ln = 999
    new, changed = remove_unused_function_cst(code, "f", ln)
    assert changed is False
    assert new == code


def test_function_idempotency():
    code = "def g():\n    return 1\n"
    ln = _line_no(code, "def g")
    new, changed = remove_unused_function_cst(code, "g", ln)
    assert changed is True
    new2, changed2 = remove_unused_function_cst(new, "g", ln)
    assert changed2 is False
    assert new2 == new


def test_comment_out_simple_function_block_wraps_lines():
    code = textwrap.dedent(
        """\
        def unused():
            x = 1
            return x

        def used():
            return 42
        """
    )
    ln = _line_no(code, "def unused")
    new, changed = comment_out_unused_function_cst(code, "unused", ln)

    assert changed is True
    assert _has_uncommented_line(new, "def unused") is False
    assert _has_uncommented_line(new, "def used") is True

    assert "SKYLOS DEADCODE START" in new
    assert "SKYLOS DEADCODE END" in new

    assert _has_commented_line(new, "def unused():") is True
    assert _has_commented_line(new, "return x") is True


def test_comment_out_async_function_block():
    code = textwrap.dedent(
        """\
        async def coro():
            return 1

        def ok():
            return 2
        """
    )
    ln = _line_no(code, "async def coro")
    new, changed = comment_out_unused_function_cst(code, "coro", ln)

    assert changed is True
    assert _has_uncommented_line(new, "async def coro") is False
    assert _has_uncommented_line(new, "def ok") is True

    assert _has_commented_line(new, "async def coro():") is True


def test_comment_out_function_custom_marker_is_used():
    code = "def f():\n    return 1\n"
    ln = _line_no(code, "def f")
    new, changed = comment_out_unused_function_cst(code, "f", ln, marker="MYMARK")

    assert changed is True
    assert "MYMARK START" in new
    assert "MYMARK END" in new


def test_comment_out_function_wrong_line_noop():
    code = "def f():\n    return 1\n"
    ln = 999
    new, changed = comment_out_unused_function_cst(code, "f", ln)

    assert changed is False
    assert new == code


def test_comment_out_simple_import_entire_line_becomes_block():
    code = "import os\nprint(1)\n"
    ln = _line_no(code, "import os")
    new, changed = comment_out_unused_import_cst(code, "os", ln)

    assert changed is True
    assert _has_uncommented_line(new, "import os") is False
    assert _has_uncommented_line(new, "print(1)") is True

    assert "SKYLOS DEADCODE START" in new
    assert "SKYLOS DEADCODE END" in new
    assert _has_commented_line(new, "import os") is True


def test_comment_out_one_name_from_multi_import_keeps_other_and_adds_comment_line():
    code = "import os, sys\n"
    ln = _line_no(code, "import os, sys")
    new, changed = comment_out_unused_import_cst(code, "os", ln)

    assert changed is True
    assert _has_uncommented_line(new, "import sys") is True
    assert _has_uncommented_line(new, "import os") is False

    assert "# SKYLOS DEADCODE:" in new
    assert _has_commented_line(new, "import os") is True


def test_comment_out_from_import_keeps_other_names_and_adds_comment_line():
    code = "from a import b, c\n"
    ln = _line_no(code, "from a import")
    new, changed = comment_out_unused_import_cst(code, "b", ln)

    assert changed is True
    assert _has_uncommented_line(new, "from a import c") is True
    assert _has_uncommented_line(new, "from a import b") is False

    assert "# SKYLOS DEADCODE:" in new
    assert _has_commented_line(new, "from a import b") is True


def test_comment_out_from_import_with_alias_matches_bound_name():
    code = "from a import b as c, d\n"
    ln = _line_no(code, "from a import")
    new, changed = comment_out_unused_import_cst(code, "c", ln)

    assert changed is True
    assert "from a import d" in new
    assert "# SKYLOS DEADCODE:" in new
    assert "from a import b as c" in new


def test_comment_out_import_star_is_noop():
    code = "from x import *\n"
    ln = _line_no(code, "from x import *")
    new, changed = comment_out_unused_import_cst(code, "*", ln)

    assert changed is False
    assert new == code


def test_comment_out_parenthesized_multiline_from_import_removes_one_and_preserves_others():
    code = textwrap.dedent(
        """\
        from x.y import (
            a,
            b,  # keep me
            c,
        )
        use = b
        """
    )

    ln = _line_no(code, "from x.y import")
    new, changed = comment_out_unused_import_cst(code, "a", ln)

    assert changed is True
    assert "a," not in new
    assert "b,  # keep me" in new
    assert "c," in new

    assert "# SKYLOS DEADCODE:" in new
    assert "from x.y import a" in new


def test_comment_out_multiline_from_import_target_line_inside_block():
    code = textwrap.dedent(
        """\
        from x.y import (
            a,
            b,
        )
        """
    )

    target_line = _line_no(code, "a,")
    new, changed = comment_out_unused_import_cst(code, "a", target_line)

    assert changed is True
    assert "a," not in new
    assert "b," in new


def test_comment_out_dotted_import_requires_bound_leftmost_segment():
    code = "import pkg.sub\n"
    ln = _line_no(code, "import pkg.sub")

    new, changed = comment_out_unused_import_cst(code, "pkg", ln)
    assert changed is True
    assert _has_uncommented_line(new, "import pkg.sub") is False
    assert "# import pkg.sub" in new

    new2, changed2 = comment_out_unused_import_cst(code, "sub", ln)
    assert changed2 is False
    assert new2 == code


def test_comment_out_idempotency_import():
    code = "import os\n"
    ln = _line_no(code, "import os")

    new, changed = comment_out_unused_import_cst(code, "os", ln)
    assert changed is True

    new2, changed2 = comment_out_unused_import_cst(new, "os", ln)
    assert changed2 is False
    assert new2 == new


def test_comment_out_idempotency_function():
    code = "def f():\n    return 1\n"
    ln = _line_no(code, "def f")

    new, changed = comment_out_unused_function_cst(code, "f", ln)
    assert changed is True

    new2, changed2 = comment_out_unused_function_cst(new, "f", ln)
    assert changed2 is False
    assert new2 == new


def test_comment_out_keeps_decorator_and_comment_above_in_place():
    code = textwrap.dedent(
        """\
        class Repo:
            url = "db"

            # Called by the old importer.
            @staticmethod
            def unused(dsn):
                return dsn

            def used(self):
                return self.url
        """
    )
    ln = _line_no(code, "def unused")
    new, changed = comment_out_unused_function_cst(code, "Repo.unused", ln)

    assert changed is True
    assert new == textwrap.dedent(
        """\
        class Repo:
            url = "db"

            # Called by the old importer.
            # SKYLOS DEADCODE START (lines 5-7)
            #     @staticmethod
            #     def unused(dsn):
            #         return dsn
            # SKYLOS DEADCODE END
            pass

            def used(self):
                return self.url
        """
    )


@pytest.mark.parametrize(
    ("code", "first", "last"),
    [
        pytest.param(
            "@cache(\n    # small\n    size=8,\n)\ndef unused():\n    return 1\n",
            1,
            6,
            id="multiline-decorator",
        ),
        pytest.param(
            "x = 1\n# top\n@a\n# middle\n\n@b  # why\n# low\ndef unused():\n    pass\n",
            3,
            9,
            id="comments-between-decorators",
        ),
        pytest.param(
            "# License\n\n# About unused.\n@a\ndef unused():\n    pass\n",
            4,
            6,
            id="first-statement-in-file",
        ),
        pytest.param(
            "def outer():\n    # why\n    @a\n    def unused():\n        pass\n\n"
            "    return 1\n",
            3,
            5,
            id="nested-function",
        ),
        pytest.param(
            "x = 1\n\n\n# why\n@a\nasync def unused():\n    pass\n\n\ny = 2\n",
            5,
            7,
            id="async-function-and-blank-lines",
        ),
        pytest.param(
            "class A:\n\tx = 1\n\n\t# why\n\t@a\n\tdef unused(self):\n\t\tpass\n",
            5,
            7,
            id="tab-indentation",
        ),
        pytest.param(
            "x = 1\n@a\ndef unused(): x; x  # why\ny = 2\n",
            2,
            3,
            id="semicolon-body",
        ),
        pytest.param(
            "def unused():\n    if x:\n        pass\n        # inner\n    # outer\n\n\n"
            "# About y.\ny = 2\n",
            1,
            5,
            id="comments-ending-the-body",
        ),
        pytest.param(
            "x = 1\n@a\ndef unused():\n    return 1",
            2,
            4,
            id="no-newline-at-end-of-file",
        ),
        pytest.param(
            "x = 1\n\f\ndef unused():\n    y = 2\n    return y\n",
            3,
            5,
            id="form-feed-above",
        ),
    ],
)
def test_commented_out_function_can_be_restored(code, first, last):
    line = code[: code.index("def unused")].count("\n") + 1
    new, changed = comment_out_unused_function_cst(code, "unused", line)

    assert changed is True
    assert f"# SKYLOS DEADCODE START (lines {first}-{last})\n" in new
    assert _uncomment_block(new) == code


@pytest.mark.parametrize(
    "code",
    [
        "x = 1\n\n# Pinned below 2.0.\nimport unused  # why\ny = 2\n",
        "def f():\n    # Slow to load.\n    import unused\n\n    return 1\n",
        "x = 1\n# why\nfrom a import (\n    # inner\n    unused,  # tail\n)\n",
    ],
    ids=["module-level", "inside-function", "multiline"],
)
def test_commented_out_import_can_be_restored(code):
    line = code[: code.index("unused")].count("\n") + 1
    new, changed = comment_out_unused_import_cst(code, "unused", line)

    assert changed is True
    assert _uncomment_block(new) == code


@pytest.mark.parametrize("newline", ["\r\n", "\r"], ids=["crlf", "cr"])
def test_comment_out_copies_the_same_lines_with_other_line_endings(newline):
    code = "x = 1\n@a\ndef unused():\n    return 1\n\ny = 2"
    expected, _ = comment_out_unused_function_cst(code, "unused", 3)
    new, changed = comment_out_unused_function_cst(
        code.replace("\n", newline), "unused", 3
    )

    assert changed is True
    assert new == expected.replace("\n", newline)


def _uncomment_block(code: str) -> str:
    block = re.compile(
        r"^([ \t]*)# SKYLOS DEADCODE START [^\n]*\n(.*?)"
        r"^\1# SKYLOS DEADCODE END\n\1pass(?:\n|\Z)",
        re.DOTALL | re.MULTILINE,
    )
    match = block.search(code)
    assert match is not None
    prefix = match[1] + "# "
    lines = match[2].splitlines(True)
    assert all(line.startswith(prefix) for line in lines)
    source = "".join(line.removeprefix(prefix) for line in lines)
    if match.end() == len(code) and not code.endswith("\n"):
        source = source.removesuffix("\n")
    return code[: match.start()] + source + code[match.end() :]


def _has_uncommented_line(code: str, startswith: str) -> bool:
    for line in code.splitlines():
        s = line.lstrip()
        if s.startswith("#"):
            continue
        if s.startswith(startswith):
            return True
    return False


def _has_commented_line(code: str, contains: str) -> bool:
    for line in code.splitlines():
        s = line.lstrip()
        if not s.startswith("#"):
            continue
        if contains in s:
            return True
    return False


BOM = "\ufeff"


@pytest.mark.parametrize(
    ("transform", "source", "args"),
    [
        (
            remove_unused_import_cst,
            "import os\nimport sys\nprint(sys)\n",
            ("os", 1),
        ),
        (
            comment_out_unused_import_cst,
            "import os\nimport sys\nprint(sys)\n",
            ("os", 1),
        ),
        (
            remove_unused_function_cst,
            "# header\ndef unused():\n    return 1\n\n\nprint(2)\n",
            ("unused", 2),
        ),
        (
            comment_out_unused_function_cst,
            "# header\ndef unused():\n    return 1\n\n\nprint(2)\n",
            ("unused", 2),
        ),
        (
            remove_unused_class_cst,
            "class Unused:\n    pass\n\n\nprint(1)\n",
            ("Unused", 1),
        ),
        (
            remove_unused_variable_cst,
            "unused = 1\nprint(2)\n",
            ("unused", 1),
        ),
    ],
    ids=[
        "remove-import",
        "comment-out-import",
        "remove-function",
        "comment-out-function",
        "remove-class",
        "remove-variable",
    ],
)
def test_codemods_keep_a_leading_utf8_bom(transform, source, args):
    expected, changed = transform(source, *args)
    assert changed is True

    marked, marked_changed = transform(BOM + source, *args)

    assert marked_changed is True
    assert marked.startswith(BOM)
    assert marked.count(BOM) == 1
    assert marked[1:] == expected


def test_codemods_keep_a_leading_utf8_bom_when_nothing_matches():
    code = BOM + "import os\nprint(1)\n"
    new, changed = remove_unused_import_cst(code, "sys", 1)

    assert changed is False
    assert new == code
