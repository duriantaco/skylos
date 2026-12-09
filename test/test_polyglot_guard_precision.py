"""Guard-proof controls using static labels and a stand-in query call."""

from pathlib import Path
from textwrap import dedent

import pytest

from skylos.rules.danger._path_refute_polyglot import polyglot_path_refutes
from skylos.rules.danger._tito_guards import TAINT_PATH, TAINT_SQL, TAINT_SSRF


def _prove(root: Path, source: str, *, suffix=".ts", col=None):
    text = dedent(source).lstrip("\n")
    path = root.resolve() / f"sample{suffix}"
    path.write_text(text, encoding="utf-8")
    line = next(
        index for index, row in enumerate(text.splitlines(), 1) if "SELECT" in row
    )
    return polyglot_path_refutes(
        path, line, TAINT_SQL, col=col, rule_id="SKY-D211", project_root=root.resolve()
    )


@pytest.mark.parametrize(
    ("guard", "expected"),
    [
        ('if (typeof label !== "string" || !/^[a-z]+$/.test(label)) return;', True),
        ('if (typeof label !== "string" && !/^[a-z]+$/.test(label)) return;', False),
        ('if (typeof label !== "string" || !/^[0-z]+$/.test(label)) return;', False),
        ('if (typeof label !== "string" || !/^[a-z]+$/m.test(label)) return;', False),
        (
            'if (experiment) { if (typeof label !== "string" || !/^[a-z]+$/.test(label)) return; }',
            False,
        ),
        (
            'if (typeof label !== "string" || !/^[a-z]+$/.test(label)) return; label = nextLabel;',
            False,
        ),
        ("if (!PALETTE.includes(label)) return;", False),
    ],
)
def test_guard_facts_are_scoped_to_verified_string_checks(tmp_path, guard, expected):
    source = f"""
        function show(label, experiment, nextLabel, PALETTE) {{
          {guard}
          store.query(`SELECT '${{label}}'`);
        }}
    """
    assert bool(_prove(tmp_path, source)) == expected


def test_exact_sink_coordinates_and_separate_operands(tmp_path):
    source = """
        export function show(label, detail) {
          if (typeof label !== "string" || !/^[a-z]+$/.test(label)) return;
          store.query(`SELECT '${label}'`); store.query(`SELECT '${label}' , '${detail}'`);
        }
    """
    statement = dedent(source).splitlines()[3]
    assert _prove(tmp_path, source) is None
    assert _prove(tmp_path, source, col=statement.index("store.query")) is not None
    assert _prove(tmp_path, source, col=statement.rindex("store.query")) is None


@pytest.mark.parametrize(
    ("extra", "expected"), [("", True), (", alias = palette", False)]
)
def test_set_guard_requires_fixed_unescaped_membership(tmp_path, extra, expected):
    source = f"""
        const palette = new Set(["blue", "green"]){extra};
        export function show(label) {{
          store.query(`SELECT ${{palette.has(label) ? label : "blue"}} FROM colors`);
        }}
    """
    assert bool(_prove(tmp_path, source)) == expected


@pytest.mark.parametrize(
    ("guard", "expected"),
    [
        ("if _, err := strconv.Atoi(label); err != nil { return }", True),
        ("if ready { if _, err := strconv.Atoi(label); err != nil { return } }", False),
        ("_, _ = strconv.Atoi(label); if !ready { return }", False),
        (
            "if _, err := strconv.Atoi(label); err != nil { return }; label = alternate",
            False,
        ),
    ],
)
def test_go_numeric_proof_checks_exact_parse_result(tmp_path, guard, expected):
    source = f"""
        package display
        import "strconv"
        func show(label, alternate string, ready bool, store *Store) {{
          {guard}
          store.Query("SELECT " + label)
        }}
    """
    assert bool(_prove(tmp_path, source, suffix=".go")) == expected


def test_go_numeric_guard_does_not_clear_another_operand(tmp_path):
    source = """
        package display
        import "strconv"
        func show(label, detail string, store *Store) {
          if _, err := strconv.Atoi(label); err != nil { return }
          store.Query("SELECT " + label + detail)
        }
    """
    assert _prove(tmp_path, source, suffix=".go") is None


@pytest.mark.parametrize(
    ("expression", "bit", "rule"),
    [
        ('client.request(label, { method: "GET" })', TAINT_SSRF, "SKY-D216"),
        ("reader.open(path.join(folder, path.basename(label)))", TAINT_PATH, "SKY-D215"),
    ],
)
def test_path_and_request_proofs_remain_unknown(tmp_path, expression, bit, rule):
    root = tmp_path.resolve()
    path = root / "sample.ts"
    path.write_text(f"function show(label, folder) {{ {expression}; }}", encoding="utf-8")
    assert polyglot_path_refutes(path, 1, bit, rule_id=rule, project_root=root) is None
