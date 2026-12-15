"""SKY-D211: DuckDB runs SQL text through ``duckdb.sql()`` and through
connections with any name. Request data in that text is SQL injection; text
chosen by the person who runs a local tool stays quiet."""

import textwrap

import pytest

from skylos.rules.danger.danger import scan_ctx

HEADER = textwrap.dedent(
    """
    import os
    import sys
    import duckdb
    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/rows")
    def rows():
    """
)
VALUE = "request.args['x']"
QUERY = "f\"SELECT * FROM t WHERE x = '{" + VALUE + "}'\""


def _reports(tmp_path, body, header=HEADER):
    path = tmp_path / "app.py"
    path.write_text(header + textwrap.indent(body, "    ") + "\n", encoding="utf-8")
    return [
        item
        for item in scan_ctx(tmp_path, [path])
        if item["rule_id"] == "SKY-D211"
    ]


@pytest.mark.parametrize(
    "body",
    [
        f"return duckdb.sql({QUERY}).fetchall()",
        f"return duckdb.query({QUERY}).fetchall()",
        f"return duckdb.execute({QUERY}).fetchall()",
        f"return duckdb.sql(query={QUERY}).fetchall()",
        f"text = {QUERY}\nreturn duckdb.sql(text).fetchall()",
        f"con = duckdb.connect()\nreturn con.sql({QUERY}).fetchall()",
        f"con = duckdb.connect('a.db')\nreturn con.execute({QUERY}).fetchall()",
        f"con = duckdb.connect()\nreturn con.query({QUERY}).fetchall()",
        f"conn = duckdb.connect()\nreturn conn.sql({QUERY}).fetchall()",
        f"return duckdb.connect().sql({QUERY}).fetchall()",
    ],
)
def test_request_data_in_a_duckdb_query_is_reported_once(tmp_path, body):
    found = _reports(tmp_path, body)
    assert len(found) == 1
    assert found[0]["metadata"]["source_status"] == "untrusted"


def test_imported_function_names_are_followed(tmp_path):
    header = HEADER.replace("import duckdb", "import duckdb as dd")
    assert _reports(tmp_path, f"return dd.sql({QUERY}).fetchall()", header)


@pytest.mark.parametrize(
    "body",
    [
        "return duckdb.sql('SELECT 1').fetchall()",
        f"return duckdb.execute('SELECT * FROM t WHERE x = ?', [{VALUE}]).fetchall()",
        f"return duckdb.sql(f'SELECT * FROM t LIMIT {{int({VALUE})}}').fetchall()",
        "return duckdb.sql(f\"SELECT * FROM '{sys.argv[1]}'\").fetchall()",
        "return duckdb.sql(f\"SELECT * FROM '{os.environ['DATA']}'\").fetchall()",
        "return duckdb.sql(input()).fetchall()",
        "con = duckdb.connect()\nreturn con.sql(sys.argv[1]).fetchall()",
        f"con = client()\nreturn con.sql({QUERY}).fetchall()",
        f"duckdb = client()\nreturn duckdb.sql({QUERY}).fetchall()",
        f"con = duckdb.connect()\ncon = client()\nreturn con.sql({QUERY}).fetchall()",
        "text = 'SELECT 1'\nreturn duckdb.sql(text).fetchall()",
    ],
)
def test_fixed_bound_or_operator_text_is_not_reported(tmp_path, body):
    assert not _reports(tmp_path, body)


def test_helper_parameter_without_a_caller_is_not_reported(tmp_path):
    header = "import duckdb\n\n\ndef rows(table):\n"
    body = "return duckdb.sql(f'SELECT * FROM {table}').fetchall()"
    assert not _reports(tmp_path, body, header)


def test_other_library_with_the_same_method_is_not_reported(tmp_path):
    header = HEADER.replace("import duckdb", "import spark as duckdb")
    assert not _reports(tmp_path, f"return duckdb.sql({QUERY}).fetchall()", header)
