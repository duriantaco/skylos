"""``x.parse_args()`` on a parser the file alone cannot type.

An argparse parser reads the process command line, which the operator
chooses; a request parser (flask-restful ``reqparse``) reads the HTTP
request. A single file cannot tell which one a parser returned by a helper
is, so a path whose only source is such a call is traced through the scanned
project instead of being reported as attacker input. An explicit argument
vector replaces ``sys.argv`` and keeps its own sources.
"""

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink

PATH_RULES = {"SKY-D215", "SKY-D324", "SKY-D325"}

PARSER_FACTORY = """\
import argparse


def build_parser():
    parser = argparse.ArgumentParser(prog="notes")
    commands = parser.add_subparsers(dest="command")
    show = commands.add_parser("show")
    show.add_argument("--file")
    show.set_defaults(handler="show")
    return parser
"""

READER = """\
def read_note(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()
"""


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    assert write_text_no_symlink(root / "pyproject.toml", '[project]\nname = "proj"\n')
    for name, text in files.items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("fixture path leaves project")
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, text)
    return root


def _scan(root: Path) -> dict:
    return json.loads(analyze(str(root), enable_danger=True))


def _path_findings(rows, symbol: str) -> dict[str, dict]:
    return {
        row["rule_id"]: row
        for row in rows or []
        if row.get("rule_id") in PATH_RULES and row.get("symbol") == symbol
    }


CLI = (
    PARSER_FACTORY
    + "\n\n"
    + READER
    + "\n\n"
    + "def main(argv=None):\n"
    "    parser = build_parser()\n"
    "    args = parser.parse_args(argv)\n"
    "    return read_note(args.file)\n\n\n"
    "if __name__ == '__main__':\n"
    "    main()\n"
)


def test_parser_factory_in_the_same_module_is_operator_input(tmp_path):
    root = _project(tmp_path, {"cli.py": CLI})
    result = _scan(root)
    assert _path_findings(result.get("danger"), "read_note") == {}
    suppressed = _path_findings(result.get("suppressed"), "read_note")
    assert {"SKY-D215", "SKY-D325"} <= set(suppressed)
    provenance = suppressed["SKY-D215"]["metadata"]["path_provenance"]
    assert provenance["status"] == "safe"
    assert any("CLI arguments" in chain[0] for chain in provenance["operator"])


def test_parse_args_without_an_argument_vector_is_operator_input(tmp_path):
    source = CLI.replace("def main(argv=None):", "def main():").replace(
        "parser.parse_args(argv)", "parser.parse_args()"
    )
    root = _project(tmp_path, {"cli.py": source})
    result = _scan(root)
    assert _path_findings(result.get("danger"), "read_note") == {}
    assert _path_findings(result.get("suppressed"), "read_note")["SKY-D215"][
        "metadata"
    ]["path_provenance"]["status"] == "safe"


def test_request_data_passed_as_the_argument_vector_is_still_reported(tmp_path):
    root = _project(
        tmp_path,
        {
            "cli.py": CLI,
            "web.py": (
                "from flask import Flask, request\n\n"
                "from cli import main\n\n"
                "app = Flask(__name__)\n\n\n"
                "@app.route('/notes')\n"
                "def show_note():\n"
                "    return main(request.args.getlist('arg'))\n"
            ),
        },
    )
    reported = _path_findings(_scan(root).get("danger"), "read_note")
    assert "SKY-D215" in reported
    provenance = reported["SKY-D215"]["metadata"]["path_provenance"]
    assert provenance["status"] == "untrusted"
    assert "request data" in provenance["untrusted"][0][0]


def test_request_parser_from_a_factory_is_still_reported(tmp_path):
    root = _project(
        tmp_path,
        {
            "reader.py": READER,
            "views.py": (
                "from flask import Flask\n"
                "from flask_restful import reqparse\n\n"
                "from reader import read_note\n\n"
                "app = Flask(__name__)\n\n\n"
                "def make_parser():\n"
                "    parser = reqparse.RequestParser()\n"
                "    parser.add_argument('name')\n"
                "    return parser\n\n\n"
                "@app.route('/note')\n"
                "def note():\n"
                "    parser = make_parser()\n"
                "    args = parser.parse_args()\n"
                "    return read_note(args['name'])\n"
            ),
        },
    )
    reported = _path_findings(_scan(root).get("danger"), "read_note")
    assert "SKY-D215" in reported
    provenance = reported["SKY-D215"]["metadata"]["path_provenance"]
    assert "request arguments" in provenance["untrusted"][0][0]


def test_argparse_parsing_a_request_list_in_a_route_is_still_reported(tmp_path):
    root = _project(
        tmp_path,
        {
            "parsers.py": PARSER_FACTORY,
            "web.py": (
                "from flask import Flask, request\n\n"
                "from parsers import build_parser\n\n"
                "app = Flask(__name__)\n\n\n"
                "@app.route('/run')\n"
                "def run():\n"
                "    parser = build_parser()\n"
                "    args = parser.parse_args(request.args.getlist('arg'))\n"
                "    return open(args.file).read()\n"
            ),
        },
    )
    assert "SKY-D215" in _path_findings(_scan(root).get("danger"), "run")
