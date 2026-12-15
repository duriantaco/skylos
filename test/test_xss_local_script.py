"""HTML built by a self-contained command line script is a review item: the
person who runs it picks its arguments and its files. One way in for outside
data, or one other user of the function, keeps the finding listed."""

import ast
import textwrap

import pytest

import skylos.rules.danger.danger_web.xss_flow as xss
from skylos.reporting.listing import is_unproven_source_review

SCRIPT = textwrap.dedent(
    """
    import argparse
    import json
    import re
    from pathlib import Path


    def page(data, title):
        payload = json.dumps(data)
        heading = re.sub("[{}]", "", title)
        return f"<title>{heading}</title><script>show({payload})</script>"


    def main():
        parser = argparse.ArgumentParser()
        parser.add_argument("input", type=Path)
        parser.add_argument("--title", default="Report")
        args = parser.parse_args()
        data = json.loads(args.input.read_text(encoding="utf-8"))
        Path("out.html").write_text(page(data, args.title), encoding="utf-8")


    if __name__ == "__main__":
        main()
    """
)


def _review(tmp_path, source, others=None, *, root=True):
    files = {"tools/render_report.py": source, **(others or {})}
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")
    findings = []
    target = tmp_path / "tools/render_report.py"
    xss.scan(
        ast.parse(target.read_text(encoding="utf-8")),
        target,
        findings,
        project_root=tmp_path if root else None,
    )
    found = [item for item in findings if item["rule_id"] == "SKY-D228"]
    assert found
    return [is_unproven_source_review(item) for item in found]


def test_script_that_reads_only_arguments_and_files_is_a_review_item(tmp_path):
    assert _review(tmp_path, SCRIPT) == [True]


def test_a_test_of_the_script_does_not_change_that(tmp_path):
    test = """
        from tools.render_report import page


        def test_page():
            assert page({}, "x")
    """
    assert _review(tmp_path, SCRIPT, {"tests/test_render_report.py": test}) == [True]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('if __name__ == "__main__":\n    main()', "main()"),
        ("import json\n", "import json\nimport urllib.request\n"),
        ("import json\n", "import json\nimport sqlite3\n"),
        ("import json\n", "import json\nimport subprocess\n"),
        ("import json\n", "import json\nimport feeds\n"),
        ("import json\n", "import json\nfrom . import feeds\n"),
        ("import json\n", "import json\nfrom os import popen\n"),
        ("import json\n", "import json\nimport xml.sax\n"),
        ("json.loads(args.input.read_text(encoding=\"utf-8\"))", "json.load(sys.stdin)"),
        ("json.loads(args.input.read_text(encoding=\"utf-8\"))", "json.loads(input())"),
        ("json.loads(args.input.read_text(encoding=\"utf-8\"))", "os.popen('fetch').read()"),
        ("json.loads(args.input.read_text(encoding=\"utf-8\"))", "os.environ['QUERY_STRING']"),
        ("json.loads(args.input.read_text(encoding=\"utf-8\"))", "os.environ.get('HTTP_HOST')"),
        ("def main():", "def handler(event, context):\n    return page(event, 'x')\n\n\ndef main():"),
        ("def main():", "def app(environ, start_response):\n    return [page(environ, 'x')]\n\n\ndef main():"),
        ("def main():", "def view(request):\n    return page(request.args, 'x')\n\n\ndef main():"),
        ("def main():", "def preview(title):\n    return page({}, title)\n\n\ndef main():"),
        ("def main():", "RENDERERS = [page]\n\n\ndef main():"),
        ("page(data, args.title)", "str(data)"),
    ],
    ids=[
        "no-main-guard",
        "network-import",
        "database-import",
        "process-import",
        "project-import",
        "relative-import",
        "popen-import",
        "url-reading-parser",
        "standard-input",
        "bare-input",
        "command-output",
        "cgi-query",
        "cgi-header",
        "cloud-handler",
        "wsgi-handler",
        "request-handler",
        "caller-nobody-calls",
        "handed-on-as-a-value",
        "never-called",
    ],
)
def test_one_way_in_for_outside_data_stays_listed(tmp_path, old, new):
    assert old in SCRIPT
    assert _review(tmp_path, SCRIPT.replace(old, new)) == [False]


@pytest.mark.parametrize(
    "user",
    [
        "from tools.render_report import page\n",
        "from tools import render_report\n",
        "import tools.render_report as report\n",
        "import importlib\nreport = importlib.import_module('tools.render_report')\n",
        "import subprocess\nsubprocess.run(['python', 'tools/render_report.py', name])\n",
    ],
)
def test_a_program_that_uses_the_script_stays_listed(tmp_path, user):
    assert _review(tmp_path, SCRIPT, {"web/app.py": user}) == [False]


def test_a_project_that_cannot_be_read_stays_listed(tmp_path):
    assert _review(tmp_path, SCRIPT, {"web/app.py": "def broken(:\n"}) == [False]
    assert _review(tmp_path, SCRIPT, root=False) == [False]
