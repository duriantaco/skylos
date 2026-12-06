"""A config or CI line that runs a file with Python is not a read of the
file's variables; a line that hands the file to a tool, or names the
variable, still is."""

import json
from textwrap import dedent

from skylos.analyzer import Skylos


def _write(root, files):
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(dedent(source).lstrip(), encoding="utf-8")


def _unused_variables(root):
    result = json.loads(
        Skylos().analyze(str(root), thr=60, grep_verify=True, grep_cache=False)
    )
    assert not result.get("analysis_errors")
    return {(row["basename"], row["simple_name"]) for row in result["unused_variables"]}


SCRIPT = """
    import sys

    STAGES = ("draft", "review", "done")
    LIMIT = 10


    def main(argv):
        return argv[:LIMIT]


    if __name__ == "__main__":
        print(main(sys.argv))
"""


def test_a_script_run_by_ci_does_not_keep_its_unread_constants(tmp_path):
    _write(
        tmp_path,
        {
            "scripts/report.py": SCRIPT,
            ".github/workflows/nightly.yml": """
                jobs:
                  report:
                    steps:
                      - run: python3 -u scripts/report.py --since yesterday
            """,
        },
    )

    unused = _unused_variables(tmp_path)

    assert ("report.py", "STAGES") in unused
    assert ("report.py", "LIMIT") not in unused


def test_a_file_handed_to_a_tool_or_naming_the_variable_keeps_it(tmp_path):
    _write(
        tmp_path,
        {
            "scripts/report.py": SCRIPT,
            "deploy/runner.yml": """
                steps:
                  - run: taskrunner --settings scripts/report.py
            """,
            "tools/print_stage.py": SCRIPT.replace("STAGES", "PHASE_NAMES"),
            "ci/stages.yml": """
                steps:
                  - run: python tools/print_stage.py PHASE_NAMES
            """,
        },
    )

    unused = _unused_variables(tmp_path)

    assert ("report.py", "STAGES") not in unused
    assert ("print_stage.py", "PHASE_NAMES") not in unused
