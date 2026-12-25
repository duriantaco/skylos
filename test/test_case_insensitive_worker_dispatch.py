import json
from pathlib import Path

from skylos.analyzer import analyze


def test_uppercase_python_extension_runs_dead_code_and_security_without_worker_error(
    tmp_path: Path,
):
    target = tmp_path / "UPPER.PY"
    target.write_text(
        "import os\n"
        "\n"
        "def unused_helper():\n"
        "    return 1\n"
        "\n"
        "def run_eval(user_input):\n"
        "    return eval(user_input)\n"
        "\n"
        "run_eval('1')\n",
        encoding="utf-8",
    )

    report = json.loads(
        analyze(
            str(tmp_path),
            conf=60,
            grep_verify=False,
            enable_danger=True,
            enable_quality=False,
            enable_dependency_hallucinations=False,
        )
    )

    assert report.get("analysis_errors", []) == []
    unused_funcs = {item["simple_name"] for item in report.get("unused_functions", [])}
    unused_imports = {item["simple_name"] for item in report.get("unused_imports", [])}
    danger_rules = {item["rule_id"] for item in report.get("danger", [])}
    assert "unused_helper" in unused_funcs
    assert "os" in unused_imports
    assert "SKY-D101" in danger_rules or any(
        "eval" in str(item.get("message", "")).lower()
        for item in report.get("danger", [])
    )
    assert all(
        Path(item["file"]).name == "UPPER.PY"
        for item in report.get("unused_functions", [])
    )


def test_uppercase_javascript_extension_dispatches_to_ts_worker(tmp_path: Path):
    target = tmp_path / "APP.JS"
    target.write_text(
        "function deadHelper() { return 1; }\n"
        "export function liveEntry() { return 2; }\n",
        encoding="utf-8",
    )

    report = json.loads(
        analyze(
            str(tmp_path),
            conf=60,
            grep_verify=False,
            enable_danger=False,
            enable_quality=False,
            enable_dependency_hallucinations=False,
        )
    )

    assert report.get("analysis_errors", []) == []
    unused_funcs = {item["simple_name"] for item in report.get("unused_functions", [])}
    assert "deadHelper" in unused_funcs
    assert "liveEntry" not in unused_funcs
