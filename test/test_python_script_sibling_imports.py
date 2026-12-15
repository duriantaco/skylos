"""A script can import the packages next to it by their short name."""

import json

import pytest

from skylos.analyzer import analyze

PACKAGE = {
    "app/trainer/__init__.py": (
        "from .tool import Tool\nfrom .config import Config\nfrom .config import Spare\n\n"
        '__all__ = ["Tool"]\n'
    ),
    "app/trainer/tool.py": "class Tool:\n    pass\n",
    "app/trainer/config.py": "class Config:\n    pass\n\n\nclass Spare:\n    pass\n",
}


def _unused_imports(tmp_path, files):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    report = json.loads(
        analyze(str(tmp_path), conf=60, grep_verify=False, grep_cache=False)
    )
    return {
        item["name"].rsplit(".", 1)[-1]
        for item in report.get("unused_imports", [])
        if item["file"].endswith("__init__.py")
    }


@pytest.mark.parametrize("package", [True, False])
@pytest.mark.parametrize(
    "script",
    [
        "from trainer import Tool, Config\nprint(Tool, Config)\n",
        "from trainer import Config as Settings\nprint(Settings)\n",
        "import trainer\nprint(trainer.Config)\n",
    ],
)
def test_script_reads_a_sibling_packages_reexport(tmp_path, package, script):
    files = {**PACKAGE, "app/run.py": script}
    if package:
        files["app/__init__.py"] = ""
    assert _unused_imports(tmp_path, files) == {"Spare"}


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("other/run.py", "from trainer import Config\nprint(Config)\n"),
        ("app/run.py", "from toolkit import Config\nprint(Config)\n"),
        ("app/deep/run.py", "from trainer import Config\nprint(Config)\n"),
    ],
)
def test_an_unrelated_import_gives_no_credit(tmp_path, name, script):
    files = {
        **PACKAGE,
        "app/__init__.py": "",
        "app/deep/__init__.py": "",
        "other/__init__.py": "",
        name: script,
    }
    assert "Config" in _unused_imports(tmp_path, files)
