"""One open route to a module keeps its functions, whatever else names them."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture

_TOOL = """
TITLE = "demo"


def job_up():
    return 1


def job_down():
    return 2


class Engine:
    def job_spin(self):
        return 3
"""
_WORKFLOW = "jobs:\n  a:\n    steps:\n      - run: {command}\n"


def _reported(root, files: dict[str, str]) -> set[str]:
    for path, text in files.items():
        write_fixture(root, path, text.lstrip("\n"))
    result = json.loads(analyze(str(root), conf=60, grep_cache=False))
    return {item["simple_name"] for item in result["unused_functions"]}


def _lookup(extra: str) -> dict[str, str]:
    main = f'import sys\n\nimport tool\n\nprint(getattr(tool, "TITLE", ""))\n{extra}\n'
    return {"tool.py": _TOOL, "main.py": main}


@pytest.mark.parametrize(
    "extra",
    [
        "print(tool.TITLE)",
        "print(hasattr(tool, 'TITLE'))",
        "if tool is not None:\n    print(1)",
        "print(1 if tool else 2)",
        "code = compile(open(sys.argv[1]).read(), 'x', 'exec')",
        "print({}.get('reload'))",
    ],
)
def test_fixed_lookup_alone_leaves_other_functions_reported(tmp_path, extra):
    assert _reported(tmp_path, _lookup(extra)) == {"job_up", "job_down"}


@pytest.mark.parametrize(
    "extra",
    [
        "vars(tool)['job_' + sys.argv[1]]()",
        "tool.__dict__['job_' + sys.argv[1]]()",
        "[getattr(tool, name) for name in dir(tool)]",
        "other = tool\ngetattr(other, '_'.join(['job', sys.argv[1]]))()",
        "def run(target):\n    getattr(target, '_'.join(sys.argv[1:]))()\n\n\nrun(tool)",
        "BACKENDS = {'a': tool}\ngetattr(BACKENDS['a'], '_'.join(sys.argv[1:]))()",
        "sys.modules['tool'].__getattribute__('_'.join(sys.argv[1:]))()",
        "eval('tool.' + sys.argv[1])()",
        "from operator import attrgetter\nattrgetter('_'.join(sys.argv[1:]))(tool)()",
        "read = getattr\nread(tool, '_'.join(sys.argv[1:]))()",
        "getattr(*[tool, '_'.join(sys.argv[1:])])()",
        "getattr.__call__(tool, '_'.join(sys.argv[1:]))()",
        "exec(compile(open(sys.argv[1]).read(), 'x', 'exec'))",
        "__builtins__['vars'](tool)['_'.join(sys.argv[1:])]()",
        (
            "import types\ncode = compile(open(sys.argv[1]).read(), 'x', 'exec')\n"
            "types.FunctionType(code, {})()"
        ),
        (
            "import importlib\nstep = {'reload': 'import_' + 'module'}['reload']\n"
            "mod = getattr(importlib, step)('tool')\n"
            "getattr(mod, '_'.join(sys.argv[1:]))()"
        ),
        (
            "import importlib\nmod = importlib.import_module('tool')\n"
            "getattr(mod, '_'.join(sys.argv[1:]))()"
        ),
    ],
)
def test_any_open_route_keeps_every_function(tmp_path, extra):
    assert _reported(tmp_path, _lookup(extra)) == set()


_OPTIONAL = """
import sys

try:
    import tool
except ImportError:
    tool = None

TOOLS = {{"a": tool}}
print(getattr(tool, {name}, None))
"""


@pytest.mark.parametrize(
    ("name", "reported"),
    [('"job_up"', {"job_down"}), ("sys.argv[1]", set())],
)
def test_optional_import_keeps_only_a_fixed_name(tmp_path, name, reported):
    main = _OPTIONAL.format(name=name)
    assert _reported(tmp_path, {"tool.py": _TOOL, "main.py": main}) == reported


_HELPER = """
import sys

import tool


def pick(name):
    return getattr(tool, name, None)


SETTINGS = {{}}
print(pick("job_up"), SETTINGS.get("reload"), pick({name}))
"""


@pytest.mark.parametrize(
    ("name", "reported"),
    [('"TITLE"', {"job_down"}), ("sys.argv[1]", set())],
)
def test_helper_given_only_fixed_names_opens_nothing(tmp_path, name, reported):
    main = _HELPER.format(name=name)
    assert _reported(tmp_path, {"tool.py": _TOOL, "main.py": main}) == reported


def test_object_read_by_a_fixed_name_keeps_its_methods(tmp_path):
    extra = "engine = getattr(tool, 'Engine')()\ngetattr(engine, '_'.join(sys.argv))()"
    assert "job_spin" not in _reported(tmp_path, _lookup(extra))


_JOB = """
def used():
    return 1


def forgotten():
    return 2


if __name__ == "__main__":
    {start}
"""


def _program(start: str, command: str = "python ci/job.py") -> dict[str, str]:
    return {
        "ci/job.py": _JOB.format(start=start),
        ".github/workflows/ci.yml": _WORKFLOW.format(command=command),
    }


@pytest.mark.parametrize(
    "start",
    [
        "print(used())",
        "from pathlib import Path\n    print(used(), Path(__file__).parent)",
    ],
)
def test_program_that_only_calls_leaves_unused_functions_reported(tmp_path, start):
    assert _reported(tmp_path, _program(start)) == {"forgotten"}


@pytest.mark.parametrize(
    "start",
    [
        "import pytest\n    pytest.main([__file__, str(used())])",
        "import runner\n    runner.run(globals(), used())",
        "import runner\n    runner.run('__main__', used())",
        "import job\n    import runner\n    runner.run(job, used())",
    ],
)
def test_program_that_hands_itself_over_keeps_its_functions(tmp_path, start):
    assert _reported(tmp_path, _program(start)) == set()


@pytest.mark.parametrize(
    "command",
    [
        "python -mloader ci/job.py",
        "python -m loader ci/job.py",
        "python ci/job.py && loader ci/job.py",
        "loader ci/job.py",
    ],
)
def test_another_loader_on_the_line_keeps_the_functions(tmp_path, command):
    assert _reported(tmp_path, _program("print(used())", command)) == set()


def test_loading_files_by_path_keeps_functions_of_programs(tmp_path):
    files = _program("print(used())")
    files["load.py"] = (
        "import importlib.util, sys\n\n"
        "spec = importlib.util.spec_from_file_location('m', sys.argv[1])\n"
    )
    assert _reported(tmp_path, files) == set()
