"""A module-level Celery app is loaded by celery -A even if unused in code."""

import json
import textwrap

import pytest

from skylos.analyzer import analyze
from test.fixture_paths import write_fixture


def _unused_variables(tmp_path, files):
    for name, source in files.items():
        write_fixture(tmp_path, name, textwrap.dedent(source).lstrip(), overwrite=True)
    result = json.loads(analyze(str(tmp_path), conf=0, grep_verify=False))
    return {item["name"] for item in result.get("unused_variables", [])}, {
        item["name"] for item in result.get("unused_functions", [])
    }


def test_celery_app_in_package_layout_is_live(tmp_path):
    unused_vars, unused_funcs = _unused_variables(
        tmp_path,
        {
            "proj/__init__.py": "from proj import celery\n",
            "proj/celery.py": (
                "from celery import Celery\n\n"
                'app = Celery("proj", task_routes=("proj.router.route_task",))\n'
            ),
            "proj/router.py": (
                "def route_task(name, args, kwargs, options, task=None, **kw):\n"
                '    return {"queue": "special"}\n\n\n'
                "def never_called():\n"
                "    return 0\n"
            ),
        },
    )
    assert "app" not in unused_vars
    assert "never_called" in unused_funcs


@pytest.mark.parametrize(
    "source",
    [
        'import celery\n\napp = celery.Celery("proj")\n',
        'from celery import Celery as Factory\n\ncelery = Factory("proj")\n',
        'from celery import Celery\n\nworker = Celery("proj")\n',
        'from celery import Celery\n\napp: Celery = Celery("proj")\n',
        'from celery import Celery\n\napp = worker = Celery("proj")\n',
    ],
)
def test_module_level_celery_app_spellings_are_live(tmp_path, source):
    unused_vars, _ = _unused_variables(
        tmp_path, {"tasks.py": source + "\n\ndef never_called():\n    return 0\n"}
    )
    assert unused_vars == set()


def test_reassigned_celery_app_is_still_reported(tmp_path):
    unused_vars, _ = _unused_variables(
        tmp_path,
        {
            "tasks.py": (
                'from celery import Celery\n\napp = Celery("proj")\napp = object()\n'
            )
        },
    )
    assert "app" in unused_vars


def test_class_attribute_celery_app_is_still_reported(tmp_path):
    unused_vars, _ = _unused_variables(
        tmp_path,
        {
            "tasks.py": (
                "from celery import Celery\n\n\n"
                "class Holder:\n"
                '    app = Celery("proj")\n'
            )
        },
    )
    assert "app" in unused_vars


def test_lookalike_celery_class_is_not_an_app(tmp_path):
    unused_vars, _ = _unused_variables(
        tmp_path,
        {
            "celery.py": "class Celery:\n    pass\n",
            "tasks.py": 'from celery import Celery\n\napp = Celery("proj")\n',
        },
    )
    assert "app" in unused_vars
