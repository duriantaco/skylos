"""Static regression checks for the Django lookup in skylos#1448."""

import json
from pathlib import Path
from shutil import copytree

import pytest

from skylos.analyzer import analyze


@pytest.fixture
def project(tmp_path):
    root = Path(__file__).parents[1] / "corpus/fixtures/django_model_lookup"
    return copytree(root, tmp_path / "project")


def _scan(project, confidence=80, *, executed=False):
    report = json.loads(
        analyze(str(project), conf=confidence, grep_verify=False, grep_cache=False)
    )
    assert not report.get("analysis_errors")
    unused = {row["full_name"] for row in report["unused_functions"]}
    assert "shop.models.never_called" in unused
    execution = {
        item["kind"]
        for row in report["dead_code_evidence"]["symbols"]
        if row["qualified_name"] == "shop.models.Order.receipt"
        for item in row["evidence"]
    }
    if executed:
        assert "top_level_execution" in execution
    else:
        assert {"top_level_execution", "reachable_from_root"}.isdisjoint(execution)
    return unused


@pytest.mark.parametrize("confidence", [0, 80])
def test_model_lookup_keeps_method_and_helper(project, confidence):
    assert _scan(project, confidence, executed=True) == {"shop.models.never_called"}


def test_named_manager_through_factory_and_local(project):
    models = project / "shop/models.py"
    models.write_text(
        models.read_text().replace(
            "    total =", "    published = models.Manager()\n    total ="
        )
    )
    (project / "main.py").write_text(
        "from shop.models import Order as Purchase\n"
        "def load():\n"
        "    return Purchase.published.get(pk=1)\n"
        "item = load()\n"
        "print(item.receipt())\n"
    )
    assert _scan(project, executed=True) == {"shop.models.never_called"}


def test_uncalled_lookup_cannot_keep_helper_alive(project):
    (project / "main.py").write_text(
        "from shop.models import Order\n"
        "def unused():\n"
        "    return Order.objects.get(pk=1).receipt()\n"
    )
    assert "shop.models.total_with_tax" in _scan(project)


@pytest.mark.parametrize(
    "change",
    [
        "class Order:",
        (
            "class CustomManager(models.Manager):\n"
            "    def get(self, **kwargs): return None\n"
            "class Order(models.Model):\n    objects = CustomManager()"
        ),
        "class Order(models.Model):\n    archive = models.Manager()",
        "class Order(models.Model):\n    class Meta:\n        abstract = True",
        "class Order(models.Model):\n    class Meta:\n        abstract: bool = True",
        "class Order(models.Model):\n    @classmethod\n    def from_db(cls, *args): return None",
    ],
)
def test_unproven_manager_result_cannot_keep_helper_alive(project, change):
    models = project / "shop/models.py"
    models.write_text(models.read_text().replace("class Order(models.Model):", change))
    assert "shop.models.total_with_tax" in _scan(project)


def test_local_django_module_does_not_prove_model_lookup(project):
    (project / "django.py").write_text("")
    assert "shop.models.total_with_tax" in _scan(project)


@pytest.mark.parametrize(
    "target",
    [
        "Order.objects",
        "Order.objects.get",
        "Order.objects.get_queryset",
        "Order.objects.model",
        "Order.receipt",
    ],
)
def test_replaced_member_cannot_keep_helper_alive(project, target):
    main = project / "main.py"
    main.write_text(main.read_text().replace("print(", f"{target} = None\nprint("))
    assert "shop.models.total_with_tax" in _scan(project)


def test_lookup_replaced_in_calling_function(project):
    (project / "main.py").write_text(
        "from shop.models import Order\n"
        "def run():\n"
        "    Order.objects.get = lambda **kwargs: None\n"
        "    return Order.objects.get(pk=1).receipt()\n"
        "run()\n"
    )
    assert "shop.models.total_with_tax" in _scan(project)


def test_only_method_on_returned_model_keeps_helper_alive(project):
    models = project / "shop/models.py"
    with models.open("a") as stream:
        stream.write(
            "\nclass Other(models.Model):\n"
            "    def receipt(self): return _unused()\n"
            "def _unused(): return None\n"
        )
    with (project / "main.py").open("a") as stream:
        stream.write("from shop.models import Other\nOther.objects.get(pk=1)\n")
    unused = _scan(project, executed=True)
    assert "shop.models._unused" in unused
    assert "shop.models.total_with_tax" not in unused


def test_model_inherits_standard_manager_and_method_from_abstract_base(project):
    models = project / "shop/models.py"
    models.write_text(
        models.read_text().replace(
            "class Order(models.Model):",
            "class Base(models.Model):\n"
            "    objects = models.Manager()\n"
            "    class Meta:\n"
            "        abstract = True",
        )
        + "\nclass Order(Base): pass\n"
    )
    report = json.loads(
        analyze(str(project), conf=0, grep_verify=False, grep_cache=False)
    )
    assert not report.get("analysis_errors")
    unused = {row["full_name"] for row in report["unused_functions"]}
    assert unused == {"shop.models.never_called"}
