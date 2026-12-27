"""Regression coverage for the router example in duriantaco/skylos#1401."""

import json
from pathlib import Path
from shutil import copytree

import pytest

from skylos.analyzer import analyze


@pytest.fixture
def project(tmp_path):
    root = Path(__file__).parents[1] / "corpus/fixtures/drf_router"
    return copytree(root, tmp_path / "app")


def _scan(root, confidence=80):
    report = json.loads(
        analyze(str(root), conf=confidence, grep_verify=False, grep_cache=False)
    )
    assert not report.get("analysis_errors")
    unused = {item["full_name"] for item in report["unused_functions"]}
    symbol = next(
        row
        for row in report["dead_code_evidence"]["symbols"]
        if row["qualified_name"] == "views.DeviceViewSet.start"
    )
    assert "views.never_called" in unused
    return unused, {item["kind"] for item in symbol["evidence"]}


@pytest.mark.parametrize("confidence", [0, 60, 80])
def test_mounted_action_keeps_its_helper_at_any_threshold(project, confidence):
    unused, evidence = _scan(project, confidence)
    assert "framework_root" in evidence
    assert unused == {"views.never_called"}


@pytest.mark.parametrize(
    "mount",
    [
        "urlpatterns = [path('api/', include(selected.urls))]\n",
        "urlpatterns = []\nurlpatterns += selected.urls\n",
    ],
)
def test_mounted_router_alias_and_inherited_action(project, mount):
    views = project / "views.py"
    with views.open("a") as stream:
        stream.write("\nclass Child(DeviceViewSet):\n    pass\n")
    urls = project / "urls.py"
    urls.write_text(
        "from django.urls import include, path\n"
        "from rest_framework import routers as api\n"
        "from views import Child as Endpoint\n"
        "selected = api.SimpleRouter()\n"
        "alias = selected\n"
        "alias.register(prefix='path', viewset=Endpoint, basename='device')\n" + mount
    )
    unused, evidence = _scan(project)
    assert "framework_root" in evidence
    assert "views.is_known" not in unused


@pytest.mark.parametrize(
    "change",
    [
        "unused",
        "replaced",
        "late",
        "mutated",
        "overridden",
        "shadowed",
        "disabled",
        "restricted",
        "missing_lookup",
        "wrong_router",
    ],
)
def test_inactive_actions_never_protect_their_helpers(project, change):
    urls = project / "urls.py"
    source = urls.read_text()
    registration = 'router.register("devices", DeviceViewSet, basename="device")\n'
    if change == "unused":
        urls.write_text(source.replace(registration, ""))
    elif change == "replaced":
        urls.write_text(source + "urlpatterns = []\n")
    elif change == "late":
        urls.write_text(source.replace(registration, "") + registration)
    elif change == "mutated":
        urls.write_text(source + "urlpatterns.clear()\n")
    elif change == "overridden":
        urls.write_text(source + "DeviceViewSet.start = None\n")
    elif change == "shadowed":
        (project / "rest_framework.py").write_text("")
    elif change == "wrong_router":
        urls.write_text(
            source.replace("urlpatterns =", "router = DefaultRouter()\nurlpatterns =")
        )
    elif change in {"restricted", "missing_lookup"}:
        views = project / "views.py"
        detail = (
            "detail=True"
            if change == "missing_lookup"
            else "detail=False, http_method_names=['get']"
        )
        views.write_text(views.read_text().replace("detail=False", detail))
    elif change == "disabled":
        with (project / "views.py").open("a") as stream:
            stream.write("    http_method_names = ['get']\n")
    unused, evidence = _scan(project)
    assert "framework_root" not in evidence
    assert "views.is_known" in unused
