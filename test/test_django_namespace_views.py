"""Django apps in a folder without ``__init__.py`` (implicit namespace
packages) register class-based views through ``from . import views`` just as
regular packages do, so the URL arguments of those views stay request data."""

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink

VIEWS = (
    "import os\n"
    "from django.db import connection\n"
    "from django.http import HttpResponse\n"
    "from django.views import View\n"
    "\n"
    "\n"
    "class FileView(View):\n"
    "    def get(self, request, name):\n"
    "        with open(os.path.join('/srv/files', name)) as f:\n"
    "            return HttpResponse(f.read())\n"
    "\n"
    "\n"
    "class SafeFileView(View):\n"
    "    def get(self, request, name):\n"
    "        with open(os.path.join('/srv/files', os.path.basename(name))) as f:\n"
    "            return HttpResponse(f.read())\n"
    "\n"
    "\n"
    "class LookupView(View):\n"
    "    def get(self, request, name):\n"
    "        with connection.cursor() as c:\n"
    "            c.execute(\"SELECT * FROM t WHERE name = '%s'\" % name)\n"
    "            return HttpResponse(str(c.fetchall()))\n"
)


def _scan(tmp_path: Path, files: dict[str, str]) -> set[tuple[int, str]]:
    root = tmp_path / "proj"
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, text)
    result = json.loads(
        analyze(str(root), enable_danger=True, grep_verify=False, conf=0)
    )
    return {
        (row["line"], row["rule_id"])
        for row in result.get("danger") or []
        if Path(row["file"]).name == "views.py"
        and row["rule_id"] in {"SKY-D211", "SKY-D215"}
    }


def test_views_registered_from_a_namespace_package_take_url_arguments(tmp_path):
    urls = (
        "from django.urls import path\n"
        "from . import views\n"
        "urlpatterns = [\n"
        "    path('f/<str:name>', views.FileView.as_view()),\n"
        "    path('g/<str:name>', views.SafeFileView.as_view()),\n"
        "    path('l/<str:name>', views.LookupView.as_view()),\n"
        "]\n"
    )
    found = _scan(tmp_path, {"shop/views.py": VIEWS, "shop/urls.py": urls})
    assert (9, "SKY-D215") in found
    assert (22, "SKY-D211") in found
    assert not any(line == 15 for line, _ in found)


def test_unregistered_views_in_a_namespace_package_stay_quiet(tmp_path):
    urls = (
        "from django.urls import path\n"
        "from . import other\n"
        "urlpatterns = [path('f/<str:name>', other.FileView.as_view())]\n"
    )
    found = _scan(tmp_path, {"shop/views.py": VIEWS, "shop/urls.py": urls})
    assert (9, "SKY-D215") not in found
