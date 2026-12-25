import json

from skylos.analyzer import analyze


def test_drf_action_and_inline_ignore_callers_keep_callees_alive(tmp_path):
    (tmp_path / "views.py").write_text(
        """from rest_framework import viewsets
from rest_framework.decorators import action
from rest_framework.response import Response


def is_known(device):
    return device == "a"


def never_called():
    return 0


class DeviceViewSet(viewsets.GenericViewSet):
    @action(detail=False, methods=["post"])
    def start(self, request):
        return Response(is_known(request.data["device"]))
""",
        encoding="utf-8",
    )
    (tmp_path / "urls.py").write_text(
        """from rest_framework.routers import DefaultRouter
from views import DeviceViewSet

router = DefaultRouter()
router.register("devices", DeviceViewSet, basename="device")
urlpatterns = router.urls
""",
        encoding="utf-8",
    )
    (tmp_path / "settings.py").write_text(
        """SECRET_KEY = "test"
ROOT_URLCONF = "urls"
ALLOWED_HOSTS = ["*"]
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "rest_framework",
]
""",
        encoding="utf-8",
    )
    (tmp_path / "plugin.py").write_text(
        """def helper():
    return 1


def plugin_hook():  # skylos: ignore
    return helper()
""",
        encoding="utf-8",
    )

    result = json.loads(analyze(str(tmp_path), conf=80, grep_verify=False))
    unused = {item["name"] for item in result.get("unused_functions", [])}

    assert "never_called" in unused
    assert "is_known" not in unused
    assert "helper" not in unused
