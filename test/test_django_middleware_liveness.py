"""Django's handler and MiddlewareMixin dispatch different middleware hooks."""

from pathlib import Path

import pytest

from test.web_framework_fixtures import _scan, _unused

MIDDLEWARE = """
class Plain:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request): return self.get_response(request)
    def process_request(self, request): return None
    def process_view(self, request, view, args, kwargs): return None
    def process_exception(self, request, exception): return None
    def process_template_response(self, request, response): return response
    def process_response(self, request, response): return response
    def never_called(self): return 0
class Unlisted:
    def process_exception(self, request, exception): return None
"""


def _sources(settings):
    return {
        "app/__init__.py": "",
        "app/settings.py": "INSTALLED_APPS = ['app']\nSECRET_KEY = 'x'\n" + settings,
        "app/middleware.py": MIDDLEWARE,
    }


@pytest.mark.parametrize(
    "settings",
    [
        "MIDDLEWARE = ['app.middleware.Plain']\n",
        "MIDDLEWARE = []\nMIDDLEWARE.append('app.middleware.Plain')\n",
    ],
)
def test_hooks_of_listed_middleware_are_live(tmp_path, settings):
    result = _scan(tmp_path, _sources(settings))
    unused = _unused(result)
    for hook in ["process_view", "process_exception", "process_template_response"]:
        assert "app.middleware.Plain." + hook not in unused
    # Only MiddlewareMixin.__call__ runs these two.
    for method in ["process_request", "process_response", "never_called"]:
        assert "app.middleware.Plain." + method in unused
    assert "app.middleware.Unlisted" in _unused(result, "unused_classes")


def test_middleware_named_in_another_setting_is_not_registered(tmp_path):
    result = _scan(
        tmp_path, _sources("MIDDLEWARE = []\nEXTRA = 'app.middleware.Plain'\n")
    )
    assert not any(
        item["reason"] == "django_web_middleware"
        for item in result["analysis_summary"]["dead_code_liveness"]["rescued"]
    )


def _mixin_sources():
    sources = _sources(
        "MIDDLEWARE = ['app.middleware.Active', 'app.middleware.Bypass', "
        "'app.middleware.Deferred']\n"
    )
    fixture = Path(__file__).parents[1] / "corpus/fixtures/django_registered_mixin"
    sources["app/middleware.py"] = (fixture / "middleware.py").read_text()
    return sources


def test_only_registered_mixin_dispatch_reaches_request_and_response(tmp_path):
    result = _scan(tmp_path, _mixin_sources())
    assert {
        item["name"]
        for item in result["analysis_summary"]["dead_code_liveness"]["rescued"]
        if item["reason"] == "django_web_middleware"
    } == {
        "app.middleware.Active.process_request",
        "app.middleware.Active.process_response",
    }
    unused = _unused(result)
    assert "app.middleware.request_value" not in unused
    assert "app.middleware.Bypass.process_request" in unused
    assert "app.middleware.Deferred.process_request" in unused
    assert "app.middleware.Deferred.process_response" in unused
    assert "app.middleware.Unlisted" in _unused(result, "unused_classes")


def test_replacing_the_inherited_dispatcher_leaves_the_hook_unused(tmp_path):
    sources = _mixin_sources()
    sources["app/middleware.py"] += "\nBase.__call__ = Bypass.__call__\n"
    unused = _unused(_scan(tmp_path, sources))
    assert "app.middleware.Active.process_request" in unused
    assert "app.middleware.Active.process_response" in unused
    assert "app.middleware.request_value" in unused
