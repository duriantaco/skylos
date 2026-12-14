"""Laravel listeners that event discovery finds, and classes it does not."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze

_COMPOSER = (
    '{"require": {"laravel/framework": "^%s.0"},'
    ' "autoload": {"psr-4": {"App\\\\": "app/"}}}'
)
_BOOTSTRAP = """<?php
use Illuminate\\Foundation\\Application;
return Application::configure(basePath: dirname(__DIR__))%s->create();
"""
_PROVIDER = """<?php
namespace App\\Providers;
use Illuminate\\Foundation\\Support\\Providers\\EventServiceProvider as Base;
class EventServiceProvider extends Base { %s }
"""
_HANDLE = "public function handle(Paid $event): void {}"
_DOMAIN = "app/Domain/Orders/Listeners/SendBill.php"


def _php_class(path: str, body: str, start: str = "class SendBill", uses="") -> str:
    namespace = path.rpartition("/")[0].replace("app", "App", 1).replace("/", "\\")
    return (
        f"<?php\nnamespace {namespace};\nuse App\\Events\\Paid;\n"
        f"use App\\Events\\Sent;\n{uses}{start} {{ {body} }}\n"
    )


def _is_dead(tmp_path, files: dict[str, str], *, version=11, bootstrap="") -> bool:
    project = {
        "composer.json": _COMPOSER % version,
        "app/Events/Paid.php": "<?php\nnamespace App\\Events;\nclass Paid {}\n",
        "app/Events/Sent.php": "<?php\nnamespace App\\Events;\nclass Sent {}\n",
        "routes/web.php": (
            "<?php\nevent(new \\App\\Events\\Paid);\nevent(new \\App\\Events\\Sent);\n"
        ),
    }
    if version >= 11:
        project["bootstrap/app.php"] = _BOOTSTRAP % bootstrap
    for name, source in {**project, **files}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path)))
    assert result.get("analysis_errors", []) == []
    return "SendBill" in {row["simple_name"] for row in result["unused_classes"]}


@pytest.mark.parametrize(
    ("body", "is_dead"),
    [
        (_HANDLE, False),
        ("public function handleOrder(Paid $event): void {}", False),
        ("public function __invoke(Paid $event): void {}", False),
        ("public function handle(Paid|Sent $event): void {}", False),
        ("public function handle($event): void {}", True),
        ("public function handle(string $event): void {}", True),
        ("public function run(Paid $event): void {}", True),
        ("private function handle(Paid $event): void {}", True),
    ],
)
def test_discovery_needs_a_public_typed_handler(tmp_path, body, is_dead):
    path = "app/Listeners/SendBill.php"
    assert _is_dead(tmp_path, {path: _php_class(path, body)}) is is_dead


@pytest.mark.parametrize(
    ("folder", "handler", "is_dead"),
    [
        ("app/Listeners", _HANDLE, False),
        ("app/Support", _HANDLE, False),
        ("app/Support", "public function handle($event): void {}", True),
    ],
)
def test_handler_of_a_base_class_counts(tmp_path, folder, handler, is_dead):
    path = "app/Listeners/SendBill.php"
    base = f"{folder}/BaseListener.php"
    uses = "use App\\Support\\BaseListener;\n" if folder == "app/Support" else ""
    files = {
        path: _php_class(path, "", "class SendBill extends BaseListener", uses),
        base: _php_class(base, handler, "abstract class BaseListener"),
    }
    assert _is_dead(tmp_path, files) is is_dead


def test_handler_of_a_trait_counts(tmp_path):
    path = "app/Listeners/SendBill.php"
    trait = "app/Listeners/Handles.php"
    files = {
        path: _php_class(path, "use Handles;"),
        trait: _php_class(trait, _HANDLE, "trait Handles"),
    }
    assert not _is_dead(tmp_path, files)


@pytest.mark.parametrize(
    ("bootstrap", "is_dead"),
    [
        ("->withEvents(discover: [__DIR__.'/../app/Domain/Orders/Listeners'])", False),
        ("->withEvents([app_path('Domain/Orders/Listeners')])", False),
        ("->withEvents([base_path('app/Domain/Orders/Listeners')])", False),
        ("->withEvents([__DIR__.'/../app/Domain/*/Listeners'])", False),
        ("->withEvents([$folder])", False),
        ("->withEvents([__DIR__.'/../app/Domain/Users/Listeners'])", True),
        ("->withEvents([__DIR__.'/../app/Domain/Orders/Listen'])", True),
        ("/* ->withEvents([app_path('Domain/Orders/Listeners')]) */", True),
        ("->withEvents(discover: false)", True),
        ("", True),
    ],
)
def test_folders_given_to_with_events(tmp_path, bootstrap, is_dead):
    files = {_DOMAIN: _php_class(_DOMAIN, _HANDLE)}
    assert _is_dead(tmp_path, files, bootstrap=bootstrap) is is_dead


@pytest.mark.parametrize(
    ("discovers", "is_dead"), [("return true;", False), ("return false;", True)]
)
def test_folders_of_an_older_event_provider(tmp_path, discovers, is_dead):
    body = (
        f"public function shouldDiscoverEvents(): bool {{ {discovers} }} "
        "protected function discoverEventsWithin(): array "
        "{ return [$this->app->path('Domain/Orders/Listeners')]; }"
    )
    files = {
        _DOMAIN: _php_class(_DOMAIN, _HANDLE),
        "app/Providers/EventServiceProvider.php": _PROVIDER % body,
    }
    assert _is_dead(tmp_path, files, version=10) is is_dead
