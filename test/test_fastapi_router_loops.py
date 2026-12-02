"""Routers included in a loop over a literal tuple or list are registered."""

import json

import pytest

from skylos.analyzer import analyze

ROUTES = {
    "shop/__init__.py": "",
    "shop/api/__init__.py": "",
    "shop/api/customers.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/customers')\n"
        "def customer_helper(): return 1\n"
        "@router.post('')\n"
        "def create_customer(): return customer_helper()\n"
    ),
    "shop/api/invoices.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/invoices')\n"
        "@router.get('/{invoice_id}')\n"
        "def get_invoice(invoice_id: int): return invoice_id\n"
    ),
    "shop/api/admin.py": (
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/admin')\n"
        "def admin_helper(): return 1\n"
        "@router.get('')\n"
        "def admin_panel(): return admin_helper()\n"
    ),
}
FACTORY = (
    "from fastapi import FastAPI\n"
    "from shop.api import admin, customers, invoices\n"
    "def create_app():\n"
    "    app = FastAPI()\n"
    "{body}"
    "    return app\n"
)
INCLUDES = {
    "module_tuple": (
        "    for module in (customers, invoices):\n"
        "        app.include_router(module.router)\n"
    ),
    "module_list": (
        "    for module in [customers, invoices]:\n"
        "        app.include_router(router=module.router, prefix='/v1')\n"
    ),
    "router_tuple": (
        "    for router in (customers.router, invoices.router):\n"
        "        app.include_router(router)\n"
    ),
    "direct": (
        "    app.include_router(customers.router)\n"
        "    app.include_router(invoices.router)\n"
    ),
}
LAUNCHES = {
    "module_call": "app = create_app()\n",
    "uvicorn_factory": "",
}
LIVE = ("shop.api.customers.create_customer", "shop.api.invoices.get_invoice")


def _scan(root, sources):
    for name, source in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(root), conf=0, grep_verify=False))
    assert not result.get("analysis_errors")
    return result


def _unused(result):
    return {item["full_name"] for item in result.get("unused_functions", [])}


def _evidence(result, name):
    symbol = next(
        item
        for item in result["dead_code_evidence"]["symbols"]
        if item["qualified_name"] == name
    )
    return {item["kind"] for item in symbol["evidence"]}


def _project(body, launch):
    sources = dict(ROUTES)
    sources["shop/main.py"] = FACTORY.format(body=body) + LAUNCHES[launch]
    if launch == "uvicorn_factory":
        sources["Dockerfile"] = (
            'FROM python:3.13\nCMD ["uvicorn", "shop.main:create_app", "--factory"]\n'
        )
    return sources


@pytest.mark.parametrize("launch", sorted(LAUNCHES))
@pytest.mark.parametrize("include", sorted(INCLUDES))
def test_routers_included_from_a_literal_loop_are_live(tmp_path, include, launch):
    result = _scan(tmp_path, _project(INCLUDES[include], launch))
    unused = _unused(result)
    for name in LIVE:
        assert name not in unused
        assert "framework_root" in _evidence(result, name)
    assert "shop.api.customers.customer_helper" not in unused
    assert "shop.api.admin.admin_panel" in unused
    assert "shop.api.admin.admin_helper" in unused


def test_router_module_left_out_of_the_loop_stays_unused(tmp_path):
    body = (
        "    for module in (customers,):\n"
        "        app.include_router(module.router)\n"
    )
    result = _scan(tmp_path, _project(body, "module_call"))
    unused = _unused(result)
    assert "shop.api.customers.create_customer" not in unused
    assert "shop.api.invoices.get_invoice" in unused
    assert "shop.api.admin.admin_panel" in unused


def test_loop_that_can_skip_an_element_only_possibly_includes_it(tmp_path):
    body = (
        "    for module in (customers, invoices):\n"
        "        if module is admin:\n"
        "            continue\n"
        "        app.include_router(module.router)\n"
    )
    result = _scan(tmp_path, _project(body, "module_call"))
    unused = _unused(result)
    for name in LIVE:
        assert name not in unused
        assert "framework_root" not in _evidence(result, name)
    assert "shop.api.admin.admin_panel" in unused


def test_loop_over_an_unknown_iterable_is_unchanged(tmp_path):
    body = (
        "    for module in load_modules():\n"
        "        app.include_router(module.router)\n"
    )
    source = _project(body, "module_call")
    source["shop/main.py"] = source["shop/main.py"].replace(
        "def create_app", "def load_modules(): return ()\ndef create_app"
    )
    result = _scan(tmp_path, source)
    unused = _unused(result)
    for name in LIVE:
        assert name in unused


def test_literal_loop_registration_runs_its_dependencies(tmp_path):
    result = _scan(
        tmp_path,
        {
            "main.py": "from fastapi import FastAPI, Depends\napp = FastAPI()\n"
            "def dependency(): return 1\n"
            "def endpoint(\n    value=Depends(dependency),\n):\n    return 1\n"
            "for path in ('/a', '/b'):\n    app.add_api_route(path, endpoint)\n"
        },
    )
    assert "framework_root" in _evidence(result, "main.dependency")
    assert "main.endpoint.value" not in {
        item["full_name"] for item in result.get("unused_parameters", [])
    }
