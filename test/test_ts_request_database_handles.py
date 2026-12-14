"""A database handle that travels on the request or response object."""

import pytest

from skylos.visitors.languages.typescript.core import TypeScriptCore
from skylos.visitors.languages.typescript.express_taint import scan_request_taint

_EXPRESS = (
    'import express from "express";\nconst app = express();\n'
    'app.get("/", async (req, res) => {{ {} }});\n'
)
_HONO = (
    'import {{ Hono }} from "hono";\nconst app = new Hono();\n'
    'app.get("/", async (c) => {{ {} }});\n'
)
_PLAIN = "export async function load(req: any, pool: any) {{ {} }}\n"
_TEXT = "\"SELECT * FROM t WHERE a = '\" + req.query.v + \"'\""
_HONO_TEXT = "\"SELECT * FROM t WHERE a = '\" + c.req.query(\"v\") + \"'\""

_SQL = {
    "req.db": (_EXPRESS, f"await req.db.query({_TEXT});"),
    "req.app.locals": (_EXPRESS, f"await req.app.locals.db.query({_TEXT});"),
    "req.app.get": (_EXPRESS, f'await req.app.get("db").query({_TEXT});'),
    "res.locals": (_EXPRESS, f"await res.locals.db.query({_TEXT});"),
    "worker_binding": (_HONO, f"await c.env.DB.prepare({_HONO_TEXT}).all();"),
    "second_parameter": (_PLAIN, f"return pool.query({_TEXT});"),
}
_MONGO = {
    "req.db": 'await req.db.collection("u").findOne({ name: req.body.name });',
    "res.locals": 'await res.locals.db.collection("u").findOne({ a: req.body.a });',
}
_QUIET = {
    "placeholder": (
        _EXPRESS,
        'await req.db.query("SELECT * FROM t WHERE a = $1", [req.query.v]);',
    ),
    "number": (
        _EXPRESS,
        'await req.db.query("SELECT * FROM t LIMIT " + Number(req.query.v));',
    ),
    "bound_worker_query": (
        _HONO,
        'await c.env.DB.prepare("SELECT * FROM t WHERE a = ?")'
        '.bind(c.req.query("v")).all();',
    ),
    "request_getter": (_EXPRESS, 'req.get("select a from " + req.query.v);'),
    "context_request_getter": (
        _HONO,
        'c.req.query("select a from " + c.req.query("v"));',
    ),
    "array_in_the_body": (_EXPRESS, "res.json(req.body.items.find(req.body.q));"),
    "text_filter": (
        _EXPRESS,
        'await req.db.collection("u").findOne({ name: String(req.body.name) });',
    ),
}


def _rules(tmp_path, template, body):
    file = tmp_path / "app.ts"
    file.write_text(template.format(body), encoding="utf-8")
    source = file.read_bytes()
    root = TypeScriptCore(str(file), source).root_node
    findings = scan_request_taint(root, source, str(file)).findings
    return [finding["rule_id"] for finding in findings]


@pytest.mark.parametrize("name", _SQL)
def test_sql_text_sent_through_the_handle_is_reported(tmp_path, name):
    assert _rules(tmp_path, *_SQL[name]) == ["SKY-D211"]


@pytest.mark.parametrize("name", _MONGO)
def test_a_filter_sent_through_the_handle_is_reported(tmp_path, name):
    assert _rules(tmp_path, _EXPRESS, _MONGO[name]) == ["SKY-D238"]


@pytest.mark.parametrize("name", _QUIET)
def test_safe_queries_and_request_methods_are_not(tmp_path, name):
    assert _rules(tmp_path, *_QUIET[name]) == []
