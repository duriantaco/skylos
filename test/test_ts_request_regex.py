"""SKY-D389 for TS/JS: request text used as the pattern of ``new RegExp()``.

JavaScript's RegExp backtracks, so a whole pattern from the request is
reported as well as a part of one. Escaped text, library and other-file
helpers, literal allowlists, values that are not request data and test files
stay quiet."""

import textwrap

import pytest

from skylos.visitors.languages.typescript.danger import scan_danger

try:
    from tree_sitter import Language, Parser
    import tree_sitter_typescript

    TS_LANG = Language(tree_sitter_typescript.language_typescript())
except Exception:  # pragma: no cover - optional dependency
    TS_LANG = None

pytestmark = pytest.mark.skipif(TS_LANG is None, reason="tree-sitter-typescript missing")

HEADER = """
import express, { Request, Response } from 'express';
import escapeRegExp from 'lodash/escapeRegExp';
import _ from 'lodash';
import { cleanPattern } from './text';
import { db } from './db';
import config from './config';
const app = express();
const router = express.Router();
"""


def _scan(body: str, file_path: str = "src/routes/search.ts") -> list[dict]:
    source = (HEADER + textwrap.dedent(body)).encode()
    tree = Parser(TS_LANG).parse(source)
    return scan_danger(tree.root_node, file_path, TS_LANG, source)


def _d389(body: str, file_path: str = "src/routes/search.ts") -> list[dict]:
    return [f for f in _scan(body, file_path) if f["rule_id"] == "SKY-D389"]


POSITIVES = {
    "whole_query_pattern": """
        app.get('/search', (req, res) => {
          const re = new RegExp(req.query.q as string, 'i');
          res.json(items.filter((item) => re.test(item.name)));
        });
        """,
    "anchored_concatenation": """
        router.get('/users/:name', (req: Request, res: Response) => {
          const re = new RegExp('^' + req.params.name + '$');
          res.json(users.filter((u) => re.test(u)));
        });
        """,
    "template_through_local": """
        app.post('/filter', (req, res) => {
          const { prefix } = req.body;
          const term = prefix.trim().toLowerCase();
          const re = new RegExp(`^${term}-\\\\d+$`);
          res.json({ ok: re.test(req.body.value) });
        });
        """,
    "call_without_new": """
        app.get('/match', (req, res) => {
          res.json({ ok: RegExp(String(req.query.pattern)).test('abc') });
        });
        """,
    "header_value": """
        app.get('/tenant', (req, res) => {
          const host = req.headers['x-tenant'];
          const re = new RegExp(host + '\\\\.example\\\\.com$');
          res.json({ ok: re.test(req.hostname) });
        });
        """,
    "joined_list": """
        app.get('/tags', (req, res) => {
          const tags = String(req.query.tags).split(',');
          const re = new RegExp(tags.join('|'));
          res.json(posts.filter((p) => re.test(p.tag)));
        });
        """,
    "lookup_in_request_object": """
        app.get('/field/:name', (req, res) => {
          const name = req.params.name;
          if (!req.query[name]) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp(name).test('x') });
        });
        """,
    "lookup_that_does_not_exit": """
        const seen: Record<string, number> = {};
        app.get('/count/:name', (req, res) => {
          const name = req.params.name;
          if (!seen[name]) {
            seen[name] = 0;
          }
          res.json({ ok: new RegExp(name).test('x') });
        });
        """,
    "lookup_of_another_value": """
        const handlers: Record<string, unknown> = {};
        app.get('/run/:name', (req, res) => {
          if (!handlers[req.params.name]) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp(String(req.query.q)).test('x') });
        });
        """,
    "lookup_in_collection_given_request_keys": """
        const seen: Record<string, number> = {};
        app.get('/mark', (req, res) => {
          seen[String(req.query.tag)] = 1;
          const name = String(req.query.name);
          if (!seen[name]) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp(name).test('x') });
        });
        """,
    "lookup_in_set_filled_by_another_route": """
        const names = new Set<string>();
        app.post('/names', (req, res) => {
          names.add(String(req.body.name));
          res.status(201).end();
        });
        app.get('/names/:name', (req, res) => {
          if (!names.has(req.params.name)) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp(req.params.name).test('x') });
        });
        """,
    "same_file_helper_keeps_text": """
        function wrap(text: string) {
          return '(' + text + ')';
        }
        app.get('/wrap', (req, res) => {
          res.json({ ok: new RegExp(wrap(req.query.q as string)).test('x') });
        });
        """,
}


@pytest.mark.parametrize("name", sorted(POSITIVES))
def test_request_pattern_is_reported(name):
    hits = _d389(POSITIVES[name])
    assert len(hits) == 1, hits
    finding = hits[0]
    assert finding["severity"] == "MEDIUM"
    assert "ReDoS" in finding["message"]
    assert finding["security_evidence"]["evidence_kind"] == "ts_request_taint"


def test_finding_is_on_the_constructor_line():
    body = """
        app.get('/search', (req, res) => {
          const q = req.query.q as string;

          const re = new RegExp(q);
          res.json({ ok: re.test('x') });
        });
        """
    hits = _d389(body)
    assert [f["line"] for f in hits] == [HEADER.count("\n") + 5]


NEGATIVES = {
    "replace_escape": """
        app.get('/search', (req, res) => {
          const q = String(req.query.q).replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
          res.json({ ok: new RegExp(q, 'i').test('x') });
        });
        """,
    "replace_strip": """
        app.get('/search', (req, res) => {
          const q = String(req.query.q).replace(/[^a-z0-9]/gi, '');
          res.json({ ok: new RegExp('^' + q).test('x') });
        });
        """,
    "lodash_default_import": """
        app.get('/search', (req, res) => {
          res.json({ ok: new RegExp(escapeRegExp(req.query.q as string)).test('x') });
        });
        """,
    "lodash_namespace": """
        app.get('/search', (req, res) => {
          res.json({ ok: new RegExp('^' + _.escapeRegExp(req.query.q) + '$').test('x') });
        });
        """,
    "same_file_escape_helper": """
        function escapeRegex(text: string) {
          return text.replace(/[-/\\\\^$*+?.()|[\\]{}]/g, '\\\\$&');
        }
        app.get('/search', (req, res) => {
          res.json({ ok: new RegExp(escapeRegex(req.query.q as string)).test('x') });
        });
        """,
    "same_file_arrow_escape_helper": """
        const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');
        app.get('/search', (req, res) => {
          res.json({ ok: new RegExp(`^${escapeRe(req.params.id)}$`).test('x') });
        });
        """,
    "other_file_helper": """
        app.get('/search', (req, res) => {
          res.json({ ok: new RegExp(cleanPattern(req.query.q)).test('x') });
        });
        """,
    "literal_pattern": """
        app.get('/search', (req, res) => {
          const re = new RegExp('^[a-z]+$', 'i');
          res.json({ ok: re.test(String(req.query.q)) });
        });
        """,
    "allowlisted": """
        app.get('/sort', (req, res) => {
          const field = String(req.query.field);
          if (!['name', 'date'].includes(field)) {
            return res.status(400).end();
          }
          res.json({ ok: new RegExp(field).test('name') });
        });
        """,
    "strict_check": """
        app.get('/sort', (req, res) => {
          const field = String(req.query.field);
          if (!/^[a-z]+$/.test(field)) {
            return res.status(400).end();
          }
          res.json({ ok: new RegExp(field).test('name') });
        });
        """,
    "number": """
        app.get('/page', (req, res) => {
          const n = parseInt(String(req.query.n), 10);
          res.json({ ok: new RegExp('^a{' + n + '}$').test('aaa') });
        });
        """,
    "database_value": """
        app.get('/rules', async (req, res) => {
          const rule = await db.rule.findFirst({ where: { id: 1 } });
          res.json({ ok: new RegExp(rule.pattern).test('x') });
        });
        """,
    "config_value": """
        app.get('/health', (req, res) => {
          res.json({ ok: new RegExp(config.allowedHosts).test(req.hostname) });
        });
        """,
    "request_used_only_as_input": """
        app.get('/search', (req, res) => {
          const re = /^[a-z]+$/;
          res.json({ ok: new RegExp(re.source, 'i').test(String(req.query.q)) });
        });
        """,
    "shadowed_regexp": """
        function RegExp(p: string) {
          return { test: (s: string) => s === p };
        }
        app.get('/search', (req, res) => {
          res.json({ ok: RegExp(req.query.q as string).test('x') });
        });
        """,
    "member_regexp": """
        app.get('/search', (req, res) => {
          res.json({ ok: new re2.RegExp(req.query.q as string).test('x') });
        });
        """,
    "known_key_lookup": """
        const handlers: Record<string, () => void> = {};
        app.get('/run/:name', (req, res) => {
          const name = req.params.name;
          if (!handlers[name]) {
            return res.status(404).send('unknown');
          }
          res.json({ ok: new RegExp(`^/run/${name}/?`).test(req.path) });
        });
        """,
    "composite_key_lookup": """
        class Server {
          triggers: Record<string, unknown> = {};
          handle(req: Request, res: Response) {
            let id: string = req.params.name;
            if (req.params.region) {
              id = `${req.params.region}-${id}`;
            }
            if (!this.triggers[id]) {
              res.status(404).send(`unknown ${id}`);
              return;
            }
            const path = req.url.replace(new RegExp(`/[^/]*/${req.params.name}/?`), '/');
            res.send(path);
          }
        }
        app.get('/:region/:name', (req, res) => new Server().handle(req, res));
        router.get('/fn/:region/:name', (req: Request, res: Response) => {
          let id: string = req.params.name;
          if (req.params.region) {
            id = `${req.params.region}-${id}`;
          }
          if (!registry[id]) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp(`/${req.params.name}/?`).test(req.path) });
        });
        """,
    "known_map_has": """
        const routes = new Map<string, string>();
        app.get('/r/:name', (req, res) => {
          if (!routes.has(req.params.name)) {
            return res.status(404).end();
          }
          res.json({ ok: new RegExp('^' + req.params.name).test(req.path) });
        });
        """,
    "inside_a_positive_lookup": """
        const handlers: Record<string, unknown> = {};
        app.get('/run/:name', (req, res) => {
          const name = String(req.params.name);
          if (handlers[name]) {
            res.json({ ok: new RegExp(name).test('x') });
          }
        });
        """,
    "outside_a_handler": """
        export function build(pattern: string) {
          return new RegExp(pattern);
        }
        """,
}


@pytest.mark.parametrize("name", sorted(NEGATIVES))
def test_escaped_fixed_or_unknown_pattern_is_quiet(name):
    assert _d389(NEGATIVES[name]) == []


@pytest.mark.parametrize(
    "file_path",
    [
        "src/routes/search.test.ts",
        "src/routes/search.spec.ts",
        "src/__tests__/search.ts",
        "test/routes/search.ts",
    ],
)
def test_test_files_are_quiet(file_path):
    body = POSITIVES["whole_query_pattern"]
    assert _d389(body, file_path) == []
    assert len(_d389(body)) == 1


def test_other_request_findings_in_test_files_are_kept():
    body = """
        import { exec } from 'child_process';
        app.get('/ping', (req, res) => {
          exec('ping ' + req.query.host, () => res.end());
        });
        """
    rules = {f["rule_id"] for f in _scan(body, "src/routes/ping.spec.ts")}
    assert "SKY-D212" in rules
