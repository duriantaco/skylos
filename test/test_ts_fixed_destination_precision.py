"""TS/JS request, redirect and HTML sinks whose value the code itself fixes.

Each quiet shape sits next to the variant that must stay reported:

* SKY-D216: a ``const`` URL with a literal host is read through its lexical
  scope even when another function reassigns a ``let`` of the same name; a
  literal host followed by a port the code supplies names that host.
* SKY-D248: a dev-server proxy target and server or script code reaching
  its own machine on a run-time port are not a loopback host typed into
  shipped code.
* SKY-D226: ``JSON.stringify`` of an object written in the file, that only
  serialization reads, is fixed text.
* SKY-D230: a ``const`` URL object with a fixed origin, changed only in its
  query, cannot redirect elsewhere.
"""

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.languages.typescript import scan_typescript_file


def _findings(tmp_path, name: str, code: str, rule_id: str) -> list[dict]:
    write_text_no_symlink(tmp_path / "package.json", "{}\n", encoding="utf-8")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, code, encoding="utf-8")
    return [
        finding
        for finding in scan_typescript_file(str(path))[6 if rule_id == "SKY-D248" else 7]
        if finding["rule_id"] == rule_id
    ]


def _lines(tmp_path, name: str, code: str, rule_id: str) -> list[int]:
    return sorted(f["line"] for f in _findings(tmp_path, name, code, rule_id))


# --- SKY-D216: const URL in its own scope ------------------------------------

_SHARED_NAME = (
    "export async function lookup(input: string) {\n"
    "  let url = input.trim();\n"
    "  if (!url.startsWith('https://')) {\n"
    "    url = `https://media.example.com/${url}`;\n"
    "  }\n"
    "  return fetch(url);\n"
    "}\n"
    "export async function details(id: string) {\n"
    "  const url = `https://media.example.com/items?id=${id}`;\n"
    "  return fetch(url);\n"
    "}\n"
)


def test_const_url_is_read_through_scope_when_another_let_is_reassigned(tmp_path):
    assert _lines(tmp_path, "src/media.ts", _SHARED_NAME, "SKY-D216") == [6]


def test_reassigned_let_url_from_input_still_reports(tmp_path):
    findings = _findings(tmp_path, "src/media.ts", _SHARED_NAME, "SKY-D216")
    assert [f["line"] for f in findings] == [6]
    assert findings[0]["review_item"]["kind"] == "unproven_source"


def test_request_data_in_a_const_url_still_reports_with_evidence(tmp_path):
    code = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/proxy', async (req, res) => {\n"
        "  let url = 'https://media.example.com/';\n"
        "  url = url + 'x';\n"
        "  const target = `${req.query.u}`;\n"
        "  res.send(await (await fetch(target)).text());\n"
        "});\n"
    )
    findings = _findings(tmp_path, "src/proxy.ts", code, "SKY-D216")
    assert [f["line"] for f in findings] == [7]
    assert "security_evidence" in findings[0]


# --- SKY-D216: literal host, port supplied by the code ------------------------


def test_literal_loopback_host_with_a_port_is_a_fixed_destination(tmp_path):
    code = (
        "import { spawn } from 'node:child_process';\n"
        "const port = await reservePort();\n"
        "const origin = `http://127.0.0.1:${port}`;\n"
        "export async function check() {\n"
        "  await fetch(`http://127.0.0.1:${port}/api/health`);\n"
        "  await fetch(`${origin}/api/status?full=1`);\n"
        "  await fetch(`http://127.0.0.1:${port}`);\n"
        "  await fetch('http://service.internal:' + port + '/metrics');\n"
        "}\n"
    )
    assert _lines(tmp_path, "tools/check.mjs", code, "SKY-D216") == []


def test_open_host_or_text_after_the_port_still_reports(tmp_path):
    code = (
        "export async function a(host: string) {\n"
        "  return fetch(`http://${host}:8080/api`);\n"
        "}\n"
        "export async function b(port: string, rest: string) {\n"
        "  return fetch(`http://127.0.0.1:${port}${rest}`);\n"
        "}\n"
        "export async function c(port: string) {\n"
        "  return fetch(`http://admin@127.0.0.1:${port}/x`);\n"
        "}\n"
    )
    assert _lines(tmp_path, "src/client.ts", code, "SKY-D216") == [2, 5, 8]


def test_request_data_in_the_port_still_reports_with_evidence(tmp_path):
    code = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/p', async (req, res) => {\n"
        "  const r = await fetch(`http://127.0.0.1:${req.query.port}/admin`);\n"
        "  res.send(await r.text());\n"
        "});\n"
    )
    findings = _findings(tmp_path, "src/server.ts", code, "SKY-D216")
    assert [f["line"] for f in findings] == [4]
    assert "security_evidence" in findings[0]


# --- SKY-D248: development and self-addressing loopback URLs -----------------


def test_dev_server_proxy_targets_are_not_internal_urls(tmp_path):
    vite = (
        "import { defineConfig } from 'vite';\n"
        "export default defineConfig({\n"
        "  server: {\n"
        "    proxy: {\n"
        "      '/api': { target: 'http://localhost:4000', changeOrigin: true },\n"
        "      '/media': 'http://localhost:4000/media',\n"
        "    },\n"
        "  },\n"
        "  preview: { proxy: { '/api': 'http://127.0.0.1:4000' } },\n"
        "});\n"
    )
    webpack = (
        "module.exports = {\n"
        "  devServer: {\n"
        "    proxy: [{ context: ['/api'], target: 'http://localhost:4000' }],\n"
        "  },\n"
        "};\n"
    )
    assert _lines(tmp_path, "web/vite.config.ts", vite, "SKY-D248") == []
    assert _lines(tmp_path, "web/webpack.config.js", webpack, "SKY-D248") == []


def test_loopback_url_built_into_the_bundle_still_reports(tmp_path):
    code = (
        "import { defineConfig } from 'vite';\n"
        "export default defineConfig({\n"
        "  define: { __API__: JSON.stringify('http://localhost:4000/api') },\n"
        "  server: { port: 5173 },\n"
        "  proxyList: { proxy: 'http://localhost:4000/other' },\n"
        "});\n"
    )
    assert _lines(tmp_path, "web/vite.config.ts", code, "SKY-D248") == [3, 5]


def test_node_code_on_its_own_run_time_port_is_not_an_internal_url(tmp_path):
    script = (
        "import { spawn } from 'node:child_process';\n"
        "const port = await reservePort();\n"
        "await fetch(`http://127.0.0.1:${port}/api/health`);\n"
        "const getJson = (path) => fetch(`http://127.0.0.1:${port}${path}`);\n"
    )
    server_only = (
        "import 'server-only';\n"
        "export function selfBase() {\n"
        "  const port = process.env.PORT || '3000';\n"
        "  return `http://127.0.0.1:${port}`;\n"
        "}\n"
    )
    shebang = (
        "#!/usr/bin/env node\n"
        "const server = await start();\n"
        "const origin = `http://localhost:${server.address().port}`;\n"
    )
    assert _lines(tmp_path, "tools/probe.mjs", script, "SKY-D248") == []
    assert _lines(tmp_path, "lib/server/self.ts", server_only, "SKY-D248") == []
    assert _lines(tmp_path, "tools/record.mjs", shebang, "SKY-D248") == []


def test_fixed_or_browser_loopback_urls_still_report(tmp_path):
    node = (
        "import { readFile } from 'node:fs/promises';\n"
        "const API_PORT = 8080;\n"
        "export const api = `http://localhost:${API_PORT}/api`;\n"
        "export const admin = 'http://localhost:9000/admin';\n"
        "export const host = (h: string) => `http://localhost${h}:9000/admin`;\n"
    )
    browser = (
        "export function api(port: number) {\n"
        "  return `http://localhost:${port}/api/v1`;\n"
        "}\n"
    )
    assert _lines(tmp_path, "lib/server/config.ts", node, "SKY-D248") == [3, 4, 5]
    assert _lines(tmp_path, "src/api.ts", browser, "SKY-D248") == [2]


# --- SKY-D226: JSON.stringify of a constant ----------------------------------

_JSON_LD = (
    "const SITE = 'https://example.org';\n"
    "const LD = {\n"
    "  '@context': 'https://schema.org',\n"
    "  '@type': 'SoftwareApplication',\n"
    "  name: 'demo',\n"
    "  url: SITE,\n"
    "  offers: { price: 0, free: true, tags: ['a', `${SITE}/b`] },\n"
    "};\n"
    "export function Head() {\n"
    "  return (\n"
    "    <script\n"
    "      type='application/ld+json'\n"
    "      dangerouslySetInnerHTML={{ __html: JSON.stringify(LD) }}\n"
    "    />\n"
    "  );\n"
    "}\n"
)


def test_json_of_a_constant_object_is_fixed_markup(tmp_path):
    assert _lines(tmp_path, "src/Head.tsx", _JSON_LD, "SKY-D226") == []


def test_json_of_data_or_markup_in_a_constant_still_reports(tmp_path):
    code = (
        "const BAD = { name: '</script><script>alert(1)</script>' };\n"
        "const SHARED = { name: 'demo' };\n"
        "export const EXPORTED = { name: 'demo' };\n"
        "export function Bad() {\n"
        "  return <script dangerouslySetInnerHTML={{ __html: JSON.stringify(BAD) }} />;\n"
        "}\n"
        "export function Props({ data }: { data: object }) {\n"
        "  return <script dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />;\n"
        "}\n"
        "export function Shared({ name }: { name: string }) {\n"
        "  SHARED.name = name;\n"
        "  return <script dangerouslySetInnerHTML={{ __html: JSON.stringify(SHARED) }} />;\n"
        "}\n"
        "export function Exported() {\n"
        "  return <script dangerouslySetInnerHTML={{ __html: JSON.stringify(EXPORTED) }} />;\n"
        "}\n"
    )
    assert _lines(tmp_path, "src/Head.tsx", code, "SKY-D226") == [5, 8, 12, 15]


# --- SKY-D230: const URL objects with a fixed origin --------------------------


def test_const_url_object_changed_only_in_its_query_is_not_an_open_redirect(
    tmp_path,
):
    code = (
        "import { NextRequest, NextResponse } from 'next/server';\n"
        "const HOME = '/home';\n"
        "export async function GET(request: NextRequest) {\n"
        "  const destination = new URL('/?tab=settings', request.url);\n"
        "  if (!request.cookies.get('state')) {\n"
        "    destination.searchParams.set('error', 'state');\n"
        "    return NextResponse.redirect(destination);\n"
        "  }\n"
        "  const auth = new URL('https://accounts.example.com/o/auth');\n"
        "  auth.search = new URLSearchParams({ a: '1' }).toString();\n"
        "  if (request.headers.get('x-auth')) return NextResponse.redirect(auth);\n"
        "  return NextResponse.redirect(HOME);\n"
        "}\n"
    )
    assert _lines(tmp_path, "app/auth/route.ts", code, "SKY-D230") == []


def test_serialized_url_object_redirects_like_the_object(tmp_path):
    code = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/login', (req, res) => {\n"
        "  const url = new URL('/login', 'https://app.example.com');\n"
        "  url.searchParams.set('next', String(req.query.next));\n"
        "  res.redirect(url.toString());\n"
        "});\n"
        "app.get('/start', (req, res) => {\n"
        "  const start = new URL('/start', 'https://app.example.com');\n"
        "  start.hash = String(req.query.tab);\n"
        "  res.redirect(start.href);\n"
        "});\n"
        "app.get('/moved', (req, res) => {\n"
        "  const moved = new URL('/moved', 'https://app.example.com');\n"
        "  moved.host = String(req.query.h);\n"
        "  res.redirect(moved.toString());\n"
        "});\n"
        "app.get('/raw', (req, res) => {\n"
        "  const raw = new URL(String(req.query.next));\n"
        "  res.redirect(raw.href);\n"
        "});\n"
        "app.get('/alias', (req, res) => {\n"
        "  const page = new URL('/page', 'https://app.example.com');\n"
        "  const copy = page;\n"
        "  copy.hostname = String(req.query.h);\n"
        "  res.redirect(page.href);\n"
        "});\n"
    )
    assert _lines(tmp_path, "src/server.ts", code, "SKY-D230") == [16, 20, 26]


def test_url_object_whose_origin_can_change_still_reports(tmp_path):
    code = (
        "import { NextRequest, NextResponse } from 'next/server';\n"
        "export async function POST(request: NextRequest) {\n"
        "  const next = new URL('/done', request.url);\n"
        "  next.host = request.nextUrl.searchParams.get('h') ?? '';\n"
        "  return NextResponse.redirect(next);\n"
        "}\n"
        "export async function PUT(request: NextRequest) {\n"
        "  const next = new URL('/done', request.url);\n"
        "  move(next);\n"
        "  return NextResponse.redirect(next);\n"
        "}\n"
        "export async function DELETE(request: NextRequest) {\n"
        "  const target = request.nextUrl.searchParams.get('next') ?? '/';\n"
        "  return NextResponse.redirect(target);\n"
        "}\n"
        "function move(u: URL) {\n"
        "  u.href = 'https://elsewhere.example';\n"
        "}\n"
    )
    findings = _findings(tmp_path, "app/done/route.ts", code, "SKY-D230")
    assert sorted(f["line"] for f in findings) == [5, 10, 14]
    assert "security_evidence" in next(f for f in findings if f["line"] == 14)
