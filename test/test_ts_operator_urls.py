"""SKY-D216 review items for URLs whose host the program's operator chooses.

A ``fetch()`` destination built only from fixed text, environment settings
read by a literal name, command-line arguments and entries of a ``const``
table written in the same file is chosen by whoever runs the program, not by
a remote party. Each quiet shape sits next to a variant that must still keep
the review item: a parameter or call result in front of the host, a changed
command line, a written table, or a dynamic environment key.
"""

import pytest

from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.languages.typescript import scan_typescript_file


def _lines(tmp_path, name: str, code: str) -> list[int]:
    write_text_no_symlink(tmp_path / "package.json", "{}\n", encoding="utf-8")
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, code, encoding="utf-8")
    return sorted(
        finding["line"]
        for finding in scan_typescript_file(str(path))[7]
        if finding["rule_id"] == "SKY-D216"
    )


_ENVIRONMENT_BASE = (
    'const BASE_URL = process.env.MODEL_BASE_URL ?? "";\n'
    "export async function complete(body: string) {\n"
    "  return fetch(`${BASE_URL}/chat/completions`, { method: 'POST', body });\n"
    "}\n"
    "export async function notify() {\n"
    "  return fetch(process.env.HOOK_URL!, { method: 'POST' });\n"
    "}\n"
    "export async function item(id: string) {\n"
    "  return fetch(`https://${process.env.API_HOST}/items/${id}`);\n"
    "}\n"
)


def test_environment_setting_chooses_the_host(tmp_path):
    assert _lines(tmp_path, "server/llm.ts", _ENVIRONMENT_BASE) == []


@pytest.mark.parametrize(
    "line",
    [
        "  return fetch(`${BASE_URL}${path}`);\n",
        "  return fetch(`${BASE_URL}/${path}`);\n",
        "  return fetch(`https://${path}/items`);\n",
        "  return fetch(process.env[path] + '/x');\n",
        "  return fetch(`${path || BASE_URL}/x`);\n",
        "  return fetch(`http://${process.env.API_HOST}:${path}/x`);\n",
    ],
    ids=[
        "value_right_after_base",
        "lone_slash_before_value",
        "value_is_host",
        "dynamic_environment_key",
        "value_may_replace_base",
        "value_fills_port_after_setting",
    ],
)
def test_value_that_can_reach_the_host_keeps_review_item(tmp_path, line):
    code = (
        'const BASE_URL = process.env.MODEL_BASE_URL ?? "";\n'
        "export async function load(path: string) {\n" + line + "}\n"
    )
    assert _lines(tmp_path, "server/llm.ts", code) == [3]


_COMMAND_LINE = (
    "const argv = process.argv.slice(2);\n"
    "const base = argv.find((a) => !a.startsWith('--'))"
    " ?? process.env.SERVICE_URL ?? 'https://service.example';\n"
    "const via = process.argv.find((a) => a.startsWith('--via='))?.slice(6)"
    " ?? process.env.SERVICE_URL;\n"
    "const target = argv.includes('--remote') ? process.env.SERVICE_URL : undefined;\n"
    "export async function pull(query) {\n"
    "  return fetch(`${base}/snapshots?${query}`);\n"
    "}\n"
    "export async function resolve(slug) {\n"
    "  return fetch(`${via}/resolve/${encodeURIComponent(slug)}`);\n"
    "}\n"
    "export async function push(slug) {\n"
    "  return fetch(`${target}/boards/${slug}`, { method: 'POST' });\n"
    "}\n"
)


def test_command_line_argument_chooses_the_host(tmp_path):
    assert _lines(tmp_path, "scripts/pull.mjs", _COMMAND_LINE) == []


@pytest.mark.parametrize(
    "change",
    [
        "argv.push(globalThis.remote);\n",
        "argv[0] = globalThis.remote;\n",
        "argv.forEach((a, i, list) => { list[i] = globalThis.remote; });\n",
        "const p = process;\np.argv[2] = globalThis.remote;\n",
        "process.argv = [globalThis.remote];\n",
        "globalThis.process.argv.unshift(globalThis.remote);\n",
        "change(argv);\n",
        "argv.forEach(store.keep);\n",
        "argv.forEach(function () { arguments[2].push(globalThis.remote); });\n",
    ],
    ids=[
        "pushed",
        "element_written",
        "callback_gets_list",
        "process_aliased",
        "argv_replaced",
        "argv_changed_through_global",
        "passed_to_function",
        "method_as_callback",
        "callback_reads_arguments",
    ],
)
def test_changed_command_line_keeps_review_item(tmp_path, change):
    code = (
        "const argv = process.argv.slice(2);\n" + change + "const base = argv[0];\n"
        "export async function pull() {\n"
        "  return fetch(`${base}/x`);\n"
        "}\n"
    )
    lines = _lines(tmp_path, "scripts/pull.mjs", code)
    assert len(lines) == 1


def test_shadowed_process_keeps_review_item(tmp_path):
    code = (
        "export async function pull(process) {\n"
        "  const base = process.argv[2];\n"
        "  return fetch(`${base}/x`);\n"
        "}\n"
    )
    assert _lines(tmp_path, "scripts/pull.mjs", code) == [3]


_TABLE = (
    "type Name = 'alpha' | 'beta';\n"
    "const sources: Record<Name, { url: string; sha: string }> = {\n"
    "  alpha: { url: 'https://alpha.example/data.json', sha: '1' },\n"
    "  beta: { url: 'https://beta.example/data.json', sha: '2' },\n"
    "};\n"
    "export async function load(name: Name) {\n"
    "  const definition = sources[name];\n"
    "  return fetch(definition.url);\n"
    "}\n"
    "export async function loadDirect(name: Name) {\n"
    "  return fetch(sources[name].url);\n"
    "}\n"
)


def test_constant_table_entry_chooses_the_host(tmp_path):
    assert _lines(tmp_path, "scripts/import.ts", _TABLE) == []


@pytest.mark.parametrize(
    "code, line",
    [
        (
            (
                "const sources = { a: { url: 'https://a.example/x' } };\n"
                "export function set(v: string) { sources.a.url = v; }\n"
                "export async function load(n: string) { return fetch(sources[n].url); }\n"
            ),
            3,
        ),
        (
            (
                "const sources = { a: { url: 'https://a.example/x' } };\n"
                "export function set(v: string) { Object.assign(sources.a, { url: v }); }\n"
                "export async function load(n: string) { return fetch(sources[n].url); }\n"
            ),
            3,
        ),
        (
            (
                "const sources = { a: { url: 'https://a.example/x' } };\n"
                "export async function load(n: string, v: string) {\n"
                "  const entry = sources[n];\n  entry.url = v;\n  return fetch(entry.url);\n}\n"
            ),
            5,
        ),
        (
            (
                "export const sources = { a: { url: 'https://a.example/x' } };\n"
                "export async function load(n: string) { return fetch(sources[n].url); }\n"
            ),
            2,
        ),
        (
            (
                "const sources = { a: { url: 'https://a.example/x' }, b: { url: process.argv0 } };\n"
                "export async function load(n: string) { return fetch(sources[n].url); }\n"
            ),
            2,
        ),
        (
            (
                "const sources = { a: { scheme: 'https://' } };\n"
                "export async function load(n: string, k: string) {\n"
                "  return fetch(sources[n].scheme + k);\n}\n"
            ),
            3,
        ),
    ],
    ids=[
        "entry_written",
        "entry_passed_to_assign",
        "alias_written",
        "exported_table",
        "entry_not_fixed",
        "value_after_entry_is_host",
    ],
)
def test_table_that_can_change_keeps_review_item(tmp_path, code, line):
    assert _lines(tmp_path, "scripts/import.ts", code) == [line]


def test_number_in_port_after_literal_host_is_fixed(tmp_path):
    code = (
        "export async function open() {\n"
        "  const port = 9222 + Math.floor(Math.random() * 1000);\n"
        "  return fetch(`http://127.0.0.1:${port}/json/version`);\n"
        "}\n"
    )
    assert _lines(tmp_path, "scripts/browser.mjs", code) == []


def test_number_in_host_keeps_review_item(tmp_path):
    code = (
        "export async function open(offset) {\n"
        "  const host = 2130706433 + Number(offset);\n"
        "  return fetch(`http://${host}/json/version`);\n"
        "}\n"
    )
    assert _lines(tmp_path, "scripts/browser.mjs", code) == [3]


def test_request_value_after_environment_base_still_reported(tmp_path):
    code = (
        "import express from 'express';\n"
        "const app = express();\n"
        "app.get('/proxy', async (req, res) => {\n"
        "  const page = await fetch(`${process.env.BASE_URL}${req.query.path}`);\n"
        "  res.json({ status: page.status });\n"
        "});\n"
    )
    assert _lines(tmp_path, "src/server.ts", code) == [4]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("", "[argv[0]] = [globalThis.destination];\n"),
        ("Array.prototype.slice = getDestinationList;\n", ""),
        ('process["argv"].push(globalThis.destination);\n', ""),
        ("process?.argv?.push(globalThis.destination);\n", ""),
    ],
    ids=["destructuring", "slice_override", "subscript_argv", "optional_chain_argv"],
)
def test_command_line_proof_rejects_indirect_writes(tmp_path, before, after):
    code = (
        f"{before}const argv = process.argv.slice(2);\n"
        f"{after}export async function run() {{ return fetch(argv[0]); }}\n"
    )
    assert len(_lines(tmp_path, "scripts/run.mjs", code)) == 1


@pytest.mark.parametrize(
    "code",
    [
        'export async function load(req: any) {\n  return fetch(Deno.env.get(req.query.key) + "/x");\n}\n',
        'global.process.env.API_BASE = req.query.url;\nexport const pull = () => fetch(`${process.env.API_BASE}/x`);\n',
        (
            'const BASE_URL = process.env.MODEL_BASE_URL ?? "";\n'
            'export const load = (path: string) => fetch(`${BASE_URL}/\n${path}`);\n'
        ),
        (
            "const sources = {\n"
            '  a: { url: "https://a.example/x" },\n'
            "  b: { __proto__: attackerObj },\n"
            "};\n"
            "export async function load(n: string) { return fetch(sources[n].url); }\n"
        ),
        (
            "const sources = { a: { url: 'https://a.example/x' } };\n"
            "export function set(v: string) { [sources.a.url] = [v]; }\n"
            "export async function load(n: string) { return fetch(sources[n].url); }\n"
        ),
    ],
    ids=[
        "deno_dynamic_env_key",
        "global_process_env_mutated",
        "multiline_slash_before_value",
        "proto_in_table",
        "destructuring_table_write",
    ],
)
def test_operator_url_hardening_keeps_bypasses_reported(tmp_path, code):
    assert len(_lines(tmp_path, "server/api.ts", code)) == 1


def test_deno_literal_env_key_is_quiet(tmp_path):
    code = 'export async function load() {\n  return fetch(Deno.env.get("API_BASE") + "/x");\n}\n'
    assert _lines(tmp_path, "server/api.ts", code) == []
