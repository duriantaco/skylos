"""SKY-D348 for TS/JS: a fixed path under ``os.tmpdir()`` that is written
without an exclusive flag, or created as a directory with ``recursive: true``.

Another local user can create the path, or a symlink there, first. Random,
``mkdtemp`` and caller-supplied parts, reads, exclusive flags, options that
cannot be read and test files stay quiet."""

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

CJS = """
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
"""


def _d348(code: str, file_path: str = "src/cache.ts") -> list[int]:
    source = textwrap.dedent(code).encode()
    tree = Parser(TS_LANG).parse(source)
    findings = scan_danger(tree.root_node, file_path, TS_LANG, source)
    return [f["line"] for f in findings if f["rule_id"] == "SKY-D348"]


@pytest.mark.parametrize(
    "code",
    [
        CJS + "const DIR = path.join(os.tmpdir(), 'myapp');\n"
        "fs.mkdirSync(DIR, { recursive: true });\n",
        "import { tmpdir } from 'node:os';\nimport { writeFileSync } from 'node:fs';\n"
        "import { join } from 'node:path';\n"
        "export function save(data: string) {\n"
        "  writeFileSync(join(tmpdir(), 'report.json'), data);\n}\n",
        CJS + "fs.writeFileSync(`${os.tmpdir()}/myapp-${process.pid}.lock`, 'x');\n",
        CJS + "const log = fs.createWriteStream(os.tmpdir() + '/myapp.log');\n",
        CJS + "const APP = 'myapp';\n"
        "async function save(data) {\n"
        "  await fs.promises.writeFile(path.join(os.tmpdir(), APP, 'state.json'), data);\n}\n",
        "import { writeFile } from 'fs/promises';\nimport { tmpdir } from 'os';\n"
        "import { join } from 'path';\n"
        "export const save = async (d: string) => writeFile(join(tmpdir(), 'x.json'), d, 'utf8');\n",
        CJS + "const fd = fs.openSync(path.join(os.tmpdir(), 'app.pid'), 'w');\n",
        CJS + "const fsp = require('fs').promises;\n"
        "async function prep() {\n"
        "  await fsp.mkdir(path.join(os.tmpdir(), 'cache'), { recursive: true });\n}\n",
        "const { tmpdir } = require('os');\nconst { join } = require('path');\n"
        "const { mkdirSync } = require('fs');\n"
        "mkdirSync(join(tmpdir(), 'myapp', 'sessions'), { recursive: true });\n",
        CJS + "const dir = process.env.CACHE_DIR || path.join(os.tmpdir(), 'myapp');\n"
        "fs.mkdirSync(dir, { recursive: true });\n",
        CJS + "fs.appendFileSync(path.join(os.tmpdir(), 'myapp.log'), 'line\\n');\n",
        CJS + "fs.writeFile(path.join(os.tmpdir(), 'out.json'), body, (err) => {});\n",
        CJS + "function read(path) {\n  return fs.readFileSync(path, 'utf8');\n}\n"
        "function save(data) {\n"
        "  fs.writeFileSync(path.join(os.tmpdir(), 'state.json'), data, { mode: 0o600 });\n}\n",
        "import os from 'os';\nimport fs from 'fs';\nimport path from 'path';\n"
        "const target = `${path.join(os.tmpdir(), 'myapp')}/state.json`;\n"
        "fs.writeFileSync(target, '{}', { encoding: 'utf8' });\n",
        "import * as os from 'node:os';\nimport * as fs from 'node:fs';\n"
        "import * as path from 'node:path';\n"
        "const base = path.resolve(os.tmpdir(), 'myapp-' + process.pid);\n"
        "fs.mkdirSync(base, { recursive: true });\n",
    ],
)
def test_fixed_temp_path_written_or_created(code):
    assert len(_d348(code)) == 1


def test_reports_the_line_of_the_call():
    code = CJS + "\nconst DIR = path.join(os.tmpdir(), 'myapp');\n\nfs.mkdirSync(DIR, { recursive: true });\n"
    assert _d348(code) == [9]


@pytest.mark.parametrize(
    "code",
    [
        CJS + "const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'myapp-'));\n"
        "fs.writeFileSync(path.join(dir, 'state.json'), '{}');\n",
        CJS + "fs.writeFileSync(path.join(os.tmpdir(), `myapp-${crypto.randomUUID()}`), 'x');\n",
        CJS + "fs.mkdirSync(path.join(os.tmpdir(), crypto.randomBytes(8).toString('hex')), "
        "{ recursive: true });\n",
        CJS + "function save(name, data) {\n"
        "  fs.writeFileSync(path.join(os.tmpdir(), name), data);\n}\n",
        CJS + "function save(name, data) {\n"
        "  fs.writeFileSync(`${os.tmpdir()}/myapp-${name}-${process.pid}`, data);\n}\n",
        CJS + "const data = fs.readFileSync(path.join(os.tmpdir(), 'x.json'), 'utf8');\n"
        "const ok = fs.existsSync(path.join(os.tmpdir(), 'x.json'));\n"
        "const stream = fs.createReadStream(path.join(os.tmpdir(), 'x.json'));\n"
        "const fd = fs.openSync(path.join(os.tmpdir(), 'x.json'));\n"
        "const fd2 = fs.openSync(path.join(os.tmpdir(), 'x.json'), 'r');\n",
        CJS + "fs.writeFileSync(path.join(os.tmpdir(), 'x.lock'), 'x', { flag: 'wx' });\n"
        "fs.openSync(path.join(os.tmpdir(), 'y.lock'), 'wx');\n"
        "fs.createWriteStream(path.join(os.tmpdir(), 'z.log'), { flags: 'ax' });\n",
        CJS + "fs.mkdirSync(path.join(os.tmpdir(), 'myapp'));\n"
        "fs.mkdirSync(path.join(os.tmpdir(), 'other'), { recursive: false });\n"
        "fs.mkdirSync(path.join(os.tmpdir(), 'third'), { mode: 0o700 });\n",
        CJS + "fs.mkdirSync(os.tmpdir(), { recursive: true });\n"
        "fs.mkdirSync(path.join(os.tmpdir(), '.'), { recursive: true });\n"
        "fs.mkdirSync(path.join(os.tmpdir(), ''), { recursive: true });\n"
        "fs.mkdirSync(`${os.tmpdir()}/`, { recursive: true });\n",
        CJS + "fs.mkdirSync(path.join(os.homedir(), '.myapp'), { recursive: true });\n"
        "fs.writeFileSync(path.join(process.cwd(), 'out.json'), '{}');\n"
        "fs.writeFileSync('/tmp/fixed.json', '{}');\n",
        CJS + "function prep(os) {\n"
        "  fs.mkdirSync(path.join(os.tmpdir(), 'x'), { recursive: true });\n}\n",
        CJS + "function save(path, data) {\n"
        "  fs.writeFileSync(path.join(os.tmpdir(), 'x'), data);\n}\n",
        "const fs = require('fs');\nconst path = require('path');\n"
        "function tmpdir() { return '/srv/private'; }\n"
        "fs.writeFileSync(path.join(tmpdir(), 'x.json'), '{}');\n",
        "import { tmpdir } from './paths';\nimport { writeFileSync } from 'fs';\n"
        "import { join } from 'path';\nwriteFileSync(join(tmpdir(), 'x.json'), '{}');\n",
        "import { tmpdir } from 'os';\nimport { writeFileSync } from 'memfs';\n"
        "import { join } from 'path';\nwriteFileSync(join(tmpdir(), 'x.json'), '{}');\n",
        CJS + "fs.writeFileSync(path.join(os.tmpdir(), 'x.json'), body, opts);\n"
        "fs.writeFileSync(path.join(os.tmpdir(), 'y.json'), body, { ...opts });\n"
        "fs.writeFileSync(path.join(os.tmpdir(), 'z.json'), body, { flag: mode });\n"
        "fs.mkdirSync(path.join(os.tmpdir(), 'a'), options);\n"
        "fs.mkdirSync(path.join(os.tmpdir(), 'b'), { recursive });\n"
        "fs.openSync(path.join(os.tmpdir(), 'c'), flags);\n"
        "fs.writeFile(path.join(os.tmpdir(), 'd.json'), body, done);\n",
        CJS + "let dir = path.join(os.tmpdir(), 'myapp');\n"
        "dir = fs.mkdtempSync(dir);\n"
        "fs.mkdirSync(dir, { recursive: true });\n",
        CJS + "fs.mkdirSync(path.join(os.tmpdir(), '..', 'etc'), { recursive: true });\n"
        "fs.writeFileSync(path.join(os.tmpdir(), '/abs/x'), '{}');\n",
        CJS + "fs.writeFileSync(`${os.tmpdir()}/app-${Date.now()}.json`, '{}');\n",
        CJS + "const store = { writeFileSync(p, d) {} };\n"
        "store.writeFileSync(path.join(os.tmpdir(), 'x.json'), '{}');\n",
        CJS + "fs.writeFileSync(path.join(...[os.tmpdir(), 'x.json']), '{}');\n",
        CJS + "fs.writeFileSync(path.join(os.tmpdir(), 'a\\\\b.json'), '{}');\n",
        CJS + "const os2 = require(mod);\n"
        "fs.writeFileSync(path.join(os2.tmpdir(), 'x.json'), '{}');\n",
        "function require(name) { return {}; }\n" + CJS
        + "fs.writeFileSync(path.join(os.tmpdir(), 'x.json'), '{}');\n",
        CJS + "with (scope) { fs.writeFileSync(path.join(os.tmpdir(), 'x.json'), '{}'); }\n",
        CJS + "var dir = path.join(os.tmpdir(), 'one');\nvar dir = path.join(os.homedir(), 'two');\n"
        "fs.mkdirSync(dir, { recursive: true });\n",
    ],
)
def test_private_unknown_or_read_only_paths_stay_quiet(code):
    assert _d348(code) == []


@pytest.mark.parametrize(
    "file_path",
    [
        "test/cache.test.ts",
        "src/__tests__/cache.ts",
        "src/cache.spec.ts",
        "tests/helpers/cache.ts",
    ],
)
def test_test_files_stay_quiet(file_path):
    code = CJS + "fs.mkdirSync(path.join(os.tmpdir(), 'myapp'), { recursive: true });\n"
    assert _d348(code, file_path) == []
    assert len(_d348(code, "src/cache.ts")) == 1


def test_inner_declaration_shadows_the_module_binding_only_inside_its_scope():
    code = CJS + (
        "function inner() {\n"
        "  const os = { tmpdir: () => '/srv/private' };\n"
        "  fs.mkdirSync(path.join(os.tmpdir(), 'a'), { recursive: true });\n"
        "}\n"
        "function outer() {\n"
        "  fs.mkdirSync(path.join(os.tmpdir(), 'b'), { recursive: true });\n"
        "}\n"
    )
    assert _d348(code) == [11]


def test_var_inside_a_block_is_visible_in_the_whole_function():
    code = CJS + (
        "function f(flag) {\n"
        "  if (flag) { var path = { join: () => '/srv/private' }; }\n"
        "  fs.mkdirSync(path.join(os.tmpdir(), 'a'), { recursive: true });\n"
        "}\n"
    )
    assert _d348(code) == []


def test_loop_assignment_to_an_outer_name_is_not_a_fixed_value():
    code = CJS + (
        "let dir = path.join(os.tmpdir(), 'myapp');\n"
        "for (dir of candidates) {}\n"
        "fs.mkdirSync(dir, { recursive: true });\n"
    )
    assert _d348(code) == []
