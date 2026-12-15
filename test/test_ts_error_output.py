"""SKY-D271 is about answers to a caller. A stack trace written to the
process's own streams, a file or a logger stays on the machine."""

import pytest

from skylos.visitors.languages.typescript import scan_typescript_file


def _reports(tmp_path, code):
    path = tmp_path / "server.ts"
    path.write_text(code, encoding="utf-8")
    return [f["line"] for f in scan_typescript_file(str(path), {})[7] if f["rule_id"] == "SKY-D271"]


@pytest.mark.parametrize(
    "code",
    [
        "main().catch((e) => { process.stderr.write(`${e.stack || e}\\n`); });",
        "process.stdout.write(err.stack);",
        "import process from 'node:process';\nprocess.stderr.write(err.stack);",
        "import { stderr } from 'node:process';\nstderr.write(err.stack);",
        "const out = process.stderr;\nout.write(err.stack);",
        "import fs from 'node:fs';\nconst log = fs.createWriteStream('x.log');\nlog.write(err.stack);",
        "const { createWriteStream } = require('fs');\ncreateWriteStream('x.log').end(err.stack);",
        "import winston from 'winston';\nconst log = winston.createLogger({});\nlog.write(err.stack);",
        "import pino from 'pino';\nconst log = pino();\nlog.write(err.stack);",
    ],
)
def test_local_output_is_quiet(tmp_path, code):
    assert _reports(tmp_path, code) == []


@pytest.mark.parametrize(
    "code",
    [
        "app.use((err, req, res, next) => { res.end(err.stack); });",
        "function fail(stream, err) { stream.write(err.stack); }",
        "function fail(process, err) { process.stdout.write(err.stack); }",
        "const process = { stdout: res };\nprocess.stdout.write(err.stack);",
        "let out = process.stderr;\nout = res;\nout.write(err.stack);",
        "const out = web ? res : process.stderr;\nout.write(err.stack);",
        "res.stdout.write(err.stack);",
        "function createWriteStream() { return res; }\nconst log = createWriteStream();\nlog.write(err.stack);",
        "import { createWriteStream } from './answers';\ncreateWriteStream().write(err.stack);",
        "import fs from 'node:fs';\nconst log = fs.createWriteStream('x');\nfunction f(log) { log.write(err.stack); }",
        "import { stdin } from 'node:process';\nstdin.write(err.stack);",
        "import net from 'node:net';\nconst s = net.connect(80);\ns.write(err.stack);",
    ],
)
def test_anything_that_may_be_an_answer_is_reported(tmp_path, code):
    assert len(_reports(tmp_path, code)) == 1
