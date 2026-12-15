"""SKY-D211: a SQL fragment that every caller writes itself. The callers have
to be in view: a private method, or a function the file does not export."""

import json

import pytest

from skylos.analyzer import analyze

METHOD = """
import { db } from "./db";
const PENDING = `status = 'pending' AND removed_at IS NULL`;
const TODO = `${PENDING} AND tries < ?`;
export class Board {
  private any(where: string, ...values: unknown[]): boolean {
    return db.query(`SELECT 1 FROM jobs WHERE ${where} LIMIT 1`, values).length > 0;
  }
  tick(req: Request) {
    return this.any(PENDING) || this.any(`${TODO} AND kind IS NULL`, Date.now());
  }
}
"""
FUNCTION = """
import { db } from "./db";
const COLUMNS = { name: "name", age: "age" };
function list(order: string, limit = "10") {
  return db.query(`SELECT * FROM jobs ORDER BY ${order} LIMIT ${limit}`);
}
export function byName(req: Request) { return list("name"); }
export function byKind(req: Request) { return list(req.query.age ? COLUMNS.age : "id", "5"); }
"""


def _reports(tmp_path, code):
    for name, content in {"package.json": "{}", "repo.ts": code}.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    report = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))
    return any(item["rule_id"] == "SKY-D211" for item in report.get("danger", []))


@pytest.mark.parametrize(
    "code",
    [
        METHOD,
        METHOD.replace("private any", "#any").replace("this.any", "this.#any"),
        FUNCTION,
        FUNCTION.replace("function list(order: string, limit = \"10\") {", "const list = (order: string, limit = \"10\") => {"),
        FUNCTION.replace("return list(\"name\")", "return ordered(\"name\")")
        + "function ordered(column: string) { return list(column); }\n",
    ],
    ids=["private", "hash-private", "function", "arrow", "through-another-function"],
)
def test_fragment_every_caller_writes_is_quiet(tmp_path, code):
    assert not _reports(tmp_path, code)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("this.any(PENDING)", "this.any(req.query.where)"),
        ("this.any(PENDING)", "this.any(`${PENDING} AND id = ${req.query.id}`)"),
        ("this.any(PENDING)", "this.any(...req.body)"),
        ("private any", "any"),
        ("private any", "protected any"),
        ("private any", "@Post('/any')\n  private any"),
        ("this.any(PENDING)", "run(this.any)"),
        ("this.any(PENDING)", "this.any.call(this, req.query.where)"),
        ("this.any(PENDING)", "this['any'](req.query.where)"),
        ("this.any(PENDING)", "this[req.query.action](req.query.where)"),
        ("this.any(PENDING)", "true"),
        ("return db.query", "where = read(); return db.query"),
        ("export class Board {", "export class Board {\n  go(board: Board, text: string) { board.any(text); }"),
        ("export class Board {", "export class Board {\n  go() { const { any } = this; return any(load()); }"),
    ],
)
def test_private_method_with_an_open_call_is_reported(tmp_path, old, new):
    code = METHOD.replace(" || this.any(`${TODO} AND kind IS NULL`, Date.now())", "")
    assert old in code
    assert not _reports(tmp_path, code)
    assert _reports(tmp_path, code.replace(old, new, 1))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('list("name")', "list(req.query.order)"),
        ('"id", "5")', '"id", req.query.limit)'),
        ('limit = "10"', "limit = readLimit()"),
        ("function list", "export function list"),
        ("export function byName", "export { list };\nexport function byName"),
        ("export function byName", "export default list;\nexport function byName"),
        ("export function byName", "export const api = { list };\nexport function byName"),
        ("export function byName", "router.on('list', list);\nexport function byName"),
        ("export function byName", "module.exports.list = list;\nexport function byName"),
        ("export function byName", "app.get('/list', list);\nexport function byName"),
        ('const COLUMNS = { name: "name", age: "age" };', "const COLUMNS = load();"),
    ],
)
def test_function_with_an_open_call_is_reported(tmp_path, old, new):
    assert old in FUNCTION
    assert _reports(tmp_path, FUNCTION.replace(old, new, 1))


def test_function_nobody_calls_is_reported(tmp_path):
    code = FUNCTION.split("export function byName")[0]
    assert _reports(tmp_path, code)
