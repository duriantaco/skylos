"""Values a framework, a conversion or a fixed list already limits are not
injection; everything a client can still choose is."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze

RULES = {"SKY-D211", "SKY-D212", "SKY-D215", "SKY-D216", "SKY-D230", "SKY-D325"}
FASTAPI = (
    'from typing import Annotated, Literal, Optional\n'
    'from uuid import UUID\n'
    'from datetime import date\n'
    'from decimal import Decimal\n'
    'from enum import Enum\n'
    'from fastapi import FastAPI, Path, Query, Body, Depends\n'
    'from pydantic import BaseModel\n'
    'import sqlite3, os, subprocess\n'
    'app = FastAPI()\n'
    'db = sqlite3.connect("x").cursor()\n'
    'class Dir(str, Enum):\n'
    '    a = "ASC"\n'
    '    d = "DESC"\n'
    'class Item(BaseModel):\n'
    '    n: int\n'
    '    s: str\n'
    '    o: Optional[int] = None\n'
)
FLASK = (
    'from flask import Flask, request\n'
    'import sqlite3, os, subprocess\n'
    'app = Flask(__name__)\n'
    'db = sqlite3.connect("x").cursor()\n'
)


def _reported(root, code):
    (root / "app.py").write_text(code, encoding="utf-8")
    report = json.loads(analyze(str(root), enable_danger=True, conf=0))
    return [item for item in report.get("danger", []) if item["rule_id"] in RULES]


ENFORCED = {
    "int": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "float": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: float):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "bool": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: bool):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "uuid": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: UUID):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "date": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: date):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "decimal": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Decimal):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "enum_value": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Dir):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.value}")\n'
    ),
    "enum": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Dir):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "literal": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Literal["a","b"]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "opt": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Optional[int] = None):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "union": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int | None = None):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "ann": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Annotated[int, Path(ge=1)]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "query_default": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int = Query(1)):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "async": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'async def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "item_n": (
        FASTAPI
        + '@app.post("/a/{k}")\n'
        + 'def h(k: Item):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "item_o": (
        FASTAPI
        + '@app.post("/a/{k}")\n'
        + 'def h(k: Item):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.o}")\n'
    ),
    "list_int": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: list[int] = Query()):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k[0]}")\n'
    ),
    "path_int": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    return open(f"/srv/{k}.txt").read()\n'
    ),
    "path_uuid": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: UUID):\n'
        + '    return open(f"/srv/{k}.txt").read()\n'
    ),
    "cmd_int": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    os.system(f"ls {k}")\n'
    ),
    "flask_int": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_float": (
        FLASK
        + '@app.route("/a/<float:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_uuid": (
        FLASK
        + '@app.route("/a/<uuid:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_path_int": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    return open(f"/srv/{k}.txt").read()\n'
    ),
    "flask_cmd_int": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    os.system(f"ls {k}")\n'
    ),
    "arith": (
        FASTAPI
        + '@app.get("/a")\n'
        + 'def h(page: int = 1, size: int = 10):\n'
        + '    off = (page - 1) * size\n'
        + '    db.execute(f"SELECT * FROM t LIMIT {size} OFFSET {off}")\n'
    ),
    "router": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'r = APIRouter(prefix="/z")\n'
        + '@r.get("/a/{k}")\n'
        + 'async def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "alias_ann": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'ID = Annotated[int, Path(ge=1)]\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: ID):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "imported_app": (
        'from fastapi import Query\n'
        + 'from main import app\n'
        + 'import sqlite3\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "factory": (
        'from fastapi import FastAPI\n'
        + 'import sqlite3\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + 'def make():\n'
        + '    app = FastAPI()\n'
        + '    @app.get("/a/{k}")\n'
        + '    def h(k: int):\n'
        + '        db.execute(f"SELECT {k}")\n'
        + '    return app\n'
    ),
    "typing_list": (
        FASTAPI
        + 'from typing import List\n'
        + '@app.get("/a")\n'
        + 'def h(k: List[int] = Query([])):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id IN ({\',\'.join(map(str, k))})")\n'
    ),
    "nested_model": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class I(BaseModel):\n'
        + '    size: int\n'
        + 'class M(BaseModel):\n'
        + '    p: I\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.p.size}")\n'
    ),
    "inherited": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class B(BaseModel):\n'
        + '    n: int\n'
        + 'class M(B):\n'
        + '    s: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "before_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    @field_validator("n", mode="before")\n'
        + '    def v(cls, x):\n'
        + '        return x or 0\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "other_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '    @field_validator("s")\n'
        + '    def v(cls, x):\n'
        + '        return x.strip()\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "field_default": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int = Field(10, ge=1)\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "blueprint": (
        'from flask import Blueprint\n' +
        FLASK
        + 'bp = Blueprint("a", __name__)\n'
        + '@bp.route("/a/<int(min=1):k>/<z>")\n'
        + 'def h(k, z):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_multi": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + '@app.route("/b/<int:k>", methods=["POST"])\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_imported": (
        'from main import app\n'
        + 'import sqlite3\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "redirect": (
        FLASK
        + 'from flask import redirect\n'
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    return redirect(f"/b/{k}")\n'
    ),
    "ssrf": (
        FLASK
        + 'import requests\n'
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    return requests.get(f"https://api.x.com/{k}").text\n'
    ),
    "decorated": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + '@cache\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "alias_module": (
        'import fastapi, sqlite3, uuid\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + 'app = fastapi.FastAPI()\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: uuid.UUID, n: int = fastapi.Query(3)):\n'
        + '    db.execute(f"SELECT {k} {n}")\n'
    ),
    "own_name_date": (
        FASTAPI
        + '@app.get("/a")\n'
        + 'def h(date: date):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {date}")\n'
    ),
}

CLIENT_CHOOSES = {
    "ip_address_as_host": (
        FASTAPI
        + 'import requests\n'
        + 'from ipaddress import IPv4Address\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: IPv4Address):\n'
        + '    requests.get(f"http://{k}/")\n'
    ),
    "ip_address_field_as_host": (
        FASTAPI
        + 'import requests\n'
        + 'from ipaddress import IPv4Address\n'
        + 'class Target(BaseModel):\n'
        + '    ip: IPv4Address\n'
        + '@app.post("/a")\n'
        + 'def h(target: Target):\n'
        + '    requests.get(f"http://{target.ip}/")\n'
    ),
    "str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: str):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "none": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "opt_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Optional[str] = None):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "union_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int | str):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "ann_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Annotated[str, Path()]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "literal_then_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Literal["a"] | str):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "item_s": (
        FASTAPI
        + '@app.post("/a/{k}")\n'
        + 'def h(k: Item):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.s}")\n'
    ),
    "list_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: list[str] = Query()):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k[0]}")\n'
    ),
    "path_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: str):\n'
        + '    return open(f"/srv/{k}.txt").read()\n'
    ),
    "path_pathconv": (
        FASTAPI
        + '@app.get("/a/{k:path}")\n'
        + 'def h(k: str):\n'
        + '    return open(f"/srv/{k}.txt").read()\n'
    ),
    "cmd_str": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: str):\n'
        + '    os.system(f"ls {k}")\n'
    ),
    "reassign": (
        FASTAPI
        + 'from fastapi import Request\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int, request: Request):\n'
        + '    k = request.query_params["z"]\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "shadow_int": (
        FASTAPI
        + 'class int(str):\n'
        + '    pass\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "alias_int": (
        FASTAPI
        + 'ID = str\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: ID):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "two": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int, s: str):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k} AND n = {s}")\n'
    ),
    "not_route_typed": (
        FLASK
        + 'def q(n: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {n}")\n'
        + '@app.route("/a")\n'
        + 'def h():\n'
        + '    q(request.args["n"])\n'
    ),
    "flask_str": (
        FLASK
        + '@app.route("/a/<k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_path": (
        FLASK
        + '@app.route("/a/<path:k>")\n'
        + 'def h(k):\n'
        + '    return open(f"/srv/{k}").read()\n'
    ),
    "flask_typed_lie": (
        FLASK
        + '@app.route("/a/<k>")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_two_routes": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + '@app.route("/b/<k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "helper_str_cmd": (
        FLASK
        + 'def run(n):\n'
        + '    subprocess.run(f"head -n {n} log", shell=True)\n'
        + '@app.route("/a")\n'
        + 'def h():\n'
        + '    run(request.args["n"])\n'
    ),
    "helper_two_callers": (
        FLASK
        + 'def run(n):\n'
        + '    subprocess.run(f"head -n {n} log", shell=True)\n'
        + '@app.route("/a")\n'
        + 'def h():\n'
        + '    run(int(request.args["n"]))\n'
        + '@app.route("/b")\n'
        + 'def g():\n'
        + '    run(request.args["n"])\n'
    ),
    "eval_reach": (
        FLASK
        + 'ALLOWED = {"id", "name"}\n'
        + '@app.route("/e")\n'
        + 'def calc():\n'
        + '    return eval(request.args["x"])\n'
        + '@app.route("/a")\n'
        + 'def h():\n'
        + '    c = request.args["c"]\n'
        + '    if c in ALLOWED:\n'
        + '        pass\n'
        + '    db.execute(f"SELECT * FROM t ORDER BY {c}")\n'
    ),
    "depends_default": (
        FASTAPI
        + 'def g(z: str):\n'
        + '    return z\n'
        + '@app.get("/a")\n'
        + 'def h(k: int = Depends(g)):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "depends_ann": (
        FASTAPI
        + 'def g(z: str):\n'
        + '    return z\n'
        + '@app.get("/a")\n'
        + 'def h(k: Annotated[int, Depends(g)]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "after_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'def f(v):\n'
        + '    return load(v)\n'
        + '@app.get("/a")\n'
        + 'def h(k: Annotated[int, AfterValidator(f)]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "field_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '    @field_validator("n")\n'
        + '    def v(cls, x, info):\n'
        + '        return info.data["s"]\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "star_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    @field_validator("*")\n'
        + '    def v(cls, x):\n'
        + '        return str(x)\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "model_validator": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '    @model_validator(mode="after")\n'
        + '    def v(self):\n'
        + '        self.n = self.s\n'
        + '        return self\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "model_init": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    def __init__(self, **d):\n'
        + '        super().__init__(**d)\n'
        + '        object.__setattr__(self, "n", d["s"])\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "field_reassign": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    k.n = k.s\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "field_setattr": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    setattr(k, "n", k.s)\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "field_other": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.zzz}")\n'
    ),
    "field_dump": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.model_dump()["s"]}")\n'
    ),
    "field_whole": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "field_prop": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    s: str\n'
        + '    @property\n'
        + '    def n(self):\n'
        + '        return self.s\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "not_model": (
        FASTAPI
        + 'class M:\n'
        + '    n: int\n'
        + '    def __init__(self, n: str):\n'
        + '        self.n = n\n'
        + '@app.get("/a")\n'
        + 'def h(k: M = Depends()):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "model_meta_twice": (
        FASTAPI
        + 'from pydantic import field_validator, model_validator, AfterValidator, BeforeValidator, Field\n'
        + 'from fastapi import APIRouter\n'
        + 'class M(BaseModel):\n'
        + '    n: int\n'
        + 'class M(BaseModel):\n'
        + '    n: str\n'
        + '@app.post("/a")\n'
        + 'def h(k: M):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.n}")\n'
    ),
    "called_directly": (
        FASTAPI
        + 'from fastapi import Request\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
        + '@app.get("/b")\n'
        + 'def g(r: Request):\n'
        + '    return h(r.query_params["k"])\n'
    ),
    "enum_missing": (
        FASTAPI
        + 'class E(str, Enum):\n'
        + '    a = "a"\n'
        + '    @classmethod\n'
        + '    def _missing_(cls, v):\n'
        + '        m = str.__new__(cls, v)\n'
        + '        m._value_ = v\n'
        + '        return m\n'
        + '@app.get("/a")\n'
        + 'def h(k: E):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.value}")\n'
    ),
    "enum_dynamic": (
        FASTAPI
        + 'class E(str, Enum):\n'
        + '    a = load()\n'
        + '@app.get("/a")\n'
        + 'def h(k: E):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k.value}")\n'
    ),
    "flask_converter": (
        'from werkzeug.routing import BaseConverter\n' +
        FLASK
        + 'class A(BaseConverter):\n'
        + '    regex = ".*"\n'
        + 'app.url_map.converters["int"] = A\n'
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "own_router": (
        FLASK
        + 'class R:\n'
        + '    def route(self, p):\n'
        + '        return lambda f: f\n'
        + 'r = R()\n'
        + '@r.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_other_param": (
        FLASK
        + '@app.route("/a/<int:k>/<z>")\n'
        + 'def h(k, z):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {z}")\n'
    ),
    "flask_reassign": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    k = request.args["z"]\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "flask_aug": (
        FLASK
        + '@app.route("/a/<int:k>")\n'
        + 'def h(k):\n'
        + '    k = f"{k}{request.args[\'z\']}"\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "dynamic_rule": (
        FLASK
        + 'R = load()\n'
        + '@app.route(R)\n'
        + 'def h(k):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "own_fastapi": (
        'class FastAPI:\n'
        + '    def get(self, p):\n'
        + '        return lambda f: f\n'
        + 'from typing import Annotated, Literal, Optional\n'
        + 'from uuid import UUID\n'
        + 'from datetime import date\n'
        + 'from decimal import Decimal\n'
        + 'from enum import Enum\n'
        + 'from fastapi import Path, Query, Body, Depends\n'
        + 'from pydantic import BaseModel\n'
        + 'import sqlite3, os, subprocess\n'
        + 'app = FastAPI()\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + 'class Dir(str, Enum):\n'
        + '    a = "ASC"\n'
        + '    d = "DESC"\n'
        + 'class Item(BaseModel):\n'
        + '    n: int\n'
        + '    s: str\n'
        + '    o: Optional[int] = None\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "alias_type": (
        FASTAPI
        + 'ID = str\n'
        + '@app.get("/a/{k}")\n'
        + 'def h(k: Optional[ID] = None):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "inner_shadow": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: int, s: str):\n'
        + '    def inner(k):\n'
        + '        db.execute(f"SELECT {k}")\n'
        + '    inner(s)\n'
    ),
    "list_mixed": (
        FASTAPI
        + '@app.get("/a/{k}")\n'
        + 'def h(k: list[int | str] = Query()):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k[0]}")\n'
    ),
    "dict_int": (
        FASTAPI
        + '@app.post("/a/{k}")\n'
        + 'def h(k: dict[str, int]):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "cli_route": (
        'import click, sqlite3\n'
        + 'db = sqlite3.connect("x").cursor()\n'
        + 'class A:\n'
        + '    get = staticmethod(lambda p: (lambda f: f))\n'
        + 'app = A()\n'
        + '@app.get("/a")\n'
        + 'def h(k: int):\n'
        + '    db.execute(f"SELECT * FROM t WHERE id = {k}")\n'
    ),
    "list_grows": (
        FASTAPI
        + 'from fastapi import Request\n'
        + '@app.get("/a")\n'
        + 'def h(request: Request, k: list[int] = Query()):\n'
        + '    k.append(request.query_params["z"])\n'
        + '    db.execute(f"SELECT {k}")\n'
    ),
    "list_grows_join": (
        FASTAPI
        + 'from fastapi import Request\n'
        + '@app.get("/a")\n'
        + 'def h(request: Request, k: list[int] = Query()):\n'
        + '    k.append(request.query_params["z"])\n'
        + '    db.execute("SELECT " + ",".join(map(str, k)))\n'
    ),
}


@pytest.mark.parametrize("name", ENFORCED)
def test_a_type_the_framework_enforces_is_not_client_text(tmp_path, name):
    assert _reported(tmp_path, ENFORCED[name]) == []


@pytest.mark.parametrize("name", CLIENT_CHOOSES)
def test_text_the_client_still_chooses_is_reported(tmp_path, name):
    assert _reported(tmp_path, CLIENT_CHOOSES[name])


ID_LIST = (
    FLASK + '@app.route("/a")\ndef h():\n    raw = request.args.getlist("i")\n'
    "    PREPARE\n"
    '    db.execute(f"SELECT * FROM t WHERE id IN ({VALUE})")\n'
)


@pytest.mark.parametrize(
    "prepare, value",
    [
        ('ids = [int(x) for x in raw]', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]', '",".join(str(i) for i in ids)'),
        ('ids = [int(x) for x in raw]', '",".join([str(i) for i in ids])'),
        ('s = ",".join(str(int(x)) for x in raw)', 's'),
        ('ids = list(map(int, raw))', '",".join(map(str, ids))'),
        ('n = ",".join("?" for _ in raw)', 'n'),
        ('n = ",".join(["?"] * len(raw))', 'n'),
        ('n = ",".join("%s" for _ in raw)', 'n'),
        ('ids = {int(x) for x in raw}', '",".join(map(str, sorted(ids)))'),
        ('ids = [int(x) for x in raw]', '",".join(f"{i}" for i in ids)'),
        ('ids = tuple(int(x) for x in raw)', '",".join(str(i) for i in ids)'),
        ('ids = [x for x in raw if x in ("a", "b")]', '",".join(ids)'),
    ],
)
def test_a_joined_list_of_checked_items_is_not_reported(tmp_path, prepare, value):
    code = ID_LIST.replace("PREPARE", prepare).replace("VALUE", value)
    assert _reported(tmp_path, code) == []


@pytest.mark.parametrize(
    "prepare, value",
    [
        ('ids = [int(x) for x in raw]; ids.append(request.args["z"])', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]; z = ids; z.append(request.args["z"])', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]; ids += raw', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]; ids[0] = request.args["z"]', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]; m = map(str, ids); ids.append(raw[0])', '",".join(m)'),
        ('ids = [int(x) for x in raw]; m = (str(i) for i in ids); ids.append(raw[0])', '",".join(m)'),
        ('str = lambda x: raw[0]; ids = [int(x) for x in raw]', '",".join(map(str, ids))'),
        ('map = lambda f, x: raw; ids = [int(x) for x in raw]', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]', '",".join(sorted(raw))'),
        ('ids = [int(x) for x in raw]', 'load().join(map(str, ids))'),
        ('ids = [int(x) for x in raw]; fill(ids, raw)', '",".join(map(str, ids))'),
        ('ids = [x for x in raw if x.isdigit() or x]', '",".join(ids)'),
        ('ids = raw', '",".join(map(str, ids))'),
        ('ids = raw', '",".join(str(i) for i in ids)'),
        ('ids = [int(x) for x in raw] + raw', '",".join(map(str, ids))'),
        ('ids = [int(x) for x in raw]', 'request.args["s"].join(map(str, ids))'),
    ],
)
def test_a_joined_list_that_can_hold_client_text_is_reported(tmp_path, prepare, value):
    code = ID_LIST.replace("PREPARE", prepare).replace("VALUE", value)
    assert _reported(tmp_path, code)


ALLOWLISTED = (
    FLASK + 'ALLOWED = {"id", "name"}\nUNRELATED\n@app.route("/a")\ndef h():\n'
    '    c = request.args["c"]\n    if c not in ALLOWED:\n        return "no"\n'
    '    db.execute(f"SELECT * FROM t ORDER BY {c}")\n'
)


@pytest.mark.parametrize(
    "unrelated",
    [
        '',
        'def calc():\n    return eval("1+1")',
        'def ev(model):\n    model.eval()',
        'def ev(df):\n    return df.eval("a+b")',
        'def calc(x):\n    ns = {}\n    exec(x, ns)\n    return ns',
        'about = {}\nwith open("v.py") as f:\n    exec(f.read(), about)',
        'def calc(o):\n    return vars(o)',
        'def calc(args):\n    run(**vars(args))',
        'def calc(o):\n    return globals()[o]',
    ],
)
def test_code_that_cannot_reach_the_module_leaves_its_allowlist_trusted(tmp_path, unrelated):
    assert _reported(tmp_path, ALLOWLISTED.replace("UNRELATED", unrelated)) == []


@pytest.mark.parametrize(
    "unrelated",
    [
        'def calc(x):\n    return eval(x)',
        'def calc(x):\n    exec(x, globals())',
        'def calc(x):\n    exec(x)',
        'exec("ALLOWED = set(x)")',
        'eval("ALLOWED.add(1)")',
        'exec("import app\\napp.ALLOWED = 1", {})',
        'def calc(o):\n    globals()[o] = 1',
        'def calc(x):\n    exec(x, {**globals()})',
        'def calc(x):\n    ns = globals()\n    exec(x, ns)',
        'def calc(x, ns):\n    exec(x, ns)',
        'def calc(x, y):\n    ns = {}\n    if y:\n        ns = globals()\n    exec(x, ns)',
        'def calc(x):\n    exec(x, dict(globals()))',
        'import app\ndef calc():\n    vars(app)["ALLOWED"] = 1',
        'import sys\ndef calc():\n    m = sys.modules[__name__]\n    vars(m)["ALLOWED"] = 1',
        'def calc():\n    vars()["x"] = 1',
        'import sys\ndef put(m):\n    vars(m)["ALLOWED"] = 1\nput(sys.modules[__name__])',
        'from os.path import *',
    ],
)
def test_code_that_can_replace_the_allowlist_makes_it_untrusted(tmp_path, unrelated):
    assert _reported(tmp_path, ALLOWLISTED.replace("UNRELATED", unrelated))
