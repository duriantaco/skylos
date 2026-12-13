"""Queries and commands built only from fixed text stay quiet; anything an
outsider could choose is still reported."""

from __future__ import annotations

import json

import pytest

from skylos.analyzer import analyze

JS = (
    'const express = require("express");\nconst app = express();\n'
    'const db = require("./db");\n'
)
TS = (
    'import express from "express";\nimport { db } from "./db";\n'
    "const app = express();\n"
)
SHELL = JS + 'const cp = require("child_process");\nconst A = ["id", "name"];\n'


def _scan(root, files, rule_id):
    for name, content in {"package.json": "{}", **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding="utf-8")
    report = json.loads(analyze(str(root), enable_danger=True, conf=0))
    return [item for item in report.get("danger", []) if item["rule_id"] == rule_id]


OUTSIDER_CHOOSES = {
    "push_allowlist": (
        "a.js",
        JS + 'const A=["id","name"];\n'
        + 'app.post("/a",(req,res)=>{A.push(req.body.extra);const c=req.query.c;if(!A.includes(c))return res.end();\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "set_add": (
        "a.js",
        JS + 'const A=new Set(["id"]);\n'
        + 'app.post("/b",(req,res)=>{A.add(req.body.extra);res.end()});\n'
        + 'app.get("/a",(req,res)=>{const c=req.query.c;if(!A.has(c))return res.end();\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "reassign_in_branch": (
        "a.js",
        JS + 'const A=["id","name"];\n'
        + 'app.get("/a",(req,res)=>{let c=req.query.c;if(A.includes(c)){c=req.query.d;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)}});'
    ),
    "reassign_loop": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let c=req.query.c;if(!/^\\d+$/.test(c))return;for(let i=0;i<2;i++){\n'
        + 'db.query(`SELECT * FROM t WHERE id=${c}`);c=req.query.d}});'
    ),
    "hoisted_setter": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let c="id";setC();\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`);function setC(){c=req.query.c}});'
    ),
    "closure_later": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let c=req.query.c;if(!/^\\d+$/.test(c))return;setTimeout(()=>{\n'
        + 'db.query(`SELECT * FROM t WHERE id=${c}`)});c=req.query.d});'
    ),
    "length_object": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${req.body.ids.length}`)});'
    ),
    "shadow_number": (
        "a.js",
        JS + 'function Number(x){return x}\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${Number(req.query.n)}`)});'
    ),
    "shadow_number_param": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{const f=(Number)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${Number(req.query.n)}`)};f(x=>x)});'
    ),
    "env_collision": (
        "a.js",
        JS + 'const t=process.argv[2];const q=t;\n'
        + 'function h(t){return q}\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM ${h("x")} WHERE 1=1`)});'
    ),
    "map_mutated": (
        "a.js",
        JS + 'const M={a:"id"};\n'
        + 'app.post("/b",(req,res)=>{M[req.body.k]=req.body.v;res.end()});\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "map_assign": (
        "a.js",
        JS + 'const M={a:"id"};\n'
        + 'app.post("/b",(req,res)=>{Object.assign(M,req.body);res.end()});\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "map_passed": (
        "a.js",
        JS + 'const M={a:"id"};fill(M);\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "or_default": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${req.query.c || "id"}`)});'
    ),
    "ternary_wrong": (
        "a.js",
        JS + 'const A=["id"];\n'
        + 'app.get("/a",(req,res)=>{const c=req.query.c;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${A.includes(c)?"id":c}`)});'
    ),
    "map_lookup_fallback": (
        "a.js",
        JS + 'const M={a:"id"};\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c] || req.query.c}`)});'
    ),
    "one_of_two": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{\n'
        + "db.query(`SELECT * FROM t WHERE id=${Number(req.query.n)} AND n='${req.query.m}'`)});"
    ),
    "map_not_index": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const ids=req.body.ids;\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${ids.map(i=>i).join(",")})`)});'
    ),
    "map_placeholder_req": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const ids=req.body.ids;\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${ids.map((i,n)=>`$${n+1}${i}`).join(",")})`)});'
    ),
    "join_sep": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${["?","?"].join(req.body.s)})`)});'
    ),
    "push_list": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const w=["a=1"];w.push(req.body.w);\n'
        + 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`)});'
    ),
    "push_list_alias": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const w=["a=1"];const z=w;z.push(req.body.w);\n'
        + 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`)});'
    ),
    "index_write": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const w=["a=1"];w[1]=req.body.w;\n'
        + 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`)});'
    ),
    "splice_list": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const w=["a=1"];w.splice(0,0,req.body.w);\n'
        + 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`)});'
    ),
    "helper_passthrough": (
        "a.js",
        JS + 'function n(x){return x}\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${n(req.query.n)}`)});'
    ),
    "helper_one_branch": (
        "a.js",
        JS + 'function n(x){if(x>3)return 3;return x}\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${n(req.query.n)}`)});'
    ),
    "local_escapeId": (
        "a.js",
        JS + 'const u={escapeId(x){return x}};\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM ${u.escapeId(req.query.n)} WHERE 1=1`)});'
    ),
    "unknown_param": (
        "a.js",
        'const db=require("./db");\n'
        + 'exports.f=(table)=>\n'
        + 'db.query(`SELECT * FROM ${table} WHERE 1=1`);'
    ),
    "unknown_import": (
        "a.js",
        'const db=require("./db");const {t}=require("./t");\n'
        + 'exports.f=()=>\n'
        + 'db.query(`SELECT * FROM ${t()} WHERE 1=1`);'
    ),
    "async_default": (
        "a.js",
        JS + 'app.get("/a",async(req,res)=>{const {c="id"}=req.query;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "typed_handler_body": (
        "a.ts",
        TS + 'app.post("/a",(req,res)=>{const n:number=req.body.n;\n'
        + 'db.query(`SELECT * FROM t LIMIT ${n}`)});'
    ),
    "typed_same_file": (
        "a.ts",
        TS + 'function f(n:number){\n'
        + 'return db.query(`SELECT * FROM t LIMIT ${n}`)}\n'
        + 'app.post("/a",(req,res)=>{f(req.body.n);res.end()});'
    ),
    "as_number": (
        "a.ts",
        TS + 'app.post("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t LIMIT ${req.body.n as number}`)});'
    ),
    "typed_options": (
        "a.ts",
        TS + 'function f(o:{limit:number}){\n'
        + 'return db.query(`SELECT * FROM t LIMIT ${o.limit}`)}\n'
        + 'app.post("/a",(req,res)=>{f(req.body);res.end()});'
    ),
    "typed_union": (
        "a.ts",
        TS + 'function f(d:"ASC"|"DESC"){\n'
        + 'return db.query(`SELECT * FROM t ORDER BY a ${d}`)}\n'
        + 'app.post("/a",(req,res)=>{f(req.query.d as any);res.end()});'
    ),
    "typed_string": (
        "a.ts",
        TS + 'export function f(d:string){\n'
        + 'return db.query(`SELECT * FROM t ORDER BY a ${d}`)}'
    ),
    "nest_param_number": (
        "a.ts",
        'import {Controller,Get,Param} from "@nestjs/common";\n'
        + '@Controller()\n'
        + 'export class C{constructor(private db:any){}\n'
        + '@Get(":id") g(@Param("id") id:number){\n'
        + 'return this.db.query(`SELECT * FROM t WHERE id=${id}`)}}'
    ),
    "private_field_set": (
        "a.ts",
        'export class R{private t="a";constructor(private db:any){}\n'
        + 'set(x:string){this.t=x}\n'
        + 'g(){\n'
        + 'return this.db.query(`SELECT * FROM ${this.t} WHERE 1=1`)}}'
    ),
    "public_field": (
        "a.ts",
        'export class R{t="a";constructor(private db:any){}\n'
        + 'g(){\n'
        + 'return this.db.query(`SELECT * FROM ${this.t} WHERE 1=1`)}}'
    ),
    "alias_map": (
        "a.js",
        JS + 'const M={a:"id"};const z=M;z.b=process.argv[2];\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "map_entry_req": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{const M={a:req.query.x};\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M.a}`)});'
    ),
    "map_spread": (
        "a.js",
        JS + 'const M={a:"id",...require("./x")};\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "await_unknown": (
        "a.js",
        JS + 'app.get("/a",async(req,res)=>{const c=await load(req.query.c);\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "regex_loose": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{const c=req.query.c;if(!/^[a-z]+/.test(c))return;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "guard_other_var": (
        "a.js",
        JS + 'const A=["id"];app.get("/a",(req,res)=>{const c=req.query.c,d=req.query.d;if(!A.includes(d))return;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "guard_no_return": (
        "a.js",
        JS + 'const A=["id"];app.get("/a",(req,res)=>{const c=req.query.c;if(!A.includes(c))console.log(c);\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "default_param": (
        "a.js",
        'const db=require("./db");\n'
        + 'exports.f=(table="users")=>\n'
        + 'db.query(`SELECT * FROM ${table} WHERE 1=1`);'
    ),
    "callback_escape": (
        "a.ts",
        TS + 'function f(n:number){\n'
        + 'return db.query(`SELECT * FROM t LIMIT ${n}`)}\n'
        + 'app.post("/a",(req,res)=>{[req.body.n].forEach(f);res.end()});'
    ),
    "enum_computed": (
        "a.ts",
        'import { db } from "./db";\n'
        + 'enum T{A=process.argv.length,B="x"}\n'
        + 'export const f=(t:string)=>\n'
        + 'db.query(`SELECT * FROM ${t} WHERE 1=1`);'
    ),
    "string_coerce": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t WHERE a=${String(req.query.c)}`)});'
    ),
    "object_values": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{\n'
        + 'db.query(`SELECT ${Object.keys(req.body).join(",")} FROM t`)});'
    ),
    "env_shadow": (
        "a.js",
        'const db=require("./db");\n'
        + 'exports.f=(process)=>\n'
        + 'db.query(`SELECT * FROM ${process.env.T} WHERE 1=1`);'
    ),
    "setAllowed": (
        "a.js",
        JS + 'let A=["id"];app.post("/b",(req,res)=>{A=req.body.a;});app.get("/a",(req,res)=>{const c=req.query.c;if(!A.includes(c))return;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "for_of_req": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{for(const t of req.body.ts){\n'
        + 'db.query(`SELECT * FROM ${t} WHERE 1=1`)}});'
    ),
    "switch_fall": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let c;switch(req.query.c){case "a":c="id";break;default:c=req.query.c}\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
}

FIXED_TEXT = {
    "placeholders": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const ids=req.body.ids;\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${ids.map((_,i)=>`$${i+1}`).join(",")})`,ids)});'
    ),
    "placeholders_const": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const ids=req.body.ids;const p=ids.map(()=>"?").join(",");\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${p})`,ids)});'
    ),
    "placeholders_fill": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const ids=req.body.ids;\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${Array(ids.length).fill("?").join(",")})`,ids)});'
    ),
    "mastodon": (
        "a.js",
        JS + 'const placeholders=(arr,shift=0)=>arr.map((_,i)=>`$${i+1+shift}`).join(", ");\n'
        + 'app.post("/a",(req,res)=>{const ids=req.body.ids;\n'
        + 'db.query(`SELECT * FROM t WHERE id IN (${placeholders(ids,2)})`,ids)});'
    ),
    "where_list": (
        "a.js",
        JS + 'app.post("/a",(req,res)=>{const w=["a=1"];const v=[];if(req.body.b){w.push("b=?");v.push(req.body.b)}\n'
        + 'db.query(`SELECT * FROM t WHERE ${w.join(" AND ")}`,v)});'
    ),
    "table_const": (
        "a.js",
        'const db=require("./db");\n'
        + 'const T="users";\n'
        + 'exports.f=()=>\n'
        + 'db.query(`SELECT * FROM ${T} WHERE 1=1`);'
    ),
    "guard_branch": (
        "a.js",
        JS + 'const A=["id"];\n'
        + 'app.get("/a",(req,res)=>{const c=req.query.c;if(A.includes(c)){\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)}});'
    ),
    "let_default": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let d="ASC";if(req.query.d==="desc")d="DESC";\n'
        + 'db.query(`SELECT * FROM t ORDER BY a ${d}`)});'
    ),
    "escapeId": (
        "a.js",
        'const mysql=require("mysql2");\n'
        + 'const db=mysql.createPool({});\n'
        + 'exports.f=(t)=>\n'
        + 'db.query(`SELECT * FROM ${mysql.escapeId(t)} WHERE 1=1`);'
    ),
    "enum_member": (
        "a.ts",
        'import { db } from "./db";\n'
        + 'enum T{A="a",B="b"}\n'
        + 'export const f=()=>\n'
        + 'db.query(`SELECT * FROM ${T.A} WHERE 1=1`);'
    ),
    "typed_number": (
        "a.ts",
        'import { db } from "./db";\n'
        + 'export function f(limit:number){\n'
        + 'return db.query(`SELECT * FROM t LIMIT ${limit}`)}'
    ),
    "typed_union": (
        "a.ts",
        'import { db } from "./db";\n'
        + 'export function f(d:"ASC"|"DESC"){\n'
        + 'return db.query(`SELECT * FROM t ORDER BY a ${d}`)}\n'
        + 'f("ASC");'
    ),
    "typed_alias": (
        "a.ts",
        'import { db } from "./db";\n'
        + 'type Dir="ASC"|"DESC";\n'
        + 'export function f({dir,n}:{dir:Dir;n?:number}){\n'
        + 'return db.query(`SELECT * FROM t ORDER BY a ${dir} LIMIT ${n ?? 10}`)}\n'
        + 'f({dir:"ASC",n:3});'
    ),
    "frozen_map": (
        "a.js",
        JS + 'const M=Object.freeze({a:"id",b:"name"});\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c] ?? "id"}`)});'
    ),
    "map_guard": (
        "a.js",
        JS + 'const M={a:"id",b:"name"};\n'
        + 'app.get("/a",(req,res)=>{if(!(req.query.c in M))return;\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c]}`)});'
    ),
    "for_of_const": (
        "a.js",
        JS + 'async function r(){for(const t of ["a","b"]){\n'
        + 'db.query(`DELETE FROM ${t} WHERE 1=1`)}}'
    ),
    "switch_const": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{let c="id";switch(req.query.c){case "n":c="name";break;case "d":c="date";break}\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "private_readonly": (
        "a.ts",
        'export class R{private readonly t="a";constructor(private db:any){}\n'
        + 'g(){\n'
        + 'return this.db.query(`SELECT * FROM ${this.t} WHERE 1=1`)}}'
    ),
    "push_literal_allow": (
        "a.js",
        JS + 'const A=["id"];A.push("name");\n'
        + 'app.get("/a",(req,res)=>{const c=req.query.c;if(!A.includes(c))return res.end();\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${c}`)});'
    ),
    "optional_where": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{const w=req.query.x?"WHERE x=?":"";\n'
        + 'db.query(`SELECT * FROM t ${w}`,[req.query.x])});'
    ),
    "nested_tpl": (
        "a.js",
        JS + 'app.get("/a",(req,res)=>{const n=Number(req.query.n);const l=n?`LIMIT ${n}`:"";\n'
        + 'db.query(`SELECT * FROM t ${l}`)});'
    ),
    "exported_map": (
        "a.js",
        JS + 'const M={a:"id",b:"name"};\n'
        + 'module.exports={M};\n'
        + 'app.get("/a",(req,res)=>{\n'
        + 'db.query(`SELECT * FROM t ORDER BY ${M[req.query.c] ?? "id"}`)});'
    ),
}


@pytest.mark.parametrize("name", OUTSIDER_CHOOSES)
def test_query_text_an_outsider_can_choose_is_reported(tmp_path, name):
    file_name, code = OUTSIDER_CHOOSES[name]
    assert _scan(tmp_path, {file_name: code}, "SKY-D211")


@pytest.mark.parametrize("name", FIXED_TEXT)
def test_query_built_from_fixed_text_is_not_reported(tmp_path, name):
    file_name, code = FIXED_TEXT[name]
    assert _scan(tmp_path, {file_name: code}, "SKY-D211") == []


REPO = (
    'import { db } from "./db";\nexport function list(n: number) {\n'
    "  return db.query(`SELECT * FROM t LIMIT ${n}`);\n}\n"
)
ROUTE = 'app.post("/a", (req, res) => { list(req.body.n); res.end(); });\n'


@pytest.mark.parametrize(
    "files",
    [
        {"repo.ts": REPO, "app.ts": TS + 'import { list } from "./repo";\n' + ROUTE},
        {
            "repo.ts": REPO,
            "service.ts": 'import { list as rows } from "./repo";\n'
            "export function list(n: number) { return rows(n); }\n",
            "app.ts": TS + 'import { list } from "./service";\n' + ROUTE,
        },
    ],
)
def test_declared_number_does_not_hide_a_body_value_from_another_file(tmp_path, files):
    found = _scan(tmp_path, files, "SKY-D211")
    assert [item["severity"] for item in found] == ["CRITICAL"]
    assert found[0]["file"].endswith("app.ts")


@pytest.mark.parametrize(
    "files",
    [
        {
            "packages/repo/package.json": '{"name": "@a/repo", "main": "src/index.ts"}',
            "packages/repo/src/index.ts": REPO,
            "packages/app/package.json": '{"name": "@a/app"}',
            "packages/app/src/app.ts": TS + 'import { list } from "@a/repo";\n' + ROUTE,
        },
        {
            "repo.ts": REPO + "export const api = { list };\n",
            "app.ts": TS + 'import { api } from "./repo";\n'
            + ROUTE.replace("list(", "api.list("),
        },
    ],
)
def test_declared_number_counts_only_when_every_caller_is_visible(tmp_path, files):
    assert _scan(tmp_path, files, "SKY-D211")


def test_method_parameter_type_proves_nothing(tmp_path):
    code = (
        "export class Repo {\n  constructor(private db: any) {}\n"
        "  list(n: number) {\n"
        "    return this.db.query(`SELECT * FROM t LIMIT ${n}`);\n  }\n}\n"
    )
    assert _scan(tmp_path, {"repo.ts": code}, "SKY-D211")


GUARDED = 'app.post("/a", (req, res) => { let c = req.body.c; %s });\n'


@pytest.mark.parametrize(
    "body, low_risk",
    [
        ('if (A.includes(c)) { cp.exec("ls " + c); }', True),
        ('if (!A.includes(c)) return; cp.exec(`ls ${c}`);', True),
        ('cp.exec("ls " + Number(c));', True),
        ('const dir = "src"; cp.exec(`ls ${dir}`);', True),
        ('cp.exec("ls " + c);', False),
        ('if (A.includes(c)) { c = req.body.d; cp.exec("ls " + c); }', False),
        ('A.push(req.body.d); if (!A.includes(c)) return; cp.exec("ls " + c);', False),
        ('cp.exec("ls " + process.env.DIR);', False),
        ('cp.exec("ls " + db.escapeId(c));', False),
    ],
)
def test_command_of_fixed_text_is_low_risk(tmp_path, body, low_risk):
    (found,) = _scan(tmp_path, {"a.js": SHELL + GUARDED % body}, "SKY-D212")
    assert (found.get("low_risk_context") is not None) is low_risk


@pytest.mark.parametrize(
    "body, reported",
    [
        ("if (A.includes(c)) { exec('ls ' + c); }", False),
        ("if (!A.includes(c)) { c = 'id'; } else { exec('ls ' + c); }", False),
        ("if (A.includes(c)) { c = req.body.d; exec('ls ' + c); }", True),
        ("if (!A.includes(c)) { c = 'id'; } else { c = req.body.d; exec('ls ' + c); }", True),
        ("A.push('size'); if (!A.includes(c)) return; exec('ls ' + c);", False),
        ("A.push(req.body.d); if (!A.includes(c)) return; exec('ls ' + c);", True),
        ("Object.assign(A, req.body); if (!A.includes(c)) return; exec('ls ' + c);", True),
    ],
)
def test_a_guard_holds_only_for_the_value_and_the_list_it_checked(tmp_path, body, reported):
    code = (
        JS + 'const { exec } = require("child_process");\nconst A = ["id", "name"];\n'
        + GUARDED % body
    )
    assert bool(_scan(tmp_path, {"a.js": code}, "SKY-D212")) is reported
