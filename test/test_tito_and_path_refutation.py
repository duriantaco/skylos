from __future__ import annotations

import json
from pathlib import Path

from skylos.analyzer import analyze


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def test_python_4hop_tito_cross_file_sqli(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "repo.py": """def exec_lookup(conn, query_text):
    return conn.cursor().execute("SELECT * FROM items WHERE k = '" + query_text + "'")
""",
            "transform.py": """def normalize_filter(raw):
    return raw.strip().lower()
""",
            "service.py": """from transform import normalize_filter
from repo import exec_lookup

def search_items(conn, term):
    cleaned = normalize_filter(term)
    return exec_lookup(conn, cleaned)
""",
            "routes.py": """from flask import request
from service import search_items

def search_route(conn):
    q = request.args.get("q", "")
    return search_items(conn, q)
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    sqli = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D211"]
    assert sqli, f"expected 4-hop TITO SQLi finding, got {rep.get('danger')}"


def test_python_param_selective_and_multihop_sanitizer_quiet(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "cleaner.py": """import shlex

def quote_shell(arg):
    return shlex.quote(arg)
""",
            "runner.py": """import os
from cleaner import quote_shell

def run_safe_cmd(note, cmd_literal):
    _ = note
    return os.system(cmd_literal)

def run_quoted_cmd(user_arg):
    safe = quote_shell(user_arg)
    return os.system("echo " + safe)
""",
            "routes.py": """from flask import request
from runner import run_safe_cmd, run_quoted_cmd

def endpoint():
    note = request.args.get("note", "")
    run_safe_cmd(note, "echo ok")
    run_quoted_cmd(note)
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    cmdi = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D212"]
    assert not cmdi, f"param-selective constant & multi-hop shlex.quote must stay quiet: {cmdi}"


def test_python_path_refutation_contradictory_and_mixed_operand_soundness(tmp_path: Path):
    safe_dir = tmp_path / "safe"
    _write_files(
        safe_dir,
        {
            "app.py": """import os
import re
from flask import request

ALLOWED = frozenset({"ping", "status"})

def safe_handlers():
    q = request.args.get("q", "")
    allow_exec = False
    if allow_exec:
        os.system(q)

    if q not in ALLOWED:
        return "denied"
    os.system(q)

def regex_guarded():
    slug = request.args.get("slug", "")
    if not re.fullmatch(r"^[a-zA-Z0-9_-]+$", slug):
        raise ValueError("bad")
    os.system("tool " + slug)
""",
        },
    )
    safe_rep = json.loads(analyze(str(safe_dir), enable_danger=True, enable_quality=False))
    safe_cmdi = [d for d in safe_rep.get("danger", []) if d.get("rule_id") == "SKY-D212"]
    assert not safe_cmdi, f"contradictory branch & allowlist/regex guards must refute: {safe_cmdi}"

    # Soundness check: mixed safe_id + raw_name MUST NOT be refuted!
    mixed_dir = tmp_path / "mixed"
    _write_files(
        mixed_dir,
        {
            "app.py": """from flask import request

def mixed_query(cur):
    safe_id = int(request.args.get("id", "0"))
    raw_name = request.args.get("name", "")
    cur.execute(f"SELECT * FROM users WHERE id = {safe_id} AND name = '{raw_name}'")
""",
        },
    )
    mixed_rep = json.loads(analyze(str(mixed_dir), enable_danger=True, enable_quality=False))
    mixed_sqli = [d for d in mixed_rep.get("danger", []) if d.get("rule_id") == "SKY-D211"]
    assert mixed_sqli, f"mixed safe+unsafe operands must STILL fire SQLi: {mixed_rep.get('danger')}"


def test_ts_multihop_tito_reports_the_bound_route_call(tmp_path: Path):
    vuln = tmp_path / "ts_vuln"
    _write_files(
        vuln,
        {
            "package.json": "{}",
            "db.ts": """export function execRaw(pool: any, filter: string) {
  return pool.query(`SELECT * FROM users WHERE name = '${filter}'`);
}
""",
            "svc.ts": """import { execRaw } from "./db";
export function lookupUser(pool: any, term: string) {
  const trimmed = term.trim();
  return execRaw(pool, trimmed);
}
""",
            "route.ts": """import { lookupUser } from "./svc";
export function handleSearch(req: any, pool: any) {
  const q = req.query.q;
  return lookupUser(pool, q);
}
""",
        },
    )
    rep = json.loads(analyze(str(vuln), enable_danger=True, enable_quality=False))
    route_sql = [
        row["line"]
        for row in rep.get("danger", [])
        if row["rule_id"] == "SKY-D211" and Path(row["file"]).name == "route.ts"
    ]
    assert route_sql == [4]


def test_python_side_effect_validators_and_soundness_edge_cases(tmp_path: Path):
    safe = tmp_path / "safe"
    _write_files(
        safe,
        {
            "validators.py": """import re

def ensure_slug(val: str) -> None:
    if re.search(r"[^a-zA-Z0-9_-]", val):
        raise ValueError("bad slug")
""",
            "app.py": """import os
from pathlib import Path
from flask import request
from validators import ensure_slug

BASE = "/srv/uploads"

def safe_validator_and_path():
    slug = request.args.get("slug", "")
    ensure_slug(slug)
    os.system("echo " + slug)

    raw_file = request.args.get("file", "")
    full = os.path.realpath(os.path.join(BASE, raw_file))
    if os.path.commonpath([BASE, full]) != BASE:
        raise ValueError("traversal")
    with open(full) as fh:
        fh.read()

    safe_name = Path(raw_file).name
    open(os.path.join(BASE, safe_name))
""",
        },
    )
    safe_rep = json.loads(analyze(str(safe), enable_danger=True, enable_quality=False))
    assert not [d for d in safe_rep.get("danger", []) if d.get("rule_id") in {"SKY-D212", "SKY-D215"}], (
        f"side-effect validator, commonpath, and Path.name should stay quiet: {safe_rep.get('danger')}"
    )

    vuln = tmp_path / "vuln"
    _write_files(
        vuln,
        {
            "app.py": """import html
import requests
from flask import request

def soundness_traps(cur):
    q = request.args.get("q", "")
    if not q:
        return ""
    _ = len(q)
    payload = {"sql": q}
    cur.execute("SELECT * FROM items WHERE name = '" + payload["sql"] + "'")

def wrong_sanitizer(cur):
    q = request.args.get("q", "")
    escaped = html.escape(q)
    cur.execute("SELECT * FROM items WHERE name = '" + escaped + "'")

def partial_host_ssrf():
    sub = request.args.get("sub", "")
    requests.get(f"https://api{sub}")
""",
        },
    )
    vuln_rep = json.loads(analyze(str(vuln), enable_danger=True, enable_quality=False))
    rids = [d.get("rule_id") for d in vuln_rep.get("danger", [])]
    assert rids.count("SKY-D211") >= 2, f"if-not-q/len/dict/html.escape must NOT suppress SQLi: {vuln_rep.get('danger')}"
    assert "SKY-D216" in rids, f"host-prefix SSRF without slash must STILL fire: {vuln_rep.get('danger')}"


def test_polyglot_backtick_and_path_var_soundness(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "package.json": "{}",
            "db.ts": """export function runRaw(pool: any, q: string) {
  return pool.query(`SELECT * FROM users WHERE name = '` + q + `'`);
}
""",
            "routes.ts": """import fs from "fs";
import { runRaw } from "./db";
export function handler(req: any, pool: any) {
  const user = req.query.user;
  runRaw(pool, user);
  const base = "/srv/data/";
  const path = req.query.file;
  fs.readFileSync(base + path);
}
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    rids = {d.get("rule_id") for d in rep.get("danger", [])}
    assert "SKY-D211" in rids, f"backtick concat SQLi must NOT be refuted: {rep.get('danger')}"
    assert "SKY-D215" in rids, f"tainted var named 'path' must NOT be ignored: {rep.get('danger')}"


def test_polyglot_sink_arg_positions_execfile(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "app.ts": """import express from "express";
import * as cp from "node:child_process";
const app = express();
app.get("/probe", (req, res) => {
  cp.execFile("printf", [req.query.value], {shell: true}, () => {});
  cp.execFileSync("printf", [req.query.value], {shell: true});
  res.end();
});
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    cmd_hits = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D212"]
    assert len(cmd_hits) == 2, f"execFile/execFileSync with shell:true must NOT be refuted: {rep.get('danger')}"


def test_tito_ssrf_checks_immediate_receiver_not_docker_containers(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "docker_helper.py": """def get_container_or_none(client, container_id: str):
    return client.containers.get(container_id)
""",
            "routes.py": """from flask import request
from docker_helper import get_container_or_none

def start_lab(client):
    cid = request.args.get("lab")
    return get_container_or_none(client, cid)
""",
        },
    )
    rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    ssrf_hits = [d for d in rep.get("danger", []) if d.get("rule_id") == "SKY-D216"]
    assert not ssrf_hits, f"client.containers.get must NOT trigger SSRF: {ssrf_hits}"


def test_python_rhs_before_lhs_ternary_match_and_caller_if_guard(tmp_path: Path):
    safe = tmp_path / "safe"
    _write_files(
        safe,
        {
            "db.py": """def run_col_query(cursor, col, user_val):
    return cursor.execute(f"SELECT {col} FROM items WHERE name = %s", (user_val,))
""",
            "routes.py": """import os, re, shlex, subprocess
from flask import request
from db import run_col_query

ALLOWED_COLS = {"id", "title", "created_at"}
UPLOAD_DIR = "/srv/uploads"

def safe_routes(cursor):
    slug = request.args.get("slug", "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", slug):
        raise ValueError("bad")
    slug = slug.lower()
    cursor.execute(f"SELECT * FROM posts WHERE slug = '{slug}'")

    raw_col = request.args.get("col", "")
    safe_col = raw_col if raw_col in ALLOWED_COLS else "id"
    cursor.execute(f"SELECT {safe_col} FROM items")

    uid = str(int(request.args.get("id", "0")))
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")

    fname = request.args.get("f", "")
    full = os.path.join(UPLOAD_DIR, os.path.basename(fname))
    open(full).read()

    cmd_arg = request.args.get("arg", "")
    subprocess.run(shlex.join(["echo", cmd_arg]), shell=True)

    mode = request.args.get("mode", "")
    match mode:
        case "fast" | "slow":
            cursor.execute(f"SELECT * FROM jobs WHERE mode = '{mode}'")

    table_col = request.args.get("tcol", "")
    if table_col in ALLOWED_COLS:
        run_col_query(cursor, table_col, request.args.get("q", ""))
""",
        },
    )
    safe_rep = json.loads(analyze(str(safe), enable_danger=True, enable_quality=False))
    bad = [d for d in safe_rep.get("danger", []) if d.get("rule_id") in {"SKY-D211", "SKY-D212", "SKY-D215"}]
    assert not bad, f"all guarded Python cases should be refuted: {bad}"

    vuln = tmp_path / "vuln"
    _write_files(
        vuln,
        {
            "routes.py": """import re
from flask import request

def unsafe_routes(cursor):
    slug = request.args.get("slug", "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", slug):
        raise ValueError("bad")
    slug = request.args.get("override", "")
    cursor.execute(f"SELECT * FROM posts WHERE slug = '{slug}'")

    raw = request.args.get("col", "")
    bad_col = raw if raw else "id"
    cursor.execute(f"SELECT {bad_col} FROM items")
""",
        },
    )
    vuln_rep = json.loads(analyze(str(vuln), enable_danger=True, enable_quality=False))
    sqli = [d for d in vuln_rep.get("danger", []) if d.get("rule_id") == "SKY-D211"]
    assert len(sqli) == 2, f"overwritten slug and truthy-ternary must STILL fire: {vuln_rep.get('danger')}"


def test_go_inline_numeric_and_path_guards_keep_host_only_review(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": "module example.com/gosafe\n\ngo 1.22\n",
            "main.go": """package main

import (
	"database/sql"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var allowedHosts = map[string]bool{"api.example.com": true}

func handler(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if _, err := strconv.Atoi(id); err != nil {
		return
	}
	_, _ = db.Query("SELECT * FROM users WHERE id = " + id)

	rawURL := r.URL.Query().Get("url")
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	_, ok := allowedHosts[u.Hostname()]
	if !ok {
		return
	}
	_, _ = http.Get(rawURL)

	base := "/srv/uploads"
	full := filepath.Join(base, r.URL.Query().Get("file"))
	rel, err := filepath.Rel(base, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return
	}
	_, _ = os.ReadFile(full)
}
""",
        },
    )
    result = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    findings = {
        row["rule_id"]
        for row in result.get("danger", [])
        if row["rule_id"] in {"SKY-D211", "SKY-D215", "SKY-D216"}
    }
    assert findings == {"SKY-D216"}


def test_ts_sql_keeps_unproven_custom_and_cross_file_guards(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "package.json": "{}",
            "db.ts": """export function cleanSlug(s: string) {
  return s.replace(/[^a-zA-Z0-9_-]/g, "");
}
export function runScoped(pool: any, col: string, val: string) {
  return pool.query(`SELECT ${col} FROM items WHERE val = $1`, [val]);
}
export function midScoped(pool: any, col: string, val: string) {
  return runScoped(pool, col, val);
}
""",
            "routes.ts": """import { cleanSlug, midScoped } from "./db";
const allowedCols = new Set(["id", "name"]);
export function handle(req: any, pool: any) {
  let slug = req.query.slug;
  if (!/^[a-zA-Z0-9_-]+$/.test(slug)) return;
  slug = slug.trim();
  pool.query(`SELECT * FROM posts WHERE slug = '${slug}'`);
  pool.query(`SELECT * FROM posts WHERE slug = '${cleanSlug(req.query.other)}'`);
  const col = allowedCols.has(req.query.col) ? req.query.col : "id";
  pool.query(`SELECT ${col} FROM items`);
  midScoped(pool, "name", req.query.q);
}
""",
        },
    )
    result = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    reported = {
        (Path(row["file"]).name, row["line"])
        for row in result.get("danger", [])
        if row["rule_id"] == "SKY-D211"
    }
    # Exported helpers can have external callers. The three route expressions
    # use a reassigned value, a custom method, or two separate property reads.
    assert reported == {("db.ts", 5), ("routes.ts", 7), ("routes.ts", 8), ("routes.ts", 10)}


def test_ts_sql_runtime_string_guard_refutes_exact_template(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "sample.ts": """export function show(label: string, pool: any) {
  if (typeof label !== "string" || !/^[a-z]+$/.test(label)) return;
  pool.query(`SELECT * FROM palette WHERE tone = '${label}'`);
}
""",
        },
    )
    result = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    assert all(row["rule_id"] != "SKY-D211" for row in result.get("danger", []))
    rows = [
        row for row in result.get("suppressed", []) if row["rule_id"] == "SKY-D211"
    ]
    assert [(row["line"], row["col"], row["suppression_reason"]) for row in rows] == [
        (3, 13, "path_refutation:scoped_sql_argument_guard")
    ]


def test_go_else_branch_does_not_inherit_guard(tmp_path: Path):
    _write_files(
        tmp_path,
        {
            "go.mod": "module example.com/goelse\n\ngo 1.22\n",
            "main.go": """package main

import (
	"fmt"
	"html/template"
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	term := r.FormValue("q")
	data := map[string]interface{}{}
	if term == "" {
		data["term"] = ""
	} else {
		vuln := fmt.Sprintf("<b>%s</b>", term)
		data["term"] = template.HTML(vuln)
	}
	_ = data
}
""",
        },
    )
    else_rep = json.loads(analyze(str(tmp_path), enable_danger=True, enable_quality=False))
    xss_hits = [d for d in else_rep.get("danger", []) if d.get("rule_id") == "SKY-D226"]
    assert xss_hits, f"else-branch template.HTML after closed if-empty check must STILL fire: {else_rep.get('danger')}"
