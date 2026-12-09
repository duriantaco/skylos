"""End-to-end common + edge-case tests for Go dead-code, dependency, quality, and security rules."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from textwrap import dedent

from skylos.analyzer import analyze
from skylos.rules.quality.go_dependencies import scan_go_dependencies
from skylos.visitors.languages.go import clear_go_cache


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(text).lstrip(), encoding="utf-8")
    return path


def _scan(root: Path, *, quality: bool = True, danger: bool = True) -> dict:
    clear_go_cache()
    return json.loads(
        analyze(
            str(root),
            conf=40,
            enable_quality=quality,
            enable_danger=danger,
            enable_secrets=False,
        )
    )


def test_go_mod_unused_direct_dependencies_and_edge_cases(tmp_path):
    _write(
        tmp_path,
        "go.mod",
        """
        module example.com/demo

        go 1.24

        require (
            github.com/used/direct v1.0.0
            github.com/used/subpkg v1.0.0
            github.com/used/blank v1.0.0
            github.com/used/testonly v1.0.0
            github.com/used/tooldir v1.0.0
            github.com/indirect/dep v1.0.0 // indirect
            github.com/stale/unused v2.1.0
        )

        tool github.com/used/tooldir/cmd/gen
        """,
    )
    _write(
        tmp_path,
        "main.go",
        """
        package main

        import (
            "github.com/used/direct"
            "github.com/used/subpkg/v2/helper"
            _ "github.com/used/blank"
        )

        func main() {
            direct.Run()
            helper.Help()
        }
        """,
    )
    _write(
        tmp_path,
        "main_test.go",
        """
        package main

        import (
            "testing"
            "github.com/used/testonly/assert"
        )

        func TestSomething(t *testing.T) {
            assert.True(t, true)
        }
        """,
    )
    rep = _scan(tmp_path)
    u005 = [q for q in rep.get("quality", []) if q.get("rule_id") == "SKY-U005"]
    deps = {q["name"] for q in u005}
    assert deps == {"github.com/stale/unused"}, f"unexpected SKY-U005: {u005}"


def test_go_mod_counts_escaped_and_gitignored_imports(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    _write(
        tmp_path,
        "go.mod",
        """
        module example.com/demo
        go 1.22
        require (
            example.com/escaped v1.0.0
            example.com/generated v1.0.0
            example.com/unicode v1.0.0
            example.com/unused v1.0.0
        )
        """,
    )
    _write(tmp_path, ".gitignore", "generated.go\n")
    _write(
        tmp_path,
        "main.go",
        r"""
        package demo
        import (
            _ "example.com\x2fescaped"
            _ "example.com\u002funicode"
        )
        """,
    )
    _write(tmp_path, "generated.go", 'package demo\nimport _ "example.com/generated"\n')
    findings = scan_go_dependencies(tmp_path)
    assert {item["name"] for item in findings} == {"example.com/unused"}
    assert scan_go_dependencies(tmp_path, exclude_folders=["generated.go"]) == []


def test_go_mod_syntax_error_abstains(tmp_path):
    _write(
        tmp_path,
        "go.mod",
        """
        module example.com/broken
        go 1.22
        require github.com/stale/unused v1.0.0
        """,
    )
    _write(tmp_path, "main.go", "package main\nfunc broken( {\n")
    rep = _scan(tmp_path)
    u005 = [q for q in rep.get("quality", []) if q.get("rule_id") == "SKY-U005"]
    assert u005 == []


def test_go_empty_error_check_common_and_edge_cases(tmp_path):
    _write(tmp_path, "go.mod", "module example.com/errs\n\ngo 1.22\n")
    _write(
        tmp_path,
        "main.go",
        """
        package main

        import "os"

        func badSwallow(p string) {
            _, err := os.ReadFile(p)
            if err != nil {
            }
        }

        func okCommented(p string) {
            _, err := os.ReadFile(p)
            if err != nil {
                // intentionally ignored
            }
        }

        func okElse(p string) {
            _, err := os.ReadFile(p)
            if err != nil {
            } else {
                println("ok")
            }
        }

        func optionalPointer(err *int) {
            if err != nil {
            }
        }

        func main() {
            badSwallow("a")
            okCommented("b")
            okElse("c")
        }
        """,
    )
    rep = _scan(tmp_path)
    l007 = [q for q in rep.get("quality", []) if q.get("rule_id") == "SKY-L007"]
    assert len(l007) == 1
    assert l007[0]["line"] == 7


def test_go_end_to_end_internal_deadcode_fields_and_remapped_security(tmp_path):
    _write(tmp_path, "go.mod", "module example.com/e2e\n\ngo 1.22\n")
    _write(
        tmp_path,
        "internal/db/db.go",
        """
        package db

        import (
            "database/sql"
            "fmt"
        )

        func FindUser(conn *sql.DB, name string) {
            _, _ = conn.Query(fmt.Sprintf("SELECT * FROM u WHERE n = '%s'", name))
        }

        func ExternalEntry() int { return 7 }
        func unusedHelper() int { return 8 }
        """,
    )
    _write(
        tmp_path,
        "main.go",
        """
        package main

        import (
            "context"
            "crypto/des"
            "database/sql"
            "net/http"
            "text/template"

            "example.com/e2e/internal/db"
        )

        type opts struct {
            liveField int
            deadField int
        }

        func handle(w http.ResponseWriter, r *http.Request, conn *sql.DB, expectedSig string) {
            q := r.URL.Query().Get("q")
            db.FindUser(conn, q)
            tmpl, _ := template.New("x").Parse(q)
            _ = tmpl.Execute(w, nil)
            if r.Header.Get("X-Sig") == expectedSig {
                _, _ = des.NewCipher(make([]byte, 8))
            }
            ctx, _ := context.WithCancel(context.Background())
            _ = ctx
            resp, _ := http.Get("https://example.com")
            _ = resp
        }

        func main() {
            o := opts{liveField: 1, deadField: 2}
            println(o.liveField)
            http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
                handle(w, r, nil, "sig")
            })
            _ = http.ListenAndServe(":8080", nil)
        }
        """,
    )
    rep = _scan(tmp_path)
    dead_fns = {x["simple_name"] for x in rep.get("unused_functions", [])}
    dead_vars = {x["simple_name"] for x in rep.get("unused_variables", [])}
    assert "ExternalEntry" not in dead_fns
    assert "unusedHelper" in dead_fns
    assert "FindUser" not in dead_fns
    assert "deadField" in dead_vars
    assert "liveField" not in dead_vars

    dangers = {(d["rule_id"], d.get("severity"), Path(d["file"]).name) for d in rep.get("danger", [])}
    assert ("SKY-D211", "CRITICAL", "db.go") in dangers
    assert ("SKY-D349", "CRITICAL", "main.go") in dangers
    assert ("SKY-D386", "HIGH", "main.go") in dangers
    assert ("SKY-D253", "MEDIUM", "main.go") in dangers
    assert not any(rule == "SKY-L031" for rule, _, _ in dangers)
    assert [q["rule_id"] for q in rep.get("quality", []) if q["rule_id"] == "SKY-L031"] == [
        "SKY-L031"
    ]
    assert any(
        q["rule_id"] == "SKY-L031"
        for q in _scan(tmp_path, danger=False).get("quality", [])
    )
    assert not any(
        d["rule_id"] == "SKY-L031"
        for d in _scan(tmp_path, quality=False).get("danger", [])
    )
    g260 = [d for d in rep.get("danger", []) if d["rule_id"] == "SKY-G260"]
    assert len(g260) == 2
