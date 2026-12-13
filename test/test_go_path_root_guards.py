from __future__ import annotations

import os
from pathlib import Path

import pytest

from skylos.engines.go_runner import GoEngineError, resolve_go_engine_bin
from skylos.visitors.languages.go import clear_go_cache, scan_go_file
from test.fixture_paths import write_fixture


@pytest.fixture(autouse=True)
def _pin_repo_go_engine(monkeypatch):
    engine_name = "skylos-go.exe" if os.name == "nt" else "skylos-go"
    configured = os.environ.get("SKYLOS_GO_BIN")
    engine_bin = (
        Path(configured)
        if configured
        else Path(__file__).resolve().parent.parent
        / "skylos"
        / "engines"
        / "go"
        / engine_name
    )
    if not engine_bin.is_file():
        pytest.skip("repo skylos-go engine binary not available")
    monkeypatch.setenv("SKYLOS_GO_BIN", str(engine_bin))
    clear_go_cache()


def _d215_lines(tmp_path: Path, code: str) -> list[int]:
    try:
        resolve_go_engine_bin()
    except GoEngineError:
        pytest.skip("skylos-go engine binary not available")
    write_fixture(
        tmp_path, Path("go.mod"), "module example.com/demo\n\ngo 1.22\n", overwrite=True
    )
    write_fixture(tmp_path, Path("main.go"), code, overwrite=True)
    clear_go_cache()
    findings = scan_go_file(str(tmp_path / "main.go"), {})[7]
    return sorted(f["line"] for f in findings if f["rule_id"] == "SKY-D215")


_ZIP_HEADER = """package main

import (
    "archive/zip"
    "errors"
    "os"
    "path/filepath"
    "strings"
)

func unzip(r *zip.Reader, dest string) error {
    for _, f := range r.File {
        p := filepath.Join(dest, f.Name)
"""

_ZIP_FOOTER = """        out, _ := os.Create(p)
        out.Close()
    }
    return nil
}
"""

_SAFE_ARCHIVE_GUARDS = {
    "prefix-return": (
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        '            return errors.New("illegal path")\n'
        "        }\n"
    ),
    "prefix-continue-slash-on-clean-base": (
        '        if !strings.HasPrefix(p, filepath.Clean(dest)+"/") {\n            continue\n        }\n'
    ),
    "rel-error-in-condition": (
        "        rel, err := filepath.Rel(dest, p)\n"
        '        if err != nil || strings.HasPrefix(rel, "..") {\n'
        '            return errors.New("illegal path")\n'
        "        }\n"
    ),
    "rel-error-checked-first": (
        "        rel, err := filepath.Rel(dest, p)\n"
        "        if err != nil {\n            return err\n        }\n"
        '        if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {\n'
        "            continue\n        }\n"
    ),
    "rel-in-if-init": (
        '        if rel, err := filepath.Rel(dest, p); err != nil || strings.HasPrefix(rel, "..") {\n'
        "            continue\n        }\n"
    ),
}

_UNSAFE_ARCHIVE_GUARDS = {
    "unguarded": "",
    "prefix-without-separator": (
        "        if !strings.HasPrefix(p, filepath.Clean(dest)) {\n            continue\n        }\n"
    ),
    "join-base-as-prefix": (
        "        if !strings.HasPrefix(p, dest) {\n            continue\n        }\n"
    ),
    "rel-error-ignored": (
        "        rel, _ := filepath.Rel(dest, p)\n"
        '        if strings.HasPrefix(rel, "..") {\n            continue\n        }\n'
    ),
    "rel-error-never-checked": (
        "        rel, err := filepath.Rel(dest, p)\n"
        "        _ = err\n"
        '        if strings.HasPrefix(rel, "..") {\n            continue\n        }\n'
    ),
    "rel-child-prefix-only": (
        "        rel, err := filepath.Rel(dest, p)\n"
        '        if err != nil || strings.HasPrefix(rel, "../") {\n            continue\n        }\n'
    ),
    "guard-on-other-variable": (
        '        q := filepath.Join(dest, "x", f.Name)\n'
        "        if !strings.HasPrefix(q, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
    ),
    "reassigned-after-guard": (
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
        '        p = filepath.Join(dest, "..", f.Name)\n'
    ),
    "prefix-on-uncleaned-base": (
        '        if !strings.HasPrefix(p, dest+"/") {\n            continue\n        }\n'
    ),
    "rel-child-prefix-literal-slash": (
        "        rel, err := filepath.Rel(dest, p)\n"
        '        if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {\n'
        "            continue\n        }\n"
    ),
    "prefix-on-other-root": (
        '        if !strings.HasPrefix(p, "/tmp/") {\n            continue\n        }\n'
    ),
    "guard-on-shadowed-name-in-if-init": (
        '        if p := filepath.Join(dest, "fixed", f.Name); '
        "!strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
    ),
    "guard-inside-inner-loop": (
        "        for i := 0; i < 2; i++ {\n"
        "            if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "                continue\n            }\n        }\n"
    ),
    "guard-break-leaves-only-a-switch": (
        "        switch len(f.Name) {\n        case 1:\n"
        "            if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "                break\n            }\n        }\n"
    ),
    "guard-not-rejecting": (
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        '            println("outside")\n'
        "        }\n"
    ),
}


@pytest.mark.parametrize("guard", sorted(_SAFE_ARCHIVE_GUARDS))
def test_archive_root_check_on_joined_path_is_quiet(tmp_path, guard):
    code = _ZIP_HEADER + _SAFE_ARCHIVE_GUARDS[guard] + _ZIP_FOOTER
    assert _d215_lines(tmp_path, code) == []


@pytest.mark.parametrize("guard", sorted(_UNSAFE_ARCHIVE_GUARDS))
def test_archive_write_without_a_root_check_on_that_path_is_reported(tmp_path, guard):
    code = _ZIP_HEADER + _UNSAFE_ARCHIVE_GUARDS[guard] + _ZIP_FOOTER
    assert len(_d215_lines(tmp_path, code)) == 1


_ARCHIVE_FUNCS_SAFE = {
    "named-prefix-before-loop": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    prefix := filepath.Clean(dest) + string(os.PathSeparator)\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if !strings.HasPrefix(p, prefix) {\n            continue\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "absolute-base-plus-separator": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    root, err := filepath.Abs(dest)\n"
        "    if err != nil {\n        return err\n    }\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(root, f.Name)\n"
        "        if !strings.HasPrefix(p, root+string(os.PathSeparator)) {\n            continue\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "parent-directory-created-first": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        '            return errors.New("illegal path")\n        }\n'
        "        if f.FileInfo().IsDir() {\n            os.MkdirAll(p, 0o755)\n            continue\n        }\n"
        "        if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {\n            return err\n        }\n"
        "        out, _ := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, f.Mode())\n        out.Close()\n"
        "    }\n    return nil\n}\n"
    ),
}

_ARCHIVE_FUNCS_UNSAFE = {
    "guard-on-one-branch-only": (
        "func unzip(r *zip.Reader, dest string, strict bool) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if strict {\n"
        "            if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "                continue\n            }\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "named-prefix-without-separator": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    prefix := filepath.Clean(dest)\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if !strings.HasPrefix(p, prefix) {\n            continue\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "parameter-prefix": (
        "func unzip(r *zip.Reader, dest string, prefix string) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if !strings.HasPrefix(p, prefix) {\n            continue\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "joined-upward-after-guard": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
        '        out, _ := os.Create(filepath.Join(p, "..", "..", "x"))\n        out.Close()\n'
        "    }\n    return nil\n}\n"
    ),
    "error-checked-on-one-branch-only": (
        "func unzip(r *zip.Reader, dest string, strict bool) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        "        rel, err := filepath.Rel(dest, p)\n"
        "        if strict {\n            if err != nil {\n                return err\n            }\n        }\n"
        '        if strings.HasPrefix(rel, "..") {\n            continue\n        }\n'
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "path-rewritten-by-a-closure": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        '        escape := func() { p = filepath.Join(dest, "..", f.Name) }\n'
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
        "        escape()\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
    "base-changed-after-join": (
        "func unzip(r *zip.Reader, dest string) error {\n"
        "    for _, f := range r.File {\n"
        "        p := filepath.Join(dest, f.Name)\n"
        '        dest = "/"\n'
        "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            continue\n        }\n"
        "        out, _ := os.Create(p)\n        out.Close()\n    }\n    return nil\n}\n"
    ),
}

_ARCHIVE_IMPORTS = """package main

import (
    "archive/zip"
    "errors"
    "os"
    "path/filepath"
    "strings"
)

var _ = errors.New
"""


@pytest.mark.parametrize("case", sorted(_ARCHIVE_FUNCS_SAFE))
def test_archive_root_check_that_dominates_the_write_is_quiet(tmp_path, case):
    assert _d215_lines(tmp_path, _ARCHIVE_IMPORTS + _ARCHIVE_FUNCS_SAFE[case]) == []


@pytest.mark.parametrize("case", sorted(_ARCHIVE_FUNCS_UNSAFE))
def test_archive_root_check_that_does_not_cover_the_write_is_reported(tmp_path, case):
    assert len(_d215_lines(tmp_path, _ARCHIVE_IMPORTS + _ARCHIVE_FUNCS_UNSAFE[case])) == 1


def test_archive_sink_inside_the_rejecting_branch_is_reported(tmp_path):
    code = (
        _ZIP_HEADER
        + "        if !strings.HasPrefix(p, filepath.Clean(dest)+string(os.PathSeparator)) {\n"
        "            out, _ := os.Create(p)\n"
        "            out.Close()\n"
        "            continue\n"
        "        }\n"
        "    }\n    return nil\n}\n"
    )
    assert len(_d215_lines(tmp_path, code)) == 1


def test_lexical_rel_check_does_not_prove_a_symlink_target(tmp_path):
    code = """package main

import (
    "archive/tar"
    "os"
    "path/filepath"
    "strings"
)

func untar(tr *tar.Reader, dest string) error {
    for {
        h, err := tr.Next()
        if err != nil {
            return err
        }
        target := filepath.Join(dest, h.Name)
        if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
            continue
        }
        link := filepath.Join(dest, h.Linkname)
        rel, err := filepath.Rel(dest, link)
        if err != nil || strings.HasPrefix(rel, "..") {
            continue
        }
        os.Symlink(link, target)
    }
}
"""
    assert len(_d215_lines(tmp_path, code)) == 1


_REQUEST_HEADER = """package main

import (
    "net/http"
    "os"
    "path/filepath"
    "strings"
)

const root = "/srv/files"

func serve(w http.ResponseWriter, r *http.Request) {
    p := filepath.Join(root, r.URL.Query().Get("f"))
"""

_REQUEST_FOOTER = """    data, _ := os.ReadFile(p)
    _ = data
}
"""


def test_request_path_prefix_check_with_separator_is_quiet(tmp_path):
    code = (
        _REQUEST_HEADER
        + "    if !strings.HasPrefix(p, filepath.Clean(root)+string(os.PathSeparator)) {\n"
        "        return\n    }\n" + _REQUEST_FOOTER
    )
    assert _d215_lines(tmp_path, code) == []


def test_request_path_prefix_check_via_named_root_is_quiet(tmp_path):
    code = (
        _REQUEST_HEADER
        + "    base := filepath.Clean(root) + string(filepath.Separator)\n"
        "    if !strings.HasPrefix(p, base) {\n        return\n    }\n" + _REQUEST_FOOTER
    )
    assert _d215_lines(tmp_path, code) == []


@pytest.mark.parametrize(
    "guard",
    [
        pytest.param("", id="unguarded"),
        pytest.param(
            "    if !strings.HasPrefix(p, filepath.Clean(root)) {\n        return\n    }\n",
            id="prefix-without-separator",
        ),
        pytest.param(
            '    q := filepath.Join(root, r.FormValue("g"))\n'
            "    if !strings.HasPrefix(q, filepath.Clean(root)+string(os.PathSeparator)) {\n"
            "        return\n    }\n",
            id="guard-on-other-variable",
        ),
    ],
)
def test_request_path_without_a_separator_bounded_check_is_reported(tmp_path, guard):
    code = _REQUEST_HEADER + guard + _REQUEST_FOOTER
    assert len(_d215_lines(tmp_path, code)) == 1
