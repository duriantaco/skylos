"""Regression tests for function-local external attribute overrides,
cross-language analysis error isolation (DC13), and Sphinx linkcode hooks."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from skylos.analysis.errors import python_blocking_analysis_errors
from skylos.analyzer import _NON_PYTHON_SOURCE_SUFFIXES, analyze
from skylos.core.safe_cache_io import write_text_no_symlink

_NON_PY_SUFFIXES = _NON_PYTHON_SOURCE_SUFFIXES


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, body in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(
            target, textwrap.dedent(body).lstrip(), encoding="utf-8"
        )


def _scan(root: Path, *, conf: int = 60, grep_verify: bool = True) -> dict:
    return json.loads(
        analyze(
            str(root.resolve()),
            conf=conf,
            trace_file=False,
            grep_verify=grep_verify,
            grep_cache=False,
        )
    )


def _names(result: dict, key: str) -> set[str]:
    return {item.get("full_name") or item["name"] for item in result.get(key) or []}


def _simple_names(result: dict, key: str) -> set[str]:
    return {item.get("simple_name") or item["name"] for item in result.get(key) or []}


def test_local_stdlib_subclass_attribute_overrides_keep_only_inherited_members(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/fetch.py": """
                from urllib.request import build_opener


                def _redirect_handler():
                    from urllib.request import HTTPRedirectHandler

                    class _ScriptRedirectHandler(HTTPRedirectHandler):
                        def http_error_302(self, req, fp, code, msg, headers):
                            return super().http_error_302(req, fp, code, msg, headers)

                        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302
                        unused_limit = 5

                    return _ScriptRedirectHandler()


                def fetch(url):
                    return build_opener(_redirect_handler()).open(url)


                FETCH = fetch
            """,
        },
    )

    result = _scan(tmp_path)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_vars = _simple_names(result, "unused_variables")
    for code_attr in (
        "http_error_301",
        "http_error_303",
        "http_error_307",
        "http_error_308",
    ):
        assert code_attr not in unused_vars
    assert "unused_limit" in unused_vars


def test_local_external_package_subclass_attribute_override_inside_method(
    tmp_path, monkeypatch
):
    site_packages = tmp_path / "site-packages"
    _write(
        site_packages,
        {
            "extui/__init__.py": "",
            "extui/highlight.py": """
                class RegexHighlighter:
                    highlights = []

                    def highlight(self, text):
                        return (text, self.highlights)
            """,
        },
    )
    monkeypatch.syspath_prepend(str(site_packages))

    project = tmp_path / "proj"
    _write(
        project,
        {
            "pyproject.toml": "[project]\nname = 'proj'\n",
            "proj/__init__.py": "",
            "proj/cli.py": """
                class Formatter:
                    def format_help(self, text):
                        from extui.highlight import RegexHighlighter

                        class OptionHighlighter(RegexHighlighter):
                            highlights: list[str] = [r"--[a-z]+"]
                            unused_pattern = r"dead"

                        return OptionHighlighter().highlight(text)


                FORMATTER = Formatter()
            """,
        },
    )

    result = _scan(project)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_vars = _simple_names(result, "unused_variables")
    assert "highlights" not in unused_vars
    assert "unused_pattern" in unused_vars


def test_local_plain_class_and_global_writes_stay_reported(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/local.py": """
                def make_plain():
                    class LocalHandler:
                        http_error_301 = None
                        highlights = []

                    return LocalHandler()


                def make_global_write():
                    from urllib.request import HTTPRedirectHandler

                    class BadOverride(HTTPRedirectHandler):
                        global http_error_301
                        http_error_301 = None

                    return BadOverride()


                EXPORTS = (make_plain, make_global_write)
            """,
        },
    )

    result = _scan(tmp_path)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_vars = _names(result, "unused_variables")
    assert "app.local.LocalHandler.make_plain.http_error_301" in unused_vars
    assert "app.local.LocalHandler.make_plain.highlights" in unused_vars
    assert "app.local.http_error_301" in unused_vars


def test_non_python_parse_error_does_not_disable_python_reachability(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'polyglot'\n",
            "polyglot/__init__.py": "",
            "polyglot/core.py": """
                def _cycle_a():
                    return _cycle_b()


                def _cycle_b():
                    return _cycle_a()


                class Worker:
                    def __init__(self):
                        self._never_read = 1

                    def run(self):
                        return 2


                def main():
                    return Worker().run()


                if __name__ == "__main__":
                    main()
            """,
            "web/broken.ts": "export function broken( { return 1;\n",
        },
    )

    result = _scan(tmp_path)
    errors = result.get("analysis_errors") or []
    assert any(str(err.get("file", "")).endswith("broken.ts") for err in errors)

    unused_fns = _names(result, "unused_functions")
    assert "polyglot.core._cycle_a" in unused_fns
    assert "polyglot.core._cycle_b" in unused_fns
    assert "polyglot.core.main" not in unused_fns

    unused_vars = _simple_names(result, "unused_variables")
    assert "_never_read" in unused_vars


def test_python_syntax_error_still_keeps_python_reachability_conservative(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'brokenpy'\n",
            "brokenpy/__init__.py": "",
            "brokenpy/core.py": """
                def _cycle_a():
                    return _cycle_b()


                def _cycle_b():
                    return _cycle_a()


                def main():
                    return 1


                if __name__ == "__main__":
                    main()
            """,
            "brokenpy/bad.py": "def broken(:\n    pass\n",
        },
    )

    result = _scan(tmp_path)
    errors = result.get("analysis_errors") or []
    assert any(str(err.get("file", "")).endswith("bad.py") for err in errors)

    unused_fns = _names(result, "unused_functions")
    assert "brokenpy.core._cycle_a" not in unused_fns
    assert "brokenpy.core._cycle_b" not in unused_fns


@pytest.mark.parametrize(
    ("error", "blocks"),
    [
        ({"kind": "syntax_error", "file": "web/bad.ts"}, False),
        ({"kind": "syntax_error", "file": "src/Bad.java"}, False),
        ({"kind": "parser_unavailable", "file": "app/main.rb"}, False),
        ({"kind": "worker_crash", "file": "native/mod.rs"}, False),
        ({"kind": "source_read_error", "file": "src/Bad.java"}, False),
        ({"kind": "language_engine_unavailable", "language": "go", "file": "a.go"}, False),
        ({"kind": "language_engine_unavailable", "language": "dart", "file": "a.dart"}, False),
        ({"kind": "syntax_error", "file": "pkg/bad.py"}, True),
        ({"kind": "syntax_error", "file": "pkg/bad.pyi"}, True),
        ({"kind": "source_read_error", "file": "web/bad.ts"}, True),
        ({"kind": "source_read_error", "file": "config.json"}, True),
        ({"kind": "config_scan_error", "file": "pyproject.toml"}, True),
        ({"kind": "language_engine_unavailable", "language": "python"}, True),
        ({"kind": "language_engine_unavailable"}, True),
        ({"kind": "syntax_error"}, True),
        ("raw-error", True),
    ],
)
def test_python_blocking_analysis_errors_fail_closed(error, blocks):
    blocking = python_blocking_analysis_errors(
        [error], non_python_source_suffixes=_NON_PY_SUFFIXES
    )
    assert bool(blocking) is blocks


def test_sphinx_linkcode_resolve_kept_only_when_extension_enabled(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'docpkg'\n",
            "docs/conf.py": """
                project = "docpkg"
                extensions: list[str] = ["sphinx.ext.autodoc"]
                extensions.append("sphinx.ext.linkcode")


                def _format_url(domain, info):
                    return f"https://example.invalid/{domain}/{info['module']}"


                def linkcode_resolve(domain, info):
                    return _format_url(domain, info)


                def unused_conf_helper():
                    return 42
            """,
        },
    )

    result = _scan(tmp_path)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_fns = _simple_names(result, "unused_functions")
    assert "linkcode_resolve" not in unused_fns
    assert "_format_url" not in unused_fns
    assert "unused_conf_helper" in unused_fns


@pytest.mark.parametrize(
    ("relative_path", "source"),
    [
        (
            "docs/conf.py",
            """
            html_theme = "furo"
            extensions = ["sphinx.ext.autodoc"]

            def linkcode_resolve(domain, info):
                return (domain, info)
            """,
        ),
        (
            "docs/conf.py",
            """
            html_theme = "furo"
            extensions = ["sphinx.ext.linkcode"]

            def linkcode_resolve(domain):
                return domain
            """,
        ),
        (
            "docs/conf.py",
            """
            html_theme = "furo"
            extensions = ["sphinx.ext.linkcode"]
            extensions.clear()

            def linkcode_resolve(domain, info):
                return (domain, info)
            """,
        ),
        (
            "docs/conf.py",
            """
            html_theme = "furo"
            extensions = ["sphinx.ext.autodoc"]

            def _never_called():
                extensions.append("sphinx.ext.linkcode")

            def linkcode_resolve(domain, info):
                return (domain, info)
            """,
        ),
        (
            "pkg/not_conf.py",
            """
            html_theme = "furo"
            extensions = ["sphinx.ext.linkcode"]

            def linkcode_resolve(domain, info):
                return (domain, info)
            """,
        ),
    ],
)
def test_sphinx_linkcode_negative_controls_stay_reported(
    tmp_path, relative_path, source
):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'docpkg'\n",
            relative_path: source,
        },
    )

    result = _scan(tmp_path)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_fns = _simple_names(result, "unused_functions")
    assert "linkcode_resolve" in unused_fns


def test_sphinx_package_extension_resolves_from_project_src_root(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'theme'\n",
            "docs/conf.py": """
                html_theme = "alabaster"
                extensions = ["sphinx.ext.autodoc", "theme.sphinxext"]
            """,
            "src/theme/__init__.py": "",
            "src/theme/sphinxext.py": """
                class _DemoDirective:
                    pass


                def setup(app):
                    app.add_directive("demo", _DemoDirective)


                def dead_extension_helper():
                    return 1
            """,
            "src/theme/unlisted_ext.py": """
                def setup(app):
                    return app
            """,
        },
    )

    result = _scan(tmp_path)
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    unused_fns = _names(result, "unused_functions")
    unused_cls = _names(result, "unused_classes")
    assert "theme.sphinxext.setup" not in unused_fns
    assert "theme.sphinxext._DemoDirective" not in unused_cls
    assert "theme.sphinxext.dead_extension_helper" in unused_fns
    assert "theme.unlisted_ext.setup" in unused_fns
