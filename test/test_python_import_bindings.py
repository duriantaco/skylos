"""Regression tests for Python conditional import aliases, TYPE_CHECKING
runtime-import shadowing, and imports exported via conditionally mutated __all__."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, body in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(
            target, textwrap.dedent(body).lstrip(), encoding="utf-8"
        )


def _scan(root: Path, *, conf: int = 60, grep_verify: bool = False) -> dict:
    result = json.loads(
        analyze(
            str(root.resolve()),
            conf=conf,
            trace_file=False,
            grep_verify=grep_verify,
            grep_cache=False,
        )
    )
    assert not result.get("analysis_errors"), result.get("analysis_errors")
    return result


def _unused_imports(result: dict, rel_suffix: str) -> set[tuple[str, int]]:
    return {
        (item["full_name"], int(item["line"]))
        for item in result.get("unused_imports") or []
        if str(item.get("file", "")).replace("\\", "/").endswith(rel_suffix)
    }


def test_try_import_fallback_to_handler_alias_is_credited_when_body_can_raise(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/v1.py": "SENTINEL_V1 = object()\n",
            "app/v2.py": "SENTINEL_V2 = object()\nDEAD_V2 = object()\n",
            "app/compat.py": """
                try:
                    from app.v1 import SENTINEL_V1
                    Sentinel = SENTINEL_V1
                except ImportError:
                    from app.v2 import SENTINEL_V2 as Sentinel
                    from app.v2 import DEAD_V2


                def is_missing(value):
                    return value is Sentinel


                EXPORT = is_missing
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/compat.py")
    assert all(name != "app.v2.SENTINEL_V2" for name, _ in unused)
    assert any(name == "app.v2.DEAD_V2" for name, _ in unused)


def test_sequential_fallback_before_conditional_import_alias_is_credited(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/math_ext.py": "def helper(x):\n    return x\ndef unused_helper(x):\n    return x\n",
            "app/compat.py": """
                HAS_EXT = True
                HAS_FEATURE = True


                def compute(value):
                    return ext.helper(value)


                ext = None
                if HAS_EXT:
                    if HAS_FEATURE:
                        from app import math_ext as ext
                        from app.math_ext import unused_helper


                EXPORT = compute
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/compat.py")
    assert all(name != "app.math_ext" for name, _ in unused)
    assert any(name == "app.math_ext.unused_helper" for name, _ in unused)


def test_conditional_import_overwritten_after_branch_stays_unused(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/math_ext.py": "def helper(x):\n    return x\n",
            "app/compat.py": """
                HAS_EXT = True
                ext = None
                if HAS_EXT:
                    from app import math_ext as ext
                ext = None


                def compute():
                    return ext


                EXPORT = compute
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/compat.py")
    assert any(name == "app.math_ext" for name, _ in unused)


def test_type_checking_import_does_not_shadow_runtime_import_reads(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/compat.py": "np = object()\n",
            "app/quantity.py": """
                from typing import TYPE_CHECKING
                from app.compat import np

                HAS_NUMPY = True
                if TYPE_CHECKING:
                    if HAS_NUMPY:
                        import math as np
                        import json as dead_tc

                fallback = np


                def use(x):
                    return getattr(np, "abs", abs)(x)


                EXPORT = (fallback, use)
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/quantity.py")
    assert all(name != "app.compat.np" for name, _ in unused)
    assert any(name == "json" for name, _ in unused)


def test_imports_in_conditionally_extended_dunder_all_stay_exported(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/reduction.py": """
                import sys
                from pickle import loads, dumps, HIGHEST_PROTOCOL

                __all__ = ["loads", "dumps"]

                if sys.platform == "win32":
                    from pickle import dump

                    __all__ += ["dump"]
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/reduction.py")
    assert all(name != "pickle.loads" for name, _ in unused)
    assert all(name != "pickle.dumps" for name, _ in unused)
    assert all(name != "pickle.dump" for name, _ in unused)
    assert any(name == "pickle.HIGHEST_PROTOCOL" for name, _ in unused)


def test_inactive_dunder_all_branches_do_not_export_imports(tmp_path):
    _write(
        tmp_path,
        {
            "pyproject.toml": "[project]\nname = 'app'\n",
            "app/__init__.py": "",
            "app/mod.py": """
                import sys
                from pickle import loads, dumps, dump, HIGHEST_PROTOCOL

                __all__ = ["loads"]
                if False:
                    __all__ = ["dumps"]
                if True:
                    __all__ += ["dump"]
                else:
                    __all__ += ["HIGHEST_PROTOCOL"]
                if sys.platform == "win32":
                    if False:
                        __all__.append("HIGHEST_PROTOCOL")
            """,
        },
    )

    unused = _unused_imports(_scan(tmp_path), "/app/mod.py")
    assert all(name != "pickle.loads" for name, _ in unused)
    assert all(name != "pickle.dump" for name, _ in unused)
    assert any(name == "pickle.dumps" for name, _ in unused)
    assert any(name == "pickle.HIGHEST_PROTOCOL" for name, _ in unused)
