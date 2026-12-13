"""Temporary: shows why the fallback search is incomplete on Windows."""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
from skylos.core import grep_verify_common as g

print("rg", shutil.which("rg"), "grep", shutil.which("grep"), "backend", g._python_grep_secure_reads_available())
for folder in ("plain", "\u5c08\u6848"):
    root = Path(tempfile.mkdtemp()) / folder
    root.mkdir()
    (root / "app.py").write_text("def spare():\n    return 1\n", encoding="utf-8")
    for pattern in (r"\bspare\b", r"import.*\bspare\b", r"[^x]spare"):
        request = g.GrepRequest(pattern=pattern, project_root=str(root), use_regex=True, fixed_string=False, include_globs=("*.py",), max_results=5)
        try:
            command, used = g._direct_grep_command(request)
            result = g._run_bounded_subprocess(command, input_text="", timeout=20)
            print(ascii((folder, pattern, result.returncode, result.stdout[:200], result.stderr[:300])))
            print(ascii(command[:8]), ascii(command[-5:]))
            print(ascii(g._direct_grep_results(request, result, used_ripgrep=used, deadline=None)))
        except Exception as error:
            print(ascii((folder, pattern, type(error).__name__, str(error)[:300])))
