"""Text read, written or exchanged with a child process names its encoding.

Without one, Python uses the machine's code page, which is not UTF-8 on most
Windows setups: text is misread, or the call raises ``UnicodeDecodeError``.
Write ``encoding="locale"`` where the machine's own code page is meant.
"""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "skylos"
PROCESS_CALLS = {"run", "Popen", "check_output", "check_call", "call"}
PROCESS_MODULES = {"subprocess", "sp"}
BINARY_OPENERS = {"os", "tarfile", "zipfile", "webbrowser"}


def _literal(node):
    return node.value if isinstance(node, ast.Constant) else None


def _is_text_mode(call, position):
    mode = next((k.value for k in call.keywords if k.arg == "mode"), None)
    if mode is None and len(call.args) > position:
        mode = call.args[position]
    value = "r" if mode is None else _literal(mode)
    return isinstance(value, str) and set(value) <= set("rwxat+U")


def _process_text(call, owner):
    if owner not in PROCESS_MODULES:
        return False
    return any(
        keyword.arg in {"text", "universal_newlines"}
        and _literal(keyword.value) is not False
        for keyword in call.keywords
    )


def _leaves_encoding_to_the_machine(call):
    if any(keyword.arg in {"encoding", None} for keyword in call.keywords):
        return False
    function = call.func
    name = getattr(function, "attr", getattr(function, "id", None))
    owner = getattr(getattr(function, "value", None), "id", None)
    if name in PROCESS_CALLS:
        return _process_text(call, owner)
    if name == "read_text":
        return not call.args
    if name == "write_text":
        return len(call.args) < 2
    if name == "FileHandler":
        return len(call.args) < 3
    if name == "fdopen":
        return _is_text_mode(call, 1)
    if name == "open" and isinstance(function, ast.Name):
        return _is_text_mode(call, 1) and len(call.args) < 4
    if name == "open" and owner not in BINARY_OPENERS:
        return _is_text_mode(call, 0) and len(call.args) < 3
    return False


def _unstated(source):
    return [
        node.lineno
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Call) and _leaves_encoding_to_the_machine(node)
    ]


def test_every_text_call_names_its_encoding():
    found = [
        f"{path.relative_to(PACKAGE.parent).as_posix()}:{line}"
        for path in sorted(PACKAGE.rglob("*.py"))
        for line in _unstated(path.read_text(encoding="utf-8"))
    ]
    assert found == []


@pytest.mark.parametrize(
    "source",
    [
        "open(path)",
        "open(path, 'w')",
        "path.open('a')",
        "path.read_text(errors='replace')",
        "path.write_text(text)",
        "os.fdopen(fd, 'w')",
        "logging.FileHandler(path)",
        "subprocess.run(cmd, text=True)",
        "subprocess.Popen(cmd, universal_newlines=True)",
    ],
)
def test_a_missing_encoding_is_found(source):
    assert _unstated(source) == [1]


@pytest.mark.parametrize(
    "source",
    [
        "open(path, encoding='utf-8')",
        "open(path, 'rb')",
        "path.open('wb')",
        "opener.open(request, timeout=5)",
        "path.read_text('utf-8')",
        "path.read_bytes()",
        "subprocess.run(cmd, text=True, encoding='locale')",
        "subprocess.run(cmd, capture_output=True)",
    ],
)
def test_a_stated_encoding_or_bytes_is_fine(source):
    assert _unstated(source) == []
