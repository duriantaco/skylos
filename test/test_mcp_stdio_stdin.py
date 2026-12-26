"""Children of the stdio MCP server must not inherit the client's stdin pipe.

On Windows, synchronous pipe I/O is serialized (CPython gh-78961): while the
stdio transport has a read pending on the client's stdin pipe, a child that
inherits the pipe blocks in its own startup the moment it looks at stdin --
Python's stdio setup and Git for Windows both do. Tool calls that start
children (``change_map``, the graph tools and their process-pool workers)
then never return. The MCP SDK diverts fd 0 inside ``stdio_server()`` from
2.0 on; skylos ships on the 1.x line, so the server does the same in
``main()``.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading

import pytest


def _first_line(proc: subprocess.Popen, timeout: float) -> str | None:
    box: queue.Queue[bytes] = queue.Queue()

    def read() -> None:
        box.put(proc.stdout.readline())

    threading.Thread(target=read, daemon=True).start()
    try:
        return box.get(timeout=timeout).decode("utf-8", "replace").strip()
    except queue.Empty:
        return None


def _git(root, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=Skylos Test", "-c", "user.email=test@example.invalid", *args],
        cwd=root,
        capture_output=True,
        check=True,
    )


_CHILD_PROBE = """
import subprocess
import sys
import threading
import time

from skylos_mcp.server import _detach_stdin_from_children

_detach_stdin_from_children()
threading.Thread(target=lambda: sys.stdin.buffer.readline(), daemon=True).start()
time.sleep(0.2)
done = subprocess.run(
    [sys.executable, "-c", "print('child started')"],
    capture_output=True,
    text=True,
    timeout=30,
)
print(done.stdout.strip(), flush=True)
"""


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows serializes synchronous pipe reads")
def test_children_start_after_the_stdio_server_takes_stdin_over():
    pytest.importorskip("mcp.server.fastmcp")
    proc = subprocess.Popen(
        [sys.executable, "-c", _CHILD_PROBE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        line = _first_line(proc, timeout=70)
    finally:
        proc.kill()
    assert line == "child started"


_CLIENT_PROBE = """
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    repo = sys.argv[1]
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "skylos_mcp.server"],
        cwd=repo,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool("graph_find", {"query": "handler", "path": repo})
            print(result.content[0].text.replace("\\n", " "), flush=True)


anyio.run(main)
"""


def test_stdio_server_answers_while_the_client_keeps_stdin_open(tmp_path):
    pytest.importorskip("mcp.server.fastmcp")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "auth.py").write_text("def require_auth(user):\n    return user\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from auth import require_auth\n\ndef handler(user):\n    return require_auth(user)\n",
        encoding="utf-8",
    )
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    proc = subprocess.Popen(
        [sys.executable, "-c", _CLIENT_PROBE, str(repo)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ, SKYLOS_MCP_RESULTS_DIR=str(tmp_path / "results")),
    )
    errors: list[bytes] = []
    threading.Thread(target=lambda: errors.append(proc.stderr.read()), daemon=True).start()
    try:
        line = _first_line(proc, timeout=120)
    finally:
        proc.kill()
    assert line, "the stdio server never answered graph_find: " + b"".join(errors).decode("utf-8", "replace")[-2000:]
    assert [item["id"] for item in json.loads(line)["results"]] == ["app.handler"]
