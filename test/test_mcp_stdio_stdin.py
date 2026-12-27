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
from pathlib import Path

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
import _winapi
import msvcrt
import os
import subprocess
import sys
import threading
import time

from skylos_mcp.server import _detach_stdin_from_children

_detach_stdin_from_children()
assert sys.stdin.fileno() > 2
assert not os.get_inheritable(sys.stdin.fileno())
assert _winapi.GetStdHandle(_winapi.STD_INPUT_HANDLE) == msvcrt.get_osfhandle(0)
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
        proc.wait()
    assert line == "child started", proc.stderr.read().decode("utf-8", "replace")


# A broken pool can fall back to serial extraction. Record completed batches
# in the spawned interpreters so a serial result cannot make this check pass.
_POOL_SERVER = r"""
import multiprocessing
import os
import sys
from pathlib import Path

if __name__ == "__main__":
    multiprocessing.set_start_method("spawn")
    from skylos_mcp.server import main
    main()
elif __name__ == "__mp_main__":
    from skylos.graph.extract import extract_many

    def observe(frame, event, result):
        if event == "return" and frame.f_code is extract_many.__code__ and result:
            with Path(__file__).with_suffix(f".{os.getpid()}.paths").open("a", encoding="utf-8") as log:
                for record in result:
                    print(record["path"], file=log)

    sys.setprofile(observe)
"""


_CLIENT_PROBE = """
import sys

import anyio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    repo, source, *args = sys.argv[1:]
    params = StdioServerParameters(
        command=sys.executable,
        args=args,
        env={"PYTHONPATH": source},
        cwd=repo,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool("graph_find", {"query": "handler", "path": repo})
            await session.send_ping()
    print(result.content[0].text.replace("\\n", " "), flush=True)


anyio.run(main)
"""


@pytest.mark.parametrize("pool", [False, True], ids=["small", "spawn-pool"])
def test_stdio_server_answers_while_the_client_keeps_stdin_open(tmp_path, pool):
    pytest.importorskip("mcp.server.fastmcp")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "auth.py").write_text("def require_auth(user):\n    return user\n", encoding="utf-8")
    (repo / "app.py").write_text(
        "from auth import require_auth\n\ndef handler(user):\n    return require_auth(user)\n",
        encoding="utf-8",
    )
    args = ["-m", "skylos_mcp.server"]
    if pool:
        from skylos.graph.build import PARALLEL_THRESHOLD

        for i in range(PARALLEL_THRESHOLD):
            (repo / f"module_{i}.py").touch()
        runner = tmp_path / "server.py"
        runner.write_text(_POOL_SERVER, encoding="utf-8")
        args = [str(runner)]
    paths = sorted(file.name for file in repo.glob("*.py"))
    _git(repo, "init", "-q")
    _git(repo, "add", "--", *paths)
    _git(repo, "commit", "-q", "-m", "base")
    proc = subprocess.Popen(
        [sys.executable, "-c", _CLIENT_PROBE, str(repo), str(Path(__file__).resolve().parents[1]), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(os.environ, SKYLOS_MCP_RESULTS_DIR=str(tmp_path / "results")),
    )
    errors: list[bytes] = []
    threading.Thread(target=lambda: errors.append(proc.stderr.read()), daemon=True).start()
    try:
        line = _first_line(proc, timeout=120)
        if line:
            proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    assert line, "the stdio server never answered graph_find: " + b"".join(errors).decode("utf-8", "replace")[-2000:]
    assert [item["id"] for item in json.loads(line)["results"]] == ["app.handler"]
    if pool:
        completed = []
        for log in tmp_path.glob("server.*.paths"):
            completed.extend(log.read_text(encoding="utf-8").splitlines())
        assert sorted(completed) == paths
