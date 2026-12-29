"""Fit a scan to the memory it may use, and say so plainly when it cannot."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager

from skylos.scale import oom_watch

logger = logging.getLogger("Skylos")

OUT_OF_MEMORY_HINT = (
    "Give Skylos more memory, set SKYLOS_JOBS=1 to use one worker process, or "
    "leave vendored and generated folders out with --exclude <folder>."
)
OUT_OF_MEMORY_MESSAGE = (
    "\nSkylos ran out of memory and stopped before it finished, so there is no "
    f"result. {OUT_OF_MEMORY_HINT}"
)
_WORKER_BYTES = 256 * 1024 * 1024


def _integer(path: str) -> int | None:
    text = oom_watch.read_text(path).strip()
    return int(text) if text.isdigit() else None


def _cgroup_room(directory: str) -> int | None:
    for limit_name, usage_name, reclaimable_name in (
        ("memory.max", "memory.current", "inactive_file"),
        ("memory.limit_in_bytes", "memory.usage_in_bytes", "total_inactive_file"),
    ):
        limit = _integer(f"{directory}/{limit_name}")
        usage = _integer(f"{directory}/{usage_name}")
        if limit is None or usage is None:
            continue
        reclaimable = 0
        for line in oom_watch.read_text(f"{directory}/memory.stat").splitlines():
            name, _, value = line.partition(" ")
            if name == reclaimable_name:
                reclaimable = int(value)
        return max(0, limit - usage + reclaimable)
    return None


def available_memory() -> int | None:
    """Bytes this process may still use on Linux, container limits included."""
    room = []
    for line in oom_watch.read_text("/proc/meminfo").splitlines():
        name, _, value = line.partition(":")
        if name == "MemAvailable":
            room.append(int(value.split()[0]) * 1024)
    for directory in oom_watch.cgroup_directories():
        cgroup_room = _cgroup_room(directory)
        if cgroup_room is not None:
            room.append(cgroup_room)
    return min(room, default=None)


def workers_that_fit(workers: int) -> int:
    """Lower a default worker count that would not fit in the free memory."""
    available = available_memory()
    if available is None:
        return workers
    return max(1, min(workers, available // _WORKER_BYTES))


def return_freed_memory() -> None:
    """Give freed blocks back to the system; glibc keeps them for this process."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        ctypes.CDLL(None).malloc_trim(0)
    except (ImportError, OSError, AttributeError):
        logger.debug("This C library has no malloc_trim", exc_info=True)


def offer_worker_to_oom_killer() -> None:
    """Have Linux stop a worker, whose files are retried, before the scan itself."""
    try:
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("500")
    except OSError:
        logger.debug("Could not set the worker memory priority", exc_info=True)


@contextmanager
def explain_out_of_memory_kill() -> Iterator[None]:
    """Print the reason if Linux kills this process for using too much memory."""
    watcher = None
    if sys.platform.startswith("linux"):
        try:
            watcher = subprocess.Popen(
                [
                    sys.executable,
                    "-IS",
                    oom_watch.__file__,
                    str(os.getpid()),
                    OUT_OF_MEMORY_MESSAGE,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            logger.debug("Could not start the memory watcher", exc_info=True)
    try:
        yield
    finally:
        if watcher is not None:
            try:
                watcher.communicate(b".", timeout=2)
            except (OSError, subprocess.TimeoutExpired):
                watcher.kill()
                watcher.wait()
