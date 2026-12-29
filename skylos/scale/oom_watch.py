"""Explain a scan that the system killed for using too much memory.

A killed process cannot print, so a shell shows only "Killed". Linux counts
these kills, so this small process waits beside a scan and prints the reason
when the scan dies as that count goes up. It runs as a script and must keep to
the standard library.
"""

import os
import select
import sys

CGROUP_ROOT = "/sys/fs/cgroup"
_POLL_SECONDS = 0.5
_MAX_STATUS_CHARS = 1 << 20


def read_text(path):
    try:
        with open(path, encoding="ascii", errors="replace") as handle:
            return handle.read(_MAX_STATUS_CHARS)
    except OSError:
        return ""


def cgroup_directories():
    """This process's memory cgroup, then every parent that can also limit it."""
    for line in read_text("/proc/self/cgroup").splitlines():
        _, controllers, path = line.split(":", 2)
        if controllers == "":
            top = CGROUP_ROOT
        elif "memory" in controllers.split(","):
            top = CGROUP_ROOT + "/memory"
        else:
            continue
        directory = os.path.normpath(top + "/" + path)
        while directory.startswith(top + "/"):
            yield directory
            directory = os.path.dirname(directory)
        yield top


def _counter(text, name):
    for line in text.splitlines():
        key, _, value = line.partition(" ")
        if key == name and value.strip().isdigit():
            return int(value)
    return None


def out_of_memory_kills():
    """Processes killed for lack of memory where this process runs."""
    for directory in cgroup_directories():
        for name in ("memory.events", "memory.oom_control"):
            count = _counter(read_text(f"{directory}/{name}"), "oom_kill")
            if count is not None:
                return count
    return _counter(read_text("/proc/vmstat"), "oom_kill") or 0


def watch(scan_pid, message):
    kills = out_of_memory_kills()
    while os.getppid() == scan_pid:
        if select.select([sys.stdin], [], [], _POLL_SECONDS)[0]:
            if os.read(sys.stdin.fileno(), 1):
                return
            break
        kills = out_of_memory_kills()
    if out_of_memory_kills() > kills:
        print(message, file=sys.stderr, flush=True)


if __name__ == "__main__":
    watch(int(sys.argv[1]), sys.argv[2])
