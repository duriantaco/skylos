"""Run the demo commands for real and write an asciicast v2 file.

    python record.py REPO demo.cast

Output is what the commands printed, in the order they printed it. Only waiting is shortened:
no pause is longer than MAX_WAIT seconds. Typing is drawn at a fixed speed.
"""

import json
import os
import pty
import select
import subprocess
import sys
import time

COMMANDS = [
    ("pytest -q", 1.0),
    ("skylos . -a --diff main --format concise | grep SKY", 2.8),
    ("skylos done --base main", 4.6),
]
WIDTH, HEIGHT, MAX_WAIT = 116, 19, 0.9
PROMPT = "\x1b[1;32m$\x1b[0m "


def run(command, cwd):
    """Yield (seconds since the last output, text) from a real terminal session."""
    master, slave = pty.openpty()
    env = {**os.environ, "COLUMNS": str(WIDTH), "LINES": str(HEIGHT), "TERM": "xterm-256color"}
    child = subprocess.Popen(command, shell=True, cwd=cwd, stdout=slave, stderr=slave, stdin=slave, env=env)
    os.close(slave)
    last = time.time()
    while True:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                data = os.read(master, 65536)
            except OSError:
                break
            if not data:
                break
            yield time.time() - last, data.decode(errors="replace")
            last = time.time()
        elif child.poll() is not None:
            break
    child.wait()


def main():
    repo, target = sys.argv[1:3]
    now, events = 0.4, [(0.0, PROMPT)]
    for i, (command, pause) in enumerate(COMMANDS):
        for letter in command:
            now += 0.022
            events.append((now, letter))
        now += 0.25
        events.append((now, "\r\n"))
        for wait, text in run(command, repo):
            now += min(wait, MAX_WAIT)
            events.append((now, text))
        now += pause
        events.append((now, "" if i == len(COMMANDS) - 1 else "\r\n" + PROMPT))
    with open(target, "w") as f:
        f.write(json.dumps({"version": 2, "width": WIDTH, "height": HEIGHT}) + "\n")
        for at, text in events:
            f.write(json.dumps([round(at, 3), "o", text]) + "\n")
    print(f"{now:.1f} seconds")


if __name__ == "__main__":
    main()
