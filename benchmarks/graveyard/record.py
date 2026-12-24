"""Record a real run of the graveyard script as an asciicast.

    python record.py REPO demo.cast [ADDRESS]

ADDRESS is where the script is fetched from when it is not the public one, for example a local
web server with the same file. The command is drawn with the public address either way.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "delete_a_line" / "demo"))
import record

PUBLIC = "https://duriantaco.github.io/skylos/graveyard/graveyard.py"
record.COMMANDS = [(f"uv run --no-config {PUBLIC}", 6.5)]
record.WIDTH, record.HEIGHT, record.MAX_WAIT = 104, 28, 0.7
if len(sys.argv) > 3:
    run = record.run
    record.run = lambda command, cwd: run(command.replace(PUBLIC, sys.argv[3]), cwd)
record.main()
