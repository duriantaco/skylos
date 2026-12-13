"""Library calls that always raise or end the process.

``if x not in ALLOWED: abort(400)`` protects the code below it exactly as
``raise`` does, so every check of control flow uses this one list.
"""

from __future__ import annotations

NEVER_RETURNING_CALLS = frozenset(
    {
        "bottle.abort",
        "flask.abort",
        "flask_restful.abort",
        "flask_restx.abort",
        "os._exit",
        "os.abort",
        "sys.exit",
        "werkzeug.abort",
        "werkzeug.exceptions.abort",
    }
)
NEVER_RETURNING_BUILTINS = frozenset({"exit", "quit"})
