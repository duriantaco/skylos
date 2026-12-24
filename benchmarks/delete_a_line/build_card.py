"""Draw one round as a picture: what people see when the page is shared. Needs Chrome.

    python build_card.py rounds.json 4 ../../docs/delete-a-line/card.png
"""

import html
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
STYLE = """
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 630px; padding: 40px 56px; background: #fff; color: #191919;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
h1 { font-size: 37px; line-height: 1.18; letter-spacing: -.02em; }
p { font-size: 24px; line-height: 1.35; color: #5c5c5c; margin: 10px 0 18px; }
.code { background: #f6f6f4; border-radius: 12px; padding: 12px 0; font: 21px/1.42 ui-monospace, Menlo, Consolas, monospace; }
.code div { white-space: pre; padding: 0 20px; color: #5c5c5c; display: flex; }
.code .pick { color: #191919; background: #fff; border-left: 6px solid #257de0; padding: 5px 20px 5px 14px; margin: 3px 0; }
p b { font-family: ui-monospace, Menlo, monospace; font-size: 22px; color: #191919; }
.code b { margin-left: auto; font: 700 21px/1.42 ui-sans-serif, system-ui, sans-serif; color: #257de0; }
"""


def card(r):
    rows, letter = [], iter("ABCDEFG")
    for line in r["code"].splitlines():
        pick = line[0] in "*!"
        mark = f"<b>{next(letter)}</b>" if pick else ""
        rows.append(f'<div class="{"pick" if pick else ""}">{html.escape(line[2:]) or "&nbsp;"}{mark}</div>')
    return (
        f'<!doctype html><meta charset="utf-8"><style>{STYLE}</style>'
        "<h1>One of these lines can go and the tests still pass. Which one?</h1>"
        f'<p>A real bug fix that got merged. {html.escape(r["what"])} To make a line go, put <b>pass</b> there.</p><div class="code">{"".join(rows)}</div>'
    )


def main():
    r = json.loads(Path(sys.argv[1]).read_text())[int(sys.argv[2]) - 1]
    with tempfile.TemporaryDirectory() as folder:
        page = Path(folder) / "card.html"
        page.write_text(card(r))
        subprocess.run(
            [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1200,630", f"--user-data-dir={folder}/profile",
             f"--screenshot={Path(sys.argv[3]).resolve()}", page.as_uri()],
            check=True, capture_output=True, timeout=60,
        )  # fmt: skip


if __name__ == "__main__":
    main()
