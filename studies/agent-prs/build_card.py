"""Draw the picture people see when the page is shared. Needs Chrome.

    python build_card.py results.json examples.json ../../docs/delete-a-line/card.png
"""

import html
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from build_site import GROUPS, facts

CHROME = os.environ.get("CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
STYLE = """
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 630px; padding: 56px 64px; background: #fff; color: #191919; display: flex; flex-direction: column;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; }
h1 { font-size: 50px; line-height: 1.15; letter-spacing: -.02em; }
p { font-size: 25px; line-height: 1.35; color: #5c5c5c; margin-top: 16px; }
.rows { margin-top: auto; display: grid; grid-template-columns: 310px 1fr; row-gap: 22px; align-items: center; }
.name { font-size: 27px; font-weight: 600; }
.track { display: flex; align-items: center; gap: 16px; }
.bar { height: 42px; border-radius: 0 6px 6px 0; background: #257de0; }
.rest .bar { background: #9a9a94; }
b { font-size: 34px; } small { font-size: 21px; color: #5c5c5c; }
footer { margin-top: 34px; font-size: 21px; color: #5c5c5c; }
"""


def card(results, text):
    values = facts(results)
    top = max(results[g]["lines"]["unnoticed"]["share"] for g, _ in GROUPS)
    rows = []
    for g, name in GROUPS:
        width = round(results[g]["lines"]["unnoticed"]["share"] / top * 500)
        kind = "track" if g == "agent" else "track rest"
        rows.append(
            f'<div class="name">{html.escape(name)}</div><div class="{kind}"><div class="bar" style="width:{width}px"></div>'
            f"<b>{values[f'{g}_share']}</b><small>{values[f'{g}_low']} to {values[f'{g}_high']}</small></div>"
        )
    return (
        f'<!doctype html><meta charset="utf-8"><style>{STYLE}</style><h1>{text["HEADING"].format(**values)}</h1>'
        f'<p>{text["CARD"].format(**values)}</p><div class="rows">{"".join(rows)}</div>'
        f'<footer>{text["CARD_FOOT"].format(**values)}</footer>'
    )


def main():
    results, examples = (json.loads(Path(p).read_text()) for p in sys.argv[1:3])
    with tempfile.TemporaryDirectory() as folder:
        page = Path(folder) / "card.html"
        page.write_text(card(results, examples["text"]))
        subprocess.run(
            [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1200,630", f"--user-data-dir={folder}/profile",
             f"--screenshot={Path(sys.argv[3]).resolve()}", page.as_uri()],
            check=True, capture_output=True, timeout=60,
        )  # fmt: skip


if __name__ == "__main__":
    main()
