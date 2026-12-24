"""Draw unnoticed lines for reading with the group hidden.

    python blind_sheet.py RUNS_DIR reviews.jsonl sheet.jsonl key.json --per-group 40

The sheet holds only code. The key says which group each item came from and stays closed until
every item has an answer. At most one line per pull request, and only from pull requests that count
in the main number.
"""

import argparse
import hashlib
import json
import random
from pathlib import Path

from analyze import counted
from publish_data import public

SEED = "agent-pr-study-2026-12-23|blind"

ap = argparse.ArgumentParser()
ap.add_argument("runs", type=Path)
ap.add_argument("reviews", type=Path)
ap.add_argument("sheet", type=Path)
ap.add_argument("key", type=Path)
ap.add_argument("--per-group", type=int, default=40)
a = ap.parse_args()
rng = random.Random(SEED)
reviews = {r["pr"]: r["review"] for r in map(json.loads, a.reviews.read_text().splitlines())}
pools = {}
for f in sorted(a.runs.glob("*.json")):
    row = json.loads(f.read_text())
    missed = [e for e in row["lines"]["tried"] if e["noticed"] is False] if counted([public(row, reviews)]) else []
    if missed:
        pools.setdefault(row["group"], []).append((row["pr"], rng.choice(missed)))
items, key = [], {}
for group, pool in sorted(pools.items()):
    for pr, e in rng.sample(pool, min(a.per_group, len(pool))):
        ident = hashlib.sha256(f"{SEED}|{pr}|{e['path']}|{e['line']}".encode()).hexdigest()[:10]
        items.append({"id": ident, "deleted": e["code"], "around": e["around"]})
        key[ident] = {"group": group, "pr": pr, "path": e["path"], "line": e["line"]}
rng.shuffle(items)
a.sheet.write_text("".join(json.dumps(x) + "\n" for x in items))
a.key.write_text(json.dumps(key, indent=1))
print(len(items), "lines from", {g: min(a.per_group, len(p)) for g, p in pools.items()})
