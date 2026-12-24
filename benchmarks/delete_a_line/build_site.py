"""Build the one-page site from results.json, examples.json and rounds.json. No number is typed by hand.

    python build_site.py results.json examples.json rounds.json ../../docs/delete-a-line/index.html [--draft]

A round is a real pull request with names changed. In its code, each line starts with one of:
"  " was there before, "+ " is new, "* " is new and a test failed without it, "! " is new and no test noticed.
"""

import html
import json
import shutil
import sys
from pathlib import Path

GROUPS = [
    ("agent", "AI agents, 2026"),
    ("human2026", "People, 2026"),
    ("human2022", "People, 2022"),
]


def pct(x):
    return f"{x * 100:.0f}%"


def bars(results):
    top = max(results[g]["lines"]["unnoticed"]["ci95"][1] for g, _ in GROUPS)
    limit = min(1.0, (int(top * 10) + 1) / 10)
    left, width, row = 0, 640, 78
    scale = width / limit
    out = [f'<svg viewBox="0 0 {width + 90} {row * len(GROUPS) + 34}" role="img" aria-labelledby="chart-title">']
    ticks = [i / 10 for i in range(0, int(limit * 10) + 1, 1 if limit <= 0.5 else 2)]
    for t in ticks:
        x = left + t * scale
        out.append(f'<line class="grid" x1="{x:.1f}" x2="{x:.1f}" y1="8" y2="{row * len(GROUPS) + 8}"/>')
        out.append(f'<text class="tick" x="{x:.1f}" y="{row * len(GROUPS) + 28}" text-anchor="{"start" if t == 0 else "middle"}">{pct(t)}</text>')
    for i, (g, name) in enumerate(GROUPS):
        x = results[g]["lines"]
        total, never = x["unnoticed"]["share"], x["never_ran"]["share"]
        low, high = x["unnoticed"]["ci95"]
        y = i * row + 40
        a, b = never * scale, (total - never) * scale
        tip = (f"{name}: {pct(total)} of deleted lines not noticed, 95% interval {pct(low)} to {pct(high)}. "
               f"{pct(never)} never ran in the tests. {x['pull_requests']} pull requests, {x['lines']} lines.")  # fmt: skip
        out.append(f'<g class="bar" tabindex="0" data-tip="{html.escape(tip)}">')
        out.append(f'<rect class="hit" x="0" y="{y - 32}" width="{width + 90}" height="{row - 6}"/>')
        out.append(f'<text class="name" x="0" y="{y - 10}">{name}</text>')
        out.append(f'<rect class="s1" x="0" y="{y}" width="{max(a - 1, 0):.1f}" height="20"/>')
        out.append(f'<path class="s2" d="M{a + 1:.1f},{y} h{max(b - 5, 0):.1f} a4,4 0 0 1 4,4 v12 a4,4 0 0 1 -4,4 h-{max(b - 5, 0):.1f} z"/>')
        out.append(f'<line class="ci" x1="{low * scale:.1f}" x2="{high * scale:.1f}" y1="{y + 10}" y2="{y + 10}"/>')
        for end in (low, high):
            out.append(f'<line class="ci" x1="{end * scale:.1f}" x2="{end * scale:.1f}" y1="{y + 5}" y2="{y + 15}"/>')
        out.append(f'<text class="value" x="{high * scale + 10:.1f}" y="{y + 15}">{pct(total)}</text></g>')
    return "\n".join([*out, "</svg>"])


def table(results):
    rows = []
    for g, name in GROUPS:
        r, x = results[g], results[g]["lines"]
        low, high = x["unnoticed"]["ci95"]
        rows.append(
            f"<tr><th>{name}</th><td>{x['pull_requests']}</td><td>{x['lines']}</td><td>{pct(x['unnoticed']['share'])} "
            f"({pct(low)} to {pct(high)})</td><td>{pct(x['never_ran']['share'])}</td><td>{r['caught']} of {r['judged']}</td></tr>"
        )
    return "\n".join(rows)


def gap(d):
    return f"{points(d['difference'])} ({points(d['ci95'][0])} to {points(d['ci95'][1])})"


def others(results):
    """Every other comparison the plan promised, then each agent on its own."""
    same = results["same_repositories"]
    main = {g: results[g]["lines"]["unnoticed"] for g, _ in GROUPS} | {f"minus_{g}": d for g, d in results["agent_minus"].items()}
    cuts = {"The number in the chart": main, f"Only the {same['repositories']} projects that have both 2026 groups": same | {"minus_human2026": same["agent_minus_human2026"]}}
    rows = []
    for name, cut in (cuts | results["other_comparisons"]).items():
        cells = [f"{pct(cut[g]['share'])} of {cut[g]['pull_requests']}" if g in cut else "" for g, _ in GROUPS]
        cells += [gap(cut[f"minus_{g}"]) if f"minus_{g}" in cut else "" for g, _ in GROUPS[1:]]
        rows.append(f"<tr><th>{name}</th>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
    return "\n".join(rows)


def each_agent(results):
    rows = []
    for name, r in sorted(results["each_agent"].items(), key=lambda kv: -kv[1]["lines"]["pull_requests"]):
        x = r["lines"]
        rows.append(f"<tr><th>{name.capitalize()}</th><td>{x['pull_requests']}</td><td>{x['lines_unnoticed']} of {x['lines']}</td><td>{pct(x['unnoticed']['share'])}</td></tr>")
    return "\n".join(rows)


def example(e):
    lines = []
    for text in e["code"].splitlines():
        gone = text.startswith("- ")
        body = html.escape(text[2:] if text[:2] in ("- ", "+ ", "  ") else text)
        if gone:
            code = body.lstrip()
            body = f"{body[: len(body) - len(code)]}<del>{code}</del>"
        lines.append(f'<span class="{"gone" if gone else ""}">{body or " "}</span>')
    return f'<figure><pre>{"".join(lines)}</pre><figcaption>{html.escape(e["caption"])}</figcaption></figure>'


KINDS = {" ": "same", "+": "new", "*": "caught", "!": "free"}


def rounds(raw, draft):
    out = []
    for r in raw:
        code = [{"kind": KINDS[x[0]], "text": x[2:]} for x in r["code"].splitlines()]
        kinds = [x["kind"] for x in code]
        if kinds.count("free") != 1 or kinds.count("caught") < 2 or r["by"] not in ("agent", "human2022"):
            sys.exit(f"a round needs one free line, two caught ones and a known author: {r['what']}")
        if r.get("placeholder") and not draft:
            sys.exit(f"not a real pull request: {r['what']}")
        out.append({"what": r["what"], "why": r["why"], "by": r["by"], "code": code})
    return json.dumps(out).replace("<", "\\u003c")


def main():
    draft = "--draft" in sys.argv
    results, examples, raw = (json.loads(Path(p).read_text()) for p in sys.argv[1:4])
    page = (Path(__file__).parent / "site_template.html").read_text()
    values = {"CHART": bars(results), "TABLE": table(results), "OTHERS": others(results), "EACH_AGENT": each_agent(results), "EXAMPLES": "\n".join(map(example, examples["examples"]))}
    examples["text"]["METHOD"] = (Path(__file__).parent / "method.html").read_text()
    values |= {k: v.format(**facts(results)) for k, v in examples["text"].items()}
    values = {"GAME": (Path(__file__).parent / "game.html").read_text(), **values, "ROUNDS": rounds(raw, draft)}
    for k, v in values.items():
        page = page.replace("{{" + k + "}}", v)
    left = [w for w in page.split("{{")[1:]]
    if left:
        sys.exit("unfilled: " + ", ".join(w.split("}}")[0] for w in left))
    target = Path(sys.argv[4])
    target.write_text(page)
    shutil.copy(Path(__file__).parent / "delete_a_line.py", target.parent)


def facts(results):
    """Every number the words on the page may use."""
    out = {}
    for g, _ in GROUPS:
        r, x = results[g], results[g]["lines"]
        out |= {
            f"{g}_share": pct(x["unnoticed"]["share"]), f"{g}_low": pct(x["unnoticed"]["ci95"][0]),
            f"{g}_high": pct(x["unnoticed"]["ci95"][1]), f"{g}_never": pct(x["never_ran"]["share"]),
            f"{g}_prs": x["pull_requests"], f"{g}_repos": x["repositories"], f"{g}_lines": f"{x['lines']:,}",
            f"{g}_unnoticed_lines": x["lines_unnoticed"], f"{g}_never_lines": x["lines_never_ran"],
            f"{g}_judged": r["judged"], f"{g}_caught": r["caught"], f"{g}_missed": r["missed"], f"{g}_drawn": r["drawn"],
            f"{g}_names": r["caught_how"].get("name did not exist", 0), f"{g}_with": x["pull_requests_with_an_unnoticed_line"], f"{g}_asked_older": x["lines_put_to_older_tests"],
            f"{g}_older_lines": x["lines_older_tests_noticed"], f"{g}_first": pct(x["first_line_only"]["share"]),
        }  # fmt: skip
    for g, d in results["agent_minus"].items():
        out |= {f"minus_{g}": points(d["difference"]), f"minus_{g}_low": points(d["ci95"][0]), f"minus_{g}_high": points(d["ci95"][1])}
    for name, r in results["each_agent"].items():
        x = r["lines"]["unnoticed"]
        out |= {f"{name}_share": pct(x["share"] or 0), f"{name}_prs": x["pull_requests"], f"{name}_drawn": r["drawn"]}
    first = results["other_comparisons"]["Only the first line tried in each pull request"]["minus_human2022"]["ci95"]
    out |= {f"new_{g}": results["other_comparisons"]["Pull requests with a new test file"][g]["pull_requests"] for g, _ in GROUPS}
    new = results["other_comparisons"]["Pull requests with a new test file"]["minus_human2022"]["ci95"]
    out |= {"first_low": points(first[0]), "first_high": points(first[1]), "new_low": points(new[0]), "new_high": points(new[1])}
    cuts = results["other_comparisons"]
    out["first_luck"] = f"{cuts['Only the first line tried in each pull request']['shuffled_human2022'] * 100:.0f}"
    out["new_luck"] = f"{cuts['Pull requests with a new test file']['shuffled_human2022'] * 100:.0f}"
    for key, name in (("nothing", "NO_BEHAVIOUR"), ("other", "TEST_IS_FOR_SOMETHING_ELSE")):
        out[f"review_{key}"] = sum(results[g]["reviews"].get(name, 0) for g, _ in GROUPS)
    out["review_unclear"] = sum(results[g]["unclear"] for g, _ in GROUPS)
    for name in ("prs", "drawn", "judged", "caught", "names", "unnoticed_lines", "asked_older", "older_lines"):
        out[f"all_{name}"] = f"{sum(int(out[f'{g}_{name}']) for g, _ in GROUPS):,}"
    same = results["same_repositories"]
    out["same_repos"] = same["repositories"]
    out |= {f"same_{g}": pct(same[g]["share"]) for g in ("agent", "human2026")}
    out |= {"same_low": points(same["agent_minus_human2026"]["ci95"][0]), "same_high": points(same["agent_minus_human2026"]["ci95"][1])}
    read = results["reading"]
    out |= {"read_lines": read["lines"], "read_agreed": read["agreed"]} | {f"read_{k.lower()}": v for k, v in read["all"].items()}
    out |= {f"read_{g}": f"{read[g]['MATTERS']} of {sum(read[g].values())}" for g, _ in GROUPS}
    own = results["skylos"]
    out |= {f"own_{k}": own[k] for k in ("drawn", "caught", "pull_requests", "lines", "lines_unnoticed")} | {"own_share": pct(own["share"])}
    again = results["run_again"]
    out |= {"again_prs": again["pull_requests"], "again_lines": again["lines"], "again_same": again["same_lines"]}
    out["all_lines"] = f"{sum(results[g]['lines']['lines'] for g, _ in GROUPS):,}"
    return out


def points(x):
    return f"{x * 100:+.0f}" if abs(x) >= 0.005 else "just below 0" if x < 0 else "just above 0"


if __name__ == "__main__":
    main()
