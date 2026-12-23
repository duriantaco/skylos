"""Turn raw runs plus hand reviews into the study's numbers. See PLAN.md for the rules.

    python analyze.py runs-dir reviews.jsonl [--json results.json]
    python analyze.py --public results.jsonl

A pull request is *judged* when at least one test it added or edited passes twice with the
fix in place. It then has one of three outcomes with the fix taken out:

  CAUGHT    at least one of those tests stops passing, in both runs
  SURVIVED  all of them still pass, in both runs. Every one of these is read by hand
  UNCLEAR   anything else (skips, disagreeing runs)

A survivor only counts as MISSED after review: the pull request says it fixes behaviour, the
test is meant for that fix, and the harness really loaded the changed code. Every other
survivor stays in the total and is NOT counted against the author.
"""

import argparse
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

REVIEWS = ("MISSED", "NO_BEHAVIOUR", "TEST_IS_FOR_SOMETHING_ELSE", "HARNESS")


def wilson(k, n, z=1.96):
    if not n:
        return (0.0, 0.0)
    p, d = k / n, 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, mid - half), min(1.0, mid + half))


def per_repo(rows, value):
    """{repository: [value per pull request]}, leaving out pull requests with no answer."""
    out = defaultdict(list)
    for r in rows:
        v = value(r)
        if v is not None:
            out[r["pr"].split("#")[0]].append(v)
    return out


def mean(groups):
    values = [v for vs in groups.values() for v in vs]
    return sum(values) / len(values) if values else None


def interval(groups, rounds=5000):
    """95% interval from drawing repositories again with replacement."""
    if len(groups) < 2:
        return None
    rng, repos = random.Random(1), sorted(groups)
    means = sorted(mean({i: groups[rng.choice(repos)] for i in range(len(repos))}) for _ in range(rounds))
    return [means[int(rounds * 0.025)], means[int(rounds * 0.975)]]


def tried(row):
    return (row.get("lines") or {}).get("tried") or []


def unnoticed(row):
    lines = tried(row)
    return sum(not e["own_tests_noticed"] for e in lines) / len(lines) if lines else None


def never_ran(row):
    lines = tried(row)
    return sum(e.get("own_tests_ran_it") is False for e in lines) / len(lines) if lines else None


def older_tests_noticed(row):
    """Of the lines this pull request's tests missed, the share the wider test folder caught."""
    asked = [e["whole_suite_noticed"] for e in tried(row) if "whole_suite_noticed" in e]
    return sum(asked) / len(asked) if asked else None


def line_numbers(rows):
    lines = [e for r in rows for e in tried(r)]
    out = {
        "pull_requests": sum(bool(tried(r)) for r in rows), "lines": len(lines),
        "lines_unnoticed": sum(not e["own_tests_noticed"] for e in lines),
        "lines_never_ran": sum(e.get("own_tests_ran_it") is False for e in lines),
        "lines_put_to_older_tests": sum("whole_suite_noticed" in e for e in lines),
        "lines_older_tests_noticed": sum(e.get("whole_suite_noticed") is True for e in lines),
    }  # fmt: skip
    for name, value in (("unnoticed", unnoticed), ("never_ran", never_ran), ("older_tests_noticed", older_tests_noticed)):
        groups = per_repo(rows, value)
        out[name] = {"pull_requests": sum(map(len, groups.values())), "share": mean(groups), "ci95": interval(groups)}
    full = [r for r in rows if tried(r)]
    out["pull_requests_with_an_unnoticed_line"] = sum(unnoticed(r) > 0 for r in full)
    return out


def how_caught(row):
    """Did a check fail, or did the old code simply lack a name the test uses?"""
    messages = []
    for test, state in row["without_fix"].items():
        if state == "absent":
            messages.append("missing")
            continue
        if state in ("failed", "error"):
            cases = row["runs"]["unfixed"][0]["results"].get(test, [])
            messages += [m for s, m in cases if s in ("failed", "error")]
    names = ("ImportError", "ModuleNotFoundError", "AttributeError", "NameError", "unexpected keyword", "missing")
    only_names = messages and all(any(n in m for n in names) for m in messages)
    return "name did not exist" if only_names else "a check failed"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", type=Path, nargs="?")
    ap.add_argument("reviews", type=Path, nargs="?")
    ap.add_argument("--public", type=Path, help="the published rows, in place of runs and reviews")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    if a.public:
        rows = [json.loads(line) for line in a.public.read_text().splitlines()]
        for g in ("agent", "human2026", "human2022"):
            mine = [
                {"pr": f"{r['repo']}#{r['head']}", "lines": {"tried": r["lines"]} if "lines" in r else None}
                for r in rows if r["group"] == g
            ]  # fmt: skip
            print(g, json.dumps(line_numbers(mine), indent=1))
        return
    reviews = {}
    if a.reviews.exists():
        for line in a.reviews.read_text().splitlines():
            r = json.loads(line)
            assert r["review"] in REVIEWS, r
            reviews[r["pr"]] = r
    groups = defaultdict(list)
    for f in sorted(a.runs.glob("*.json")):
        row = json.loads(f.read_text())
        groups[row.get("group") or "agent"].append(row)
        if row.get("group") == "agent":
            groups[f"agent/{row['cohort']}"].append(row)
    out, open_reviews = {}, []
    for name, rows in sorted(groups.items()):
        verdicts = Counter(r["verdict"] for r in rows)
        judged = [r for r in rows if r["verdict"] in ("CAUGHT", "SURVIVED", "UNCLEAR")]
        survivors = [r for r in rows if r["verdict"] == "SURVIVED"]
        reviewed = Counter(reviews[r["pr"]]["review"] for r in survivors if r["pr"] in reviews)
        if "/" not in name:
            open_reviews += [r["pr"] for r in survivors if r["pr"] not in reviews]
        n = len(judged)
        low, high = wilson(reviewed["MISSED"], n)
        tests = [s for r in judged for s in r.get("without_fix", {}).values()]
        out[name] = {
            "drawn": len(rows), "judged": n, "caught": verdicts["CAUGHT"], "survived": len(survivors),
            "unclear": verdicts["UNCLEAR"], "reviews": dict(reviewed), "missed": reviewed["MISSED"],
            "missed_share": reviewed["MISSED"] / n if n else None, "missed_95": [low, high],
            "caught_how": dict(Counter(how_caught(r) for r in judged if r["verdict"] == "CAUGHT")),
            "tests": len(tests), "tests_passing_without_fix": tests.count("passed"),
            "lines": line_numbers(rows),
            "not_judged": {k: v for k, v in verdicts.items() if k not in ("CAUGHT", "SURVIVED", "UNCLEAR")},
        }  # fmt: skip
    for name, r in out.items():
        share = f"{r['missed_share']:.1%} [{r['missed_95'][0]:.1%}, {r['missed_95'][1]:.1%}]" if r["judged"] else "-"
        print(f"{name:14} drawn {r['drawn']:4} judged {r['judged']:4} caught {r['caught']:4} survived "
              f"{r['survived']:3} {r['reviews']} missed {share}")  # fmt: skip
        print(f"{'':14} how {r['caught_how']} tests {r['tests_passing_without_fix']}/{r['tests']} pass without fix; not judged {r['not_judged']}")
    def pct(x):
        ci = f" [{x['ci95'][0]:.0%}, {x['ci95'][1]:.0%}]" if x["ci95"] else ""
        return f"{x['share']:.1%}{ci} of {x['pull_requests']} PRs" if x["share"] is not None else "-"

    print("\nOne line at a time, mean share per pull request")
    for name, r in out.items():
        x = r["lines"]
        print(f"{name:14} {x['pull_requests']} PRs {x['lines']} lines, unnoticed {pct(x['unnoticed'])}, "
              f"never ran {pct(x['never_ran'])}, older tests caught {pct(x['older_tests_noticed'])}")  # fmt: skip
    print(f"{len(open_reviews)} survivors still to read:", *open_reviews)
    if a.json:
        a.json.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
