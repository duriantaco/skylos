"""Turn raw runs plus the reviews into the study's numbers. See PLAN.md for the rules.

    python analyze.py runs-dir reviews.jsonl [--check second-runs-dir] [--json results.json]
    python analyze.py --public results.jsonl [--json results.json]

A. The whole fix taken out:
  CAUGHT    at least one new or edited test stops passing, in both runs
  SURVIVED  all of them still pass, in both runs. Every one of these diffs is read
  UNCLEAR   anything else (skips, disagreeing runs, a run that was cut off)

A survivor only counts as MISSED after review: the pull request says it fixes behaviour, the
test is meant for that fix, and the harness really loaded the changed code. Every other
survivor stays in the total and is NOT counted against the author.

B. One line at a time: `noticed` is true, false, or null when the two runs disagreed or were cut
off. Null lines are left out and counted.
"""

import argparse
import json
import math
import random
from collections import Counter, defaultdict
from pathlib import Path

from publish_data import public

REVIEWS = ("MISSED", "NO_BEHAVIOUR", "TEST_IS_FOR_SOMETHING_ELSE", "HARNESS")
JUDGED = ("CAUGHT", "SURVIVED", "UNCLEAR")
GROUPS = ("agent", "human2026", "human2022")
ROUNDS = 5000
DEALS = 50_000


def wilson(k, n, z=1.96):
    if not n:
        return [0.0, 0.0]
    p, d = k / n, 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, mid - half), min(1.0, mid + half)]


def answers(row):
    if row.get("review") == "HARNESS":
        return []
    return [e for e in row.get("lines") or [] if e["noticed"] is not None]


def why_left_out(row):
    if row.get("lines_skipped"):
        return row["lines_skipped"]
    if row.get("review") == "HARNESS":
        return "the tests did not load the changed code here"
    if row.get("lines") and not answers(row):
        return "no line got an answer"
    if row.get("lines") and not row["every_test_passes"]:
        return "an older test in the same files did not run or pass here"
    return None


def unnoticed(row):
    lines = answers(row)
    return sum(not e["noticed"] for e in lines) / len(lines) if lines else None


def never_ran(row):
    lines = answers(row)
    return sum(e.get("ran") is False for e in lines) / len(lines) if lines else None


def older_tests_noticed(row):
    """Of the lines this pull request's tests missed, the share the project's other tests caught."""
    asked = [e["older_tests_noticed"] for e in answers(row) if "older_tests_noticed" in e]
    return sum(asked) / len(asked) if asked else None


def by_repo(rows, value):
    out = defaultdict(list)
    for r in rows:
        v = value(r)
        if v is not None:
            out[r["repo"]].append(v)
    return out


def mean(lists):
    values = [v for vs in lists for v in vs]
    return sum(values) / len(values) if values else None


def share(rows, value):
    """Mean per pull request, with a 95% interval from drawing repositories again."""
    groups = by_repo(rows, value)
    out = {"pull_requests": sum(map(len, groups.values())), "share": mean(groups.values()), "ci95": None}
    if len(groups) > 1:
        rng, repos = random.Random(1), sorted(groups)
        means = sorted(mean([groups[r] for r in rng.choices(repos, k=len(repos))]) for _ in range(ROUNDS))
        out["ci95"] = [means[int(ROUNDS * 0.025)], means[int(ROUNDS * 0.975)]]
    return out


def difference(rows, other, value):
    """rows minus other. Repositories are drawn once for both, because the groups can share them."""
    a, b = by_repo(rows, value), by_repo(other, value)
    repos, rng, found = sorted({*a, *b}), random.Random(1), []
    if not a or not b:
        return None
    for _ in range(ROUNDS):
        drawn = rng.choices(repos, k=len(repos))
        x, y = mean([a[r] for r in drawn if r in a]), mean([b[r] for r in drawn if r in b])
        if x is not None and y is not None:
            found.append(x - y)
    found.sort()
    return {
        "difference": mean(a.values()) - mean(b.values()),
        "ci95": [found[int(len(found) * 0.025)], found[int(len(found) * 0.975)]],
    }


def shuffled(rows, other, value):
    """How often a gap at least this large shows up when the same pull requests are dealt out to the two groups at random."""
    a, b = ([v for r in part if (v := value(r)) is not None] for part in (rows, other))
    if not a or not b:
        return None

    rng, both = random.Random(1), a + b

    def gap(hand):
        return abs(sum(hand) / len(b) - (sum(both) - sum(hand)) / len(a))

    seen = gap(b) - 1e-12
    return sum(gap(rng.sample(both, len(b))) >= seen for _ in range(DEALS)) / DEALS


def counted(rows):
    return [r for r in rows if answers(r) and r["every_test_passes"]]


def line_numbers(rows):
    used = counted(rows)
    lines = [e for r in used for e in answers(r)]
    return {
        "pull_requests": len(used), "repositories": len({r["repo"] for r in used}), "lines": len(lines),
        "lines_unnoticed": sum(not e["noticed"] for e in lines),
        "lines_never_ran": sum(e.get("ran") is False for e in lines),
        "lines_put_to_older_tests": sum("older_tests_noticed" in e for e in lines),
        "lines_older_tests_noticed": sum(e.get("older_tests_noticed") is True for e in lines),
        "lines_without_an_answer": sum(e["noticed"] is None for r in rows for e in r.get("lines") or []),
        "unnoticed": share(used, unnoticed), "never_ran": share(used, never_ran),
        "older_tests_noticed": share(used, older_tests_noticed),
        "first_line_only": share(used, first_line),
        "new_test_file": share([r for r in used if r["test_files"] == "new"], unnoticed),
        "existing_test_file": share([r for r in used if r["test_files"] == "existing"], unnoticed),
        "pull_requests_with_an_unnoticed_line": sum(unnoticed(r) > 0 for r in used),
        "with_older_tests_missing": share([r for r in rows if answers(r)], unnoticed),
        "left_out": dict(Counter(filter(None, map(why_left_out, rows)))),
    }  # fmt: skip


def summary(rows):
    verdicts = Counter(r["verdict"] for r in rows)
    judged = [r for r in rows if r["verdict"] in JUDGED]
    reviewed = Counter(r["review"] for r in judged if r.get("review"))
    return {
        "drawn": len(rows), "judged": len(judged), "caught": verdicts["CAUGHT"], "survived": verdicts["SURVIVED"],
        "unclear": verdicts["UNCLEAR"], "reviews": dict(reviewed), "missed": reviewed["MISSED"],
        "missed_95": wilson(reviewed["MISSED"], len(judged)),
        "caught_how": dict(Counter(r["caught_how"] for r in judged if r.get("caught_how"))),
        "not_judged": {k: v for k, v in verdicts.items() if k not in JUDGED},
        "lines": line_numbers(rows),
    }  # fmt: skip


def first_line(row):
    return float(not answers(row)[0]["noticed"])


def other_comparisons(groups):
    """Every other share the plan promised, for all three groups, with the gap from agents to each group of people."""
    used = {g: counted(rows) for g, rows in groups.items()}
    cuts = {
        "Only the first line tried in each pull request": (used, first_line),
        "Lines the tests never ran": (used, never_ran),
        "Missed lines that the project's other tests caught": (used, older_tests_noticed),
        "Pull requests with a new test file": ({g: [r for r in rows if r["test_files"] == "new"] for g, rows in used.items()}, unnoticed),
        "Pull requests that add to an existing test file": ({g: [r for r in rows if r["test_files"] == "existing"] for g, rows in used.items()}, unnoticed),
        "Also counting pull requests where an older test could not run": ({g: [r for r in rows if answers(r)] for g, rows in groups.items()}, unnoticed),
    }  # fmt: skip
    return {
        name: {g: share(rows[g], value) for g in GROUPS} | {f"minus_{g}": difference(rows["agent"], rows[g], value) for g in GROUPS[1:]}
        | {f"shuffled_{g}": shuffled(rows["agent"], rows[g], value) for g in GROUPS[1:]}
        for name, (rows, value) in cuts.items()
    }


def results(rows):
    groups = {g: [r for r in rows if r["group"] == g] for g in GROUPS}
    out = {g: summary(mine) for g, mine in groups.items()}
    agents = sorted({r["agent"] for r in groups["agent"]})
    out["each_agent"] = {a: summary([r for r in groups["agent"] if r["agent"] == a]) for a in agents}
    out["agent_minus"] = {g: difference(counted(groups["agent"]), counted(groups[g]), unnoticed) for g in GROUPS[1:]}
    out["other_comparisons"] = other_comparisons(groups)
    used = {g: {r["repo"] for r in counted(groups[g])} for g in GROUPS}
    both = used["agent"] & used["human2026"]
    same = {g: [r for r in counted(groups[g]) if r["repo"] in both] for g in GROUPS[:2]}
    out["same_repositories"] = {
        "repositories": len(both), **{g: share(mine, unnoticed) for g, mine in same.items()},
        "agent_minus_human2026": difference(same["agent"], same["human2026"], unnoticed),
    }  # fmt: skip
    return out


def same_answers(runs, check):
    """Compare a second run of the same pull requests with the first, line by line."""
    prs = same_prs = lines = same_lines = 0
    for f in sorted(check.glob("*.json")):
        new, old = (json.loads((d / f.name).read_text()) for d in (check, runs))
        prs += 1
        same_prs += new["verdict"] == old["verdict"]
        first, second = ({(e["path"], e["line"]): e["noticed"] for e in (r.get("lines") or {}).get("tried", [])} for r in (old, new))
        lines += len(first)
        same_lines += sum(place in second and second[place] == noticed for place, noticed in first.items())
    return {"pull_requests": prs, "same_verdict": same_prs, "lines": lines, "same_lines": same_lines}


def show(name, r):
    def pct(x):
        if x["share"] is None:
            return "-"
        ci = f" [{x['ci95'][0]:.0%}, {x['ci95'][1]:.0%}]" if x["ci95"] else ""
        return f"{x['share']:.1%}{ci} ({x['pull_requests']} PRs)"

    x = r["lines"]
    print(f"\n{name}: drawn {r['drawn']}, judged {r['judged']}, caught {r['caught']} {r['caught_how']}, "
          f"survived {r['survived']} {r['reviews']}, unclear {r['unclear']}, not judged {r['not_judged']}")  # fmt: skip
    print(f"  {x['pull_requests']} PRs, {x['lines']} lines: not noticed {pct(x['unnoticed'])}, never ran {pct(x['never_ran'])}, "
          f"first line only {pct(x['first_line_only'])}")  # fmt: skip
    print(f"  counting PRs with an older test missing too: {pct(x['with_older_tests_missing'])}")
    print(f"  older tests caught {pct(x['older_tests_noticed'])}, new test file {pct(x['new_test_file'])}, "
          f"existing test file {pct(x['existing_test_file'])}")  # fmt: skip
    print(f"  no answer for {x['lines_without_an_answer']} lines, left out {x['left_out']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", type=Path, nargs="?")
    ap.add_argument("reviews", type=Path, nargs="?")
    ap.add_argument("--public", type=Path, help="the published rows, in place of runs and reviews")
    ap.add_argument("--check", type=Path, help="a second run of some of the same pull requests")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    if a.public:
        rows = [json.loads(line) for line in a.public.read_text().splitlines()]
    else:
        text = a.reviews.read_text() if a.reviews.exists() else ""
        reviews = {r["pr"]: r["review"] for r in map(json.loads, text.splitlines())}
        assert set(reviews.values()) <= set(REVIEWS)
        rows = [public(json.loads(f.read_text()), reviews) for f in sorted(a.runs.glob("*.json"))]
    rows.sort(key=lambda r: r["head"])
    out = results(rows)
    if a.check:
        out["run_again"] = same_answers(a.runs, a.check)
        print("run again:", out["run_again"])
    for name in GROUPS:
        show(name, out[name])
    for name, r in out["each_agent"].items():
        show(name, r)
    print("\nagent minus others:", out["agent_minus"], "\nsame repositories:", out["same_repositories"])
    for name, cut in out["other_comparisons"].items():
        print(f"{name}: " + ", ".join(f"{g} {cut[g]['share']:.1%}" for g in GROUPS), cut["minus_human2026"], cut["minus_human2022"])
        print("  a gap that large when dealt out at random: " + ", ".join(f"{g} {cut[f'shuffled_{g}']:.1%}" for g in GROUPS[1:]))
    waiting = sum(r["verdict"] == "SURVIVED" and not r.get("review") for r in rows)
    print(f"{waiting} survivors " + ("without the review, which is not in the public rows" if a.public else "still to read"))
    if a.json and waiting and not a.public:
        raise SystemExit("not writing results while survivors are unread")
    if a.json:
        a.json.write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
