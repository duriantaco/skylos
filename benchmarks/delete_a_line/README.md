# Delete a line, do your tests notice?

One Python file. It takes the lines your branch added, puts `pass` in place of one at a time, runs your
tests after each, and tells you which lines you could lose without a test failing.

```bash
curl -O https://raw.githubusercontent.com/duriantaco/skylos/main/benchmarks/delete_a_line/delete_a_line.py
python delete_a_line.py --base origin/main -- pytest -q
```

Python 3.9 or newer and git, nothing to install. Everything after `--` is your own test command.

- It puts every line back, also when you stop it with Ctrl+C. If it is killed with `kill -9` or the power
  goes, `git checkout -- :/` brings the line back, because it only starts when everything is committed.
- Leave the checkout alone while it runs. If you save a file in the middle of a run, it keeps your version
  and stops.
- Your tests run with your permissions, so only use it on code you trust.
- It is slow: one full run of your tests per line and two before that. It picks 20 lines at random unless
  you say `--max`. Use `--seed` to get the same lines again.
- "noticed" only means that your test command failed without the line. The tests can still miss a wrong value
  there. "timed out" is no answer, for example when the line was what ended a loop.
- It first breaks every file you changed at once. If your tests still pass, they are not testing this
  checkout, and it says so and stops.
- If your tests are flaky, the answers are too.

A line nobody notices is not always a problem. Read it and decide.

What it skips: imports, docstrings, logging, printing, metrics, type hints, `assert`, `x = None`,
`return None`, `return False`, tests, docs, examples, migrations and generated files. It also leaves
`if`, `for` and `with` lines alone, and lines with two statements on them.

This is a very small form of mutation testing. [mutmut](https://github.com/boxed/mutmut) and
[Cosmic Ray](https://github.com/sixty-north/cosmic-ray) make many more kinds of changes, so use one of
those if you want the real thing.

## The study

We used the same code to pick and replace lines in merged pull requests by AI coding agents and by people.
The study runs only the test files a pull request touched, twice for every line, inside a container:
<https://duriantaco.github.io/skylos/delete-a-line/> (online after the merge)

[PLAN.md](PLAN.md) has the question, the groups and the rules, written before the main run, what went
wrong before it, and the additions made after it, each with its time. `results.jsonl` has one row per pull
request, `results.json` has the totals, and `again.jsonl` has the 30 that were run a second time as a check.
Claude, an AI model, wrote the scripts, ran the study and read the lines.

## Check our numbers

```bash
python analyze.py --public results.jsonl
```

This gives every number in the chart and in the comparison tables. Three things in `results.json` need files
that are not public: the second run, the blind reading, and what the review said about single pull requests.
The total for Skylos itself is the average over the rows of `skylos.jsonl` where `every_test_passes` is true
and `lines` is not empty.

## Rerun some of it

You need Docker, the `gh` command signed in, and Python 3.11 or newer.

```bash
docker build -t agent-prs:latest .
./selftest.sh                                        # known answers first
python resolve.py results.jsonl HASH > queue.jsonl    # HASH is any `head` in results.jsonl
python replay_run.py queue.jsonl runs --jobs 2
```

`replay_run.py` runs other people's code. Each pull request gets its own container with no token, no
host files except our scripts, no extra permissions and no network once the packages are installed.
It is still other people's code, so use a machine you can wipe if that worries you.

## Files

| File | What it does |
|---|---|
| `frame.py`, `sample.py` | List pull requests from GitHub and draw the three groups |
| `replay_run.py`, `replay_inside.py` | Build one pull request in a container, take the fix out, run its tests |
| `lines_inside.py`, `delete_a_line.py` | Delete one line at a time |
| `selftest.sh`, `selftest_inside.py` | Small repositories with known answers |
| `publish_data.py` | Turn raw runs into the public rows, without names, paths or code |
| `analyze.py` | Turn the rows into the numbers on the page |
| `skylos.jsonl` | The same test on 40 random merged fixes of Skylos itself, not part of the comparison |
| `examples.json`, `rounds.json` | The words on the page and the rounds of the game, names changed |
| `build_site.py`, `build_card.py`, `site_template.html`, `game.html`, `method.html` | Build the page, the game on it and its picture |
| `common.py` | Rules the scripts share: which files are tests, which pull requests are in |
| `demo/` | The small repository and the recorder behind the GIF in the main README |
| `blind_sheet.py`, `BLIND_RUBRIC.md` | Draw unnoticed lines for reading with the group hidden |
| `resolve.py` | Find the pull request behind a commit hash |
| `done_run.py`, `done_inside.sh`, `Dockerfile.skylos` | The first pilot, `skylos done` on 30 pull requests |

No repository or person is named here. Every row carries the commit hashes, and those lead to the
original. Please do not go after anyone.
