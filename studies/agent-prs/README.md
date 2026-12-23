# If you delete a line, do the tests notice?

The scripts and data behind <https://duriantaco.github.io/skylos/delete-a-line/>.

[PLAN.md](PLAN.md) has the question, the groups and the rules, written before the main run.
`results.jsonl` has one row per pull request, `results.json` has the totals.

Claude, an AI model, wrote the scripts, ran the study and read the lines.

## Try it on your own branch

```bash
python delete_a_line.py --base main -- pytest -q
```

One file, no dependencies. It deletes the lines your branch added one at a time, runs your tests
after each, and puts the line back. Python 3.9 or newer. Only run it on code you trust.

## Check our numbers

```bash
python analyze.py --public results.jsonl
```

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
| `analyze.py` | Turn the rows into the numbers on the page |
| `blind_sheet.py`, `BLIND_RUBRIC.md` | Draw unnoticed lines for reading with the group hidden |
| `resolve.py` | Find the pull request behind a commit hash |
| `done_run.py`, `done_inside.sh`, `Dockerfile.skylos` | The first pilot, `skylos done` on 30 pull requests |

No repository or person is named here. Every row carries the commit hashes, which is all you need to
find the original.
