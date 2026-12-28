# The dead code graveyard

[`graveyard.py`](../../docs/graveyard/graveyard.py) is one file. It asks Skylos which functions and classes nothing uses,
then reads the Git history of the current branch once to find out when each one was written and when the last
line that used it went away.

```bash
uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py         # the whole repository
uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py src/    # one folder
uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py --json  # data, no page
```

Without uv: `pip install skylos`, save the file and run `python graveyard.py`.

### A repository you do not trust

The script only reads. uv is another matter: when you start it inside a repository that has a `.venv` folder, it starts the
Python in there to see which version it is. A hostile repository can put its own program in that place. So stay outside and
give the path. `--no-config` also stops uv from reading its settings from the repository.

```bash
uv run --no-config https://raw.githubusercontent.com/duriantaco/skylos/launch/agent-pr-study/docs/graveyard/graveyard.py path/to/repo
```

## When something gets a stone

- Skylos lists it as unused, it is a function, method or class, and it is defined once.
- No line of code outside tests names it. Comments do not count as use. A string or a docstring does.
- Nothing else in the repository names it either: docs, C sources, notebooks. In shell scripts, Makefiles and config files even
  a comment counts.
- It is not in a folder with a name such as `tests`, `examples` or `vendor`. Copied code in any other folder can get a stone.
- It has no decorator, and its class has no parent other than a plain built-in one.
- No test uses it, unless its name starts with an underscore.
- Its own comment or docstring does not say, in English, that it is there for tests, old versions, plugins or old callers.
- Nothing in the repository builds its name while it runs, such as `getattr(app, "load_" + word)`.
- It is not in the build backend that `pyproject.toml` names or in a file such as `vite.config.js`.
- No platform looks it up: pytest hooks, `_repr_html_`, AWS Lambda, WSGI servers, Ansible, Google Apps Script, GDB printers.
- In JavaScript and TypeScript it is not exported, or it is the default export of a file with the same name, outside folders
  such as `pages` and `routes`.

A date is only shown when the count from the history matches the code that is there now, and never on a shallow or partial
clone, or for a name that was once in a vendored folder. It matches names, so another thing with the same name can shift a
date. "Never used" means that no code, template, config or shell file ever named it. Other kinds of files are not looked at
in the past.

## How often it is right

Projects: public GitHub repositories in Python with 1,000 or more stars, up to 100 MB, pushed to since September 2026.
4,488 of them, put in an order fixed by a seed. Each test took the next 30. Skylos 5.13.0 from PyPI. Up to 5 stones per
project were picked by the seed and looked up in the whole repository. The bar, set before the first test, was 9 out of 10.

| Test | Projects scanned | With stones | Stones | Read | Right | |
|---|---:|---:|---:|---:|---:|---|
| 1 | 10 | 9 | 150 | up to 38 | | stopped early with 11 or more wrong, rules changed |
| 2 | 14 | 10 | 82 | 36 | 36 | 5 more gave no answer in 5 minutes, script changed |
| 3 | 22 | 17 | 202 | 62 | 54 | missed the bar, rules changed |
| 4 | 23 | 18 | 231 | 62 | 58 | passed, 1 more gave no answer, rules changed |
| 5 | 22 | 14 | 131 | 56 | 53 | passed, 2 more gave no answer, rules changed after a review |
| 6 | 25 | 19 | 122 | 66 | 59 | missed the bar, rules changed |
| 7 | | | | | | stopped before anyone read a result, a rule was too strict |
| 8 | 17 | 12 | 160 | 48 | 46 | passed, 1 more gave no answer |

The rest of each 30 had fewer than 20 Python files and were skipped. Test 1 stopped after 13 projects. Test 5 was stopped
after 13 too, to add two rules that can only remove stones, and started again on the same projects before any stone had been
read. Test 6 was first counted as 60 of 66. A review found that one of the 60 is kept only for a test, which test 5 had counted
as wrong, so it is 59. Test 7 is not used, and test 8 took 30 new projects. After test 8 more rules that
can only remove stones were added: comments inside the code, more words, shell and config files, `fire.Fire`
and `__dict__`. 47 of the 48 stones that were read still get one.

Later we ran it on 16 well known projects, not as a test. All 4 stones in structlog were wrong. They were
checks for the type checker in a folder called `typing_tests`. Folders like that get no stone now.

On 29 December 2026 we ran it on Sentry's Python SDK. **All 21 stones were wrong.** Spark calls 20 of those methods from Java and
Falcon calls the other one. Methods like that get no stone now. Code that plugs into many frameworks is where it does worst.

"Right" means that nothing in the repository uses it, no tool calls it by name, and nothing next to it says that it is kept
for people outside. It does **not** mean that nobody uses it. 26 of the 46 right ones in test 8 are public functions, methods
or classes with a docstring, and 18 of those are in projects that people install, so somebody outside could be calling them.
The plan before test 1 counted documented or exported public API as wrong. That was narrowed after the first tests, because
the stone only speaks about the repository. With the old rule the number would be much lower.

**Claude did the reading, no person did.** In test 8 every stone was read twice with the same written rules, once by the Claude
session that built this and once by a fresh one that saw only the rules. It counts as right when both said so. They differed on one.
[verdicts.csv](verdicts.csv) has every verdict of tests 6 and 8. The earlier tests only have their totals.

What it still gets wrong: code that a framework calls by its name, such as a Google Cloud function, code kept only for old or
outside callers, comments in other languages than English, and code that was copied in from another project.

A stone is a guess until somebody who knows the code has looked, so the projects are numbered here and not named. That
also means you cannot check our reading. You can run the script on a project you know. `scripts/frame.py` asks GitHub
live, so a new run gives a slightly different list.

## The cemetery page

The page (it goes online after the merge) has 52 stones from 18 merged pull requests in 18 projects. They
come from [every clean up we sent](../../REAL_WORLD_RESULTS.md). [cemetery.json](cemetery.json) has the dates, the commit
that ended each one and the pull request that removed it.

Each one is listed by Skylos 5.13.0 on the commit before the clean up, and no code outside tests named it at that commit.
10 more were left out because an older version found them and 5.13.0 does not, 2 because their name also
belonged to something else in the history, and 12 because the code was copied in from another project. The page includes constants. The command
does not, and it is stricter about the rest, so it shows fewer than the page for the same commit.

## Files

- `scripts/frame.py` lists the projects, `scripts/dig.py` runs one test in Docker. The repository is cloned, the network is
  cut, then it is read. None of its code runs. The image is `../delete_a_line/Dockerfile.skylos`.
- `scripts/scan.py`, `scripts/all.py` and `scripts/cemetery.py` build the page from the merged pull requests.
- `record.py` and `make_gif.sh` make the GIF in the main README. The script was served from this machine when it was
  recorded, because the page was not public yet. Waiting is cut to 0.7 seconds at a time.
- Tests: `test/test_graveyard.py`.
