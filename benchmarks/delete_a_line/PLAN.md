# If you delete a line an AI agent wrote, do the tests notice?

Final version, 00:22 Singapore time, 24 December 2026, before the run it describes. That version is commit
`c9d51e2a`, where this file is `studies/agent-prs/PLAN.md`. The pull request that added this folder has all commits. Their times come from our own computer.
What came before:

1. **Pilot A, 30 agent pull requests.** Did they delete, skip or weaken tests? `skylos done` 5.13.0
   blocked none of them. Not a story, so it was dropped.
2. **Pilot B, 30 agent pull requests.** Take the whole fix out and rerun the pull request's tests.
   17 could be judged. 16 noticed. The other one changed only type hints. This was going to be the
   main question until 22:40 on 23 December.
3. **Pilot C, 9 of those 17.** Delete one line at a time instead. 14 of 51 lines were not noticed by
   the pull request's own tests. This became the main question.
4. **A first main run, stopped at 39 pull requests.** A review of the code found faults, most of them
   making the number too high: moved or re-indented old code was counted as new, a new test that
   could not run here left its lines looking untested, and slow tests cut the sample off right after
   a miss. The only total seen was an early count of 5 pull requests.
5. **A second main run, stopped at 90 pull requests.** A second review found smaller faults, again
   mostly making the number too high. No line result had been looked at, only how many projects built.

The answers of both stopped runs were thrown away. Each fault got a small repository with a known
answer in `selftest_inside.py`, and the queue was drawn again without the 55 pilot pull requests.

## Who

Three groups, drawn by `sample.py` with the same rules and a fixed seed:

- `agent`: opened by a coding agent's own GitHub App, July to 20 December 2026. The list came out as
  193 from Copilot, 40 Devin, 30 Claude and 30 Cursor. Agents used from a personal account are not in
  this group, and people may have added commits to these pull requests.
- `human2026`: opened by people in the same repositories and months, with no AI mark. Some of them
  will have used AI without saying so, which makes this group look more like the first one. The filter
  is broad: of 13,584 that fit the other rules, 7,624 were marked as made with AI and 1,053 more were
  dropped only for mentioning a word such as LLM or Copilot.
- `human2022`: opened by people on 8 random days of 2022 before ChatGPT (3 January, 27 March, 23 July,
  3 and 10 August, 21 September, 23 October, 13 November).

All are merged Python pull requests with "fix" in the title that change source and add lines to a
test file, in public repositories with 10 stars or more today. At most two per repository. The pilot
pull requests, and repositories and owners we had contacted before or used in other studies, were
left out. GitHub shows at most 1,000 results per search, so two of the 2022 days lost their last 35
and 55 pull requests, and six large repositories in `human2026` are listed only in part.

## What is measured

Each project is built in a throwaway container at the pull request's head, with package versions
limited to those published by its merge date. If a test file cannot be imported because a module is
missing, the package of that name is installed too. The network is cut before any test runs. After
every run, files the tests left in the repository or in the shared temporary folders are removed, and
each run gets an empty home folder.

**A. The whole fix.** The test functions the pull request added or edited run twice. Every changed
file that is not a test or a test setting goes back to the merge base, and the same tests run twice
more. CAUGHT if any of them breaks in both runs, SURVIVED if all still pass, otherwise UNCLEAR.

**B. One line at a time.** Only where every added or edited test passed. From the source statements the
pull request wrote, up to 5 are picked at random. Each is replaced by `pass` on its own, and every
test in the pull request's test files runs again.

- Picked: assignments, calls, `return`, `raise` and `del` statements that the pull request wrote or
  changed. Lines that start with `if`, `for`, `while`, `with` or `def` are never picked.
- Not picked, because nobody expects a test for them: imports, docstrings, `assert`, `x = None`, `return`,
  `return None`, `return False`, and logging, printing, metrics and type hints as far as
  `delete_a_line.py` recognises them. Tests, docs, examples, benchmarks, migrations and generated
  files are recognised by their path. Code that was only moved or indented again is not picked.
- Noticed means a test broke in two runs out of two, or pytest could not start. A run that hit the time
  limit or was killed is no answer. Not noticed is decided by one run.
- If no test noticed, the line is replaced by an immediate exit, to see if the tests ran it at all.
- Every line costs two runs, and the number of lines is set before the first one goes.
- The unchanged code runs before and after. If a test fails then, the pull request is left out.

For each unnoticed line, the project's other tests in the same test folder get the same question,
where that folder runs within 90 seconds.

## What is reported, whatever it shows

- Main number: the share of deleted lines not noticed by the tests in the files the pull request
  touched, averaged per pull request so that a large one counts once, per group, with a 95% interval
  from resampling repositories. Only pull requests where every test in those files passed here count,
  because an older test that cannot run here could be the one that covers the line. The number without
  that rule is reported too.
- The differences between groups with their own interval, drawing repositories jointly.
- The share that never ran, and the share of unnoticed lines the project's other tests caught.
- The same number for each agent, for new and existing test files, for the first line of each pull
  request only, and for repositories that appear in both 2026 groups.
- Outcome A per group. Every survivor's diff is read. If a survivor turns out to be our harness not
  loading the changed code, it is left out of B as well.
- Everything that could not be judged, and why.

A sample of unnoticed lines is read with the group hidden, to say how many matter and how many are
harmless.

**Who does the reading.** Claude, an AI model, wrote these scripts, ran them, reviewed them and does the
reading. It is not a person, and the results say so wherever a reading is reported.

The queue is walked in order, so the groups stay balanced. The run stops on time, not on results: at
09:00 Singapore time on 24 December 2026, or when the queue ends. When Docker itself fails (its
message says "OCI runtime", "Error response from daemon", or no container was started), the pull
request is run once more at the end. If it fails again it stays in the data as an error.

## Added at 00:59 on 24 December, before any line result of this run was read

At about 00:56 the disk of the Docker machine went read-only and no container could start. The runner
kept going and wrote 267 rows that only say so. Those rows, and every result that finished in the two
minutes before the first of them, were set aside whatever they said, and those pull requests run
again. The runner now stops when Docker cannot start containers. The run goes on until it has had the
8 hours and 37 minutes it was planned to have, or the queue ends.

## Added at 18:50 on 24 December, after the first look at the numbers

**A pause.** At 13:07 the run was stopped by hand because the Mac was running out of disk, and it went on
from 15:42 until the planned time was used up. The 7 pull requests that were cut off by the two stops
were set aside. The first 3 ran again. The other 4 are not in the data, numbers 693, 698, 700 and 701 of
the queue. The last row is number 699 of 1,131, so 697 have a row.

**A fault, found by reading the survivors.** One pull request was marked SURVIVED, but its tests do fail
when the fix is taken out by hand. Its tests leave so many dead processes behind that the container
could not start new ones, a git command of the harness failed, and the harness did not check that. So
the fix was never taken out. The harness now gives no answer when git fails, containers clean up dead
processes, and `selftest_inside.py` has a case for it: the old harness gets it wrong, the new one does not.

This fault can only turn CAUGHT into SURVIVED in part A. Part B writes the changed line to the file
itself, without git. To be sure, with the repaired harness:

- every SURVIVED pull request runs again, and so does the one other pull request where Docker could not
  start a command. The new answer replaces the old one, whatever it is.
- 30 pull requests drawn at random from those in the main number run again as a check. Their old answers
  stay, and how many of the answers were the same is reported.

## Added at 19:48 on 24 December, before any line went to the two readers

(This heading said "before any line was read" until 20:17. That was wrong. The ten lines of the game had
already been read and explained by then.)

**The reruns.** All 19 ran again. 16 of the 18 SURVIVED pull requests gave the same answer. One ran out of
time and one no longer fitted on the disk limit, so both are now without an answer. The pull request where
Docker had failed now has one, CAUGHT. No line in the main number changed.

**The reading.** 90 unnoticed lines are read: one per pull request, at most 40 per group, drawn by
`blind_sheet.py` (40 agent, 32 people in 2026, 18 people in 2022, which is all there are for the last two).
Two readers work apart from each other. Both are Claude, started fresh with no memory, no tools and no word
about this study. They get `BLIND_RUBRIC.md` and the code, not the group. Where they disagree, the milder
answer counts, in the order MATTERS, MINOR, NOTHING. If one says CANNOT_TELL, the line counts as CANNOT_TELL.
How often they agreed is reported.
SHA-256 of the sheet: `496ef9a04f0af4e67b1c5c619a2e6b90c9b9963210ceb6f054f6f5e4d926399a`
SHA-256 of the key: `d0b95ebb12257969425d3fc8e92635b3d4985b3e836b58eaa6582790340f59a1`

**What happened.** The first try at the reading was started without the rubric, because of a wrong path. Its
answers had no usable form and were not looked at. The second try is the one that counts. Each reader was
five fresh sessions of 18 lines each, so a line was read by two sessions and not all lines by the same two.
"No word about this study" is too strong: the rubric tells them that `pass` was put in place of the line and
that the tests still passed. It does not say that there are groups.

**The game.** For 7 of the 10 rounds the data has an answer from the project's other tests. For two more they
were run by hand on 24 December, with and without the line, because they are too slow for the 90 seconds a
line gets in the run. 1,950 older tests pass both ways in one and 5,356 in the other. In the tenth round
there are none to run.

## Added at 20:42 on 24 December, after a review of the finished page

**One more check, not planned.** Two of the planned comparisons with 2022 have a range that leaves out zero:
the first line only, and pull requests with a new test file. A reviewer pointed out that the second one has
only 4 pull requests from 2022, and that a stricter test does not agree. So `analyze.py` now also deals the
same pull requests out to the two groups at random, 50,000 times, and counts how often the gap is at least as
large. The answers are on the page. They make the gap to 2022 less certain, not more.

**Skylos itself.** 40 merged fixes of Skylos, July to December 2026, went through the same test from 19:51 to
20:49 on 24 December. They were drawn at random with a fixed seed on 23 December, before the main run. They
are in `skylos.jsonl` and not in any of the three groups.
