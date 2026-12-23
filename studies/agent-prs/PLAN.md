# If you delete a line an AI agent wrote, do the tests notice?

Written 23 December 2026, before the main run. What came before, so nothing is hidden:

1. **Pilot A, 30 agent pull requests.** Did they delete, skip or weaken tests? `skylos done` 5.13.0
   blocked none of them. Not a story, so it was dropped.
2. **Pilot B, 30 agent pull requests.** Take the whole fix out and rerun the pull request's tests.
   17 could be judged. 16 noticed. The other one changed only type hints.
3. **Pilot C, 9 of those 17.** Delete one line at a time instead. 14 of 51 lines were not noticed by
   the pull request's own tests. It was stopped there to repair the whole-suite check.

The pilots shaped the method and are not reported as results. The main run draws again from the
full list, so a pilot pull request can come up again, with the final code.

## Who

Three groups, drawn by `sample.py` with the same rules and a fixed seed:

- `agent`: opened by a coding agent's own GitHub App (Copilot, Devin, Claude, Cursor), July to
  December 2026.
- `human2026`: opened by people in the same repositories and months, with no AI mark. Some of them
  will have used AI without saying so, which makes this group look more like the first one.
- `human2022`: opened by people on 8 random days of 2022 before ChatGPT.

All are merged Python pull requests with "fix" in the title that change source and touch a test
file, in public repositories with 10 stars or more. At most two per repository.

## What is measured

Each project is built in a throwaway container at the pull request's head, with package versions
limited to those published by its merge date. The network is cut before any test runs.

**A. The whole fix.** The tests the pull request added or edited run twice. Every changed file that
is not a test goes back to the merge base, and the same tests run twice more. CAUGHT if any of them
stops passing in both runs, SURVIVED if all still pass, otherwise UNCLEAR.

**B. One line at a time.** From the source lines the pull request wrote, up to 8 simple statements
are picked at random. Each is replaced by `pass` on its own, and every test in the pull request's
test files runs again. Nobody expects a test for logging, printing, imports, docstrings, bare returns
or type hints, so those are never picked. For each line the tests did not notice:

- did those tests run the line at all? It is replaced by an immediate exit to find out.
- does the project's wider test folder notice? Only answered where that folder runs within 90
  seconds and still passes the pull request's own tests.

Deleting a line is the easy version of this exam. A subtle mistake in the same line would be harder
to notice, so B can only flatter the tests.

## What is reported, whatever it shows

- Main number: the share of deleted lines not noticed by the pull request's own tests, averaged per
  pull request so that a large one counts once, per group, with a 95% interval from resampling
  repositories.
- Of the lines the pull request's own tests missed, the share the wider test folder caught, over the
  pull requests where it could be run. (Reworded at 22:44 on 23 December, before any main result was
  read: averaging "nobody noticed" over all pull requests would have dropped only the ones with
  something to find.)
- The share that never ran.
- Outcome A per group. Every survivor's diff is read.
- Everything that could not be judged, and why.

A sample of unnoticed lines is read with the group hidden, to say how many matter and how many are
harmless.

**Who does the reading.** Claude, an AI model, wrote these scripts, ran them and does the reading. It is
not a person, and the results say so wherever a reading is reported.

The queue is walked in order, so the groups stay balanced. The run stops on time, not on results: at
07:00 Singapore time on 24 December 2026, or when the queue ends.
