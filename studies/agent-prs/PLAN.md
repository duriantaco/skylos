# If you delete a line an AI agent wrote, do the tests notice?

Final version, 23:13 Singapore time, 23 December 2026, before the run it describes. What came before:

1. **Pilot A, 30 agent pull requests.** Did they delete, skip or weaken tests? `skylos done` 5.13.0
   blocked none of them. Not a story, so it was dropped.
2. **Pilot B, 30 agent pull requests.** Take the whole fix out and rerun the pull request's tests.
   17 could be judged. 16 noticed. The other one changed only type hints. This was going to be the
   main question until 22:40.
3. **Pilot C, 9 of those 17.** Delete one line at a time instead. 14 of 51 lines were not noticed by
   the pull request's own tests. This became the main question.
4. **A first main run, stopped at 39 pull requests.** A review of the code found faults, most of them
   making the number too high: moved or re-indented old code was counted as new, a new test that
   could not run here left its lines looking untested, and slow tests cut the sample off right after
   a miss. Its answers were thrown away. The only total seen was an early count of 5 pull requests.

The harness was then rewritten, each fault got a small repository with a known answer in
`selftest_inside.py`, and the queue was drawn again with the corrected file rules.

## Who

Three groups, drawn by `sample.py` with the same rules and a fixed seed:

- `agent`: opened by a coding agent's own GitHub App, July to 20 December 2026. The list came out as
  205 from Copilot, 47 Devin, 38 Claude and 32 Cursor. Agents used from a personal account are not in
  this group.
- `human2026`: opened by people in the same repositories and months, with no AI mark. Some of them
  will have used AI without saying so, which makes this group look more like the first one. The filter
  is broad: of 13,585 that fit the other rules, 7,624 were marked as made with AI and 1,053 more were
  dropped only for mentioning a word such as LLM or Copilot.
- `human2022`: opened by people on 8 random days of 2022 before ChatGPT (3 January, 27 March, 23 July,
  3 and 10 August, 21 September, 23 October, 13 November).

All are merged Python pull requests with "fix" in the title that change source and add lines to a
test file, in public repositories with 10 stars or more. At most two per repository. Repositories and
owners we had contacted or studied before were left out. GitHub shows at most 1,000 results per
search, so two of the 2022 days lost their last 35 and 55 pull requests.

## What is measured

Each project is built in a throwaway container at the pull request's head, with package versions
limited to those published by its merge date. The network is cut before any test runs. After every
run, files the tests left behind are removed, and each run gets an empty home folder.

**A. The whole fix.** The test functions the pull request added or edited run twice. Every changed
file that is not a test or a test setting goes back to the merge base, and the same tests run twice
more. CAUGHT if any of them stops passing in both runs, SURVIVED if all still pass, otherwise UNCLEAR.

**B. One line at a time.** Only where every added or edited test passed. From the source statements the
pull request wrote, up to 5 are picked at random. Each is replaced by `pass` on its own, and every
test in the pull request's test files runs again.

- Never picked: imports, docstrings, logging, printing, metrics, type hints, `assert`, `x = None`,
  `return`, `return None`, `return False`, and anything in tests, docs, examples, benchmarks,
  migrations or generated files. Code that was only moved or indented again is not picked either.
- Noticed means a test stopped passing in two runs out of two. A run that was cut off is no answer.
- If no test noticed, the line is replaced by an immediate exit, to see if the tests ran it at all.
- Every line costs two runs, and the number of lines is set before the first one goes.
- The unchanged code runs before and after. If a test fails then, the pull request is left out.

For each unnoticed line, the project's other tests in the same test folder get the same question,
where that folder runs within 90 seconds.

## What is reported, whatever it shows

- Main number: the share of deleted lines not noticed by the pull request's own tests, averaged per
  pull request so that a large one counts once, per group, with a 95% interval from resampling
  repositories. The differences between groups get their own interval, drawing repositories jointly.
- The share that never ran, and the share of unnoticed lines the project's other tests caught.
- The same number for each agent, for new and existing test files, for the first line of each pull
  request only, and for repositories that appear in both 2026 groups.
- Outcome A per group. Every survivor's diff is read.
- Everything that could not be judged, and why.

A sample of unnoticed lines is read with the group hidden, to say how many matter and how many are
harmless.

**Who does the reading.** Claude, an AI model, wrote these scripts, ran them and does the reading. It is
not a person, and the results say so wherever a reading is reported.

The queue is walked in order, so the groups stay balanced. The run stops on time, not on results: at
09:00 Singapore time on 24 December 2026, or when the queue ends.

## Added at 23:30, after 33 pull requests, before any line result was read

When Docker itself fails (its message says "OCI runtime", "Error response from daemon", or no container
was started), the pull request is run once more at the end with `--again`. If it fails the same way
again it stays in the data as an error.
