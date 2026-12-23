# Do the tests in a bug fix notice when the fix is taken out?

Written 23 December 2026, before the main run. The pilot (30 agent pull requests) was used to
build the harness and is not a separate result: a pilot pull request can be drawn again.

**Question.** When a pull request says it fixes a bug and adds a test, does that test fail
without the fix? A regression test that passes either way cannot stop the bug from coming back.

**Who.** Three groups, drawn by `sample.py` with the same rules and a fixed seed: pull requests
opened by coding agents' own GitHub Apps, by people in the same repositories and months with no
AI mark, and by people on 8 random days in 2022 before ChatGPT.

**How.** `replay_run.py` builds each project in a throwaway container at the pull request's head,
with package versions limited to those published by its merge date. The network is cut. It runs
the tests the pull request added or edited, twice. It then puts every changed file that is not a
test back to the merge base and runs the same tests twice more.

**Outcomes.** CAUGHT, SURVIVED or UNCLEAR as defined at the top of `analyze.py`. Pull requests
that add no test function, that need more than 1.5 GB to build, or whose tests do not pass here
even with the fix, are not judged and are counted openly.

**Review.** Every survivor is read by hand, by two readers who do not see each other's answer.
It counts as MISSED only when both agree that the pull request claims to fix behaviour, the test
is meant for that fix, and the harness loaded the changed code. Anything else counts for the
author.

**Reported whatever it shows:** the MISSED share per group with a 95% interval, how the caught
ones were caught, and everything that could not be judged. The queue is walked in order and the
run stops on time, not on results.
