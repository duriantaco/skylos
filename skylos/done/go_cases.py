"""What disappeared inside a Go test that is still there.

A test can keep its name and lose what it checks case by case: a subtest
(``t.Run("empty", ...)``) or a row of the table it ranges over. Both are
cases here. ``go_inventory.py`` records them for each test, and this module
compares the cases of a base test with those of its head version.

* A test lost cases when more of them are gone than new ones were added. A
  renamed or edited case is one gone and one added. A case that another test
  gained, with the same content or the same name, moved.
* Checks that a test gained outside its cases make up for as many of them:
  a subtest or a table can be written out in the test itself.
* When the test now also loops over something that is not a literal table,
  its cases cannot be counted and nothing is reported.
* Subtests are matched under their parent by literal name or by the
  expression and range inputs that compute the name. A previously skipped
  parent already prevented its children from running.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

from skylos.done.go_inventory import GoRow, GoTestItem
from skylos.done.go_subtests import GoSubtest, SubtestKey, _new_guarded_skip

Case = GoSubtest | GoRow
_MIN_NAME = 12  # a shorter name ("ok") does not identify a case


@dataclass(frozen=True)
class LostCases:
    test: GoTestItem  # at head
    count: int
    labels: tuple[str, ...]  # of the cases that are gone


@dataclass(frozen=True)
class SkippedSubtest:
    test: GoTestItem  # at head
    subtest: GoSubtest


@dataclass(frozen=True)
class ConditionalSkip:
    test: GoTestItem
    line: int
    subtest: GoSubtest | None = None

    @property
    def label(self) -> str:
        if self.subtest is None:
            return self.test.local_id
        if not self.subtest.literal:
            return f"A subtest of {self.test.local_id}"
        return "/".join((self.test.local_id, *self.subtest.name))


@dataclass
class GoCaseChanges:
    lost: list[LostCases] = field(default_factory=list)
    skipped: list[SkippedSubtest] = field(default_factory=list)
    conditional: list[ConditionalSkip] = field(default_factory=list)


def compare_go_cases(
    matched: list[tuple[GoTestItem, GoTestItem]], new_tests: list[GoTestItem]
) -> GoCaseChanges:
    """``matched``: base tests with their head versions, without the ones that
    were rewritten: another test's cases say nothing about these.
    ``new_tests``: head tests that took no part in a pair."""
    # Unchanged files hold the same items on both sides.
    edited = [(old, new) for old, new in matched if old is not new]
    gains = [_marks(_missing(_cases(new), _cases(old))) for old, new in edited]
    total = Counter(test.body_hash for test in new_tests)
    for test in new_tests:
        total += _marks(_cases(test))
    for gain in gains:
        total += gain
    changes = GoCaseChanges()
    for (old, new), gain in zip(edited, gains, strict=True):
        lost = _lost_cases(old, new, moved=lambda mark, g=gain: total[mark] > g[mark])
        if lost is not None:
            changes.lost.append(lost)
        _compare_skips(old, new, changes)
    return changes


def _marks(cases: list[Case]) -> Counter[str]:
    return Counter(mark for case in cases for mark in _case_marks(case))


def _case_marks(case: Case) -> list[str]:
    """What identifies a case: its content, and its name when it is telling."""
    named = len(case.label.strip('"')) >= _MIN_NAME
    return [case.body_hash, case.label] if named else [case.body_hash]


def _cases(test: GoTestItem) -> list[Case]:
    rows = [row for row in test.rows if row.checked]
    return [case for case in test.subtests if case.literal] + rows


def _lost_cases(
    old: GoTestItem, new: GoTestItem, moved: Callable[[str], bool]
) -> LostCases | None:
    """``moved``: another test gained what identifies a case."""
    if new.computed_loops > old.computed_loops:
        return None
    checks = (new.assertions or 0) - (old.assertions or 0)
    # Rows in loops that lost their check are still there. The assertion
    # comparison handles those changes separately.
    idle = [row for row in new.rows if not row.checked]
    missing = _missing(_cases(old), _cases(new) + idle)
    gone = _not_moved(missing, moved, checks)
    gained = _missing(_cases(new), _cases(old))
    count = len(gone) - len(gained) - max(checks, 0)
    if count <= 0:
        return None
    # With unmatched additions or inlined checks, only the net count is known.
    labels = tuple(case.label for case in gone) if len(gone) == count else ()
    return LostCases(new, count, labels)


def _not_moved(
    cases: list[Case], moved: Callable[[str], bool], checks: int
) -> list[Case]:
    if checks >= 0:
        # The checks of a subtest are counted in its test and are still there.
        cases = [case for case in cases if isinstance(case, GoRow)]
    return [case for case in cases if not any(map(moved, _case_marks(case)))]


def _identity(case: Case) -> SubtestKey | str:
    return case.key if isinstance(case, GoSubtest) else case.label


def _unpaired(cases: list[Case], others: list[Case], key: Callable) -> list[Case]:
    available = Counter(map(key, others))
    unpaired = []
    for case in cases:
        mark = key(case)
        if available[mark]:
            available[mark] -= 1
        else:
            unpaired.append(case)
    return unpaired


def _content(case: Case) -> tuple[type, str]:
    return type(case), case.body_hash


def _exact(case: Case) -> tuple[SubtestKey | str, str]:
    return _identity(case), case.body_hash


def _missing(cases: list[Case], others: list[Case]) -> list[Case]:
    """Pair unchanged cases first, then renames, then edits under the same name."""
    for key in (_exact, _content, _identity):
        unmatched = _unpaired(cases, others, key)
        if not unmatched:
            return []
        others = _unpaired(others, cases, key)
        cases = unmatched
    missing = []
    gone: set[tuple[str, ...]] = set()
    for case in cases:
        if isinstance(case, GoSubtest):
            gone.add(case.name)
            if any(case.name[:end] in gone for end in range(1, len(case.name))):
                continue
        missing.append(case)
    return missing


def _siblings(test: GoTestItem) -> dict[SubtestKey, list[GoSubtest]]:
    groups = defaultdict(list)
    for case in test.subtests:
        groups[case.key].append(case)
    return groups


def _skip_pairs(before: list[GoSubtest], after: list[GoSubtest]):
    """Keep unchanged siblings paired through reordering. Only compare
    remaining occurrences when neither side has extra candidates."""
    if len(before) != len(after):
        return
    if len(before) == 1:
        yield before[0], after[0]
        return
    earlier = _unpaired(before, after, _content)
    edited = _unpaired(after, before, _content)
    yield from zip(earlier, edited, strict=True)


def _compare_skips(old: GoTestItem, new: GoTestItem, changes: GoCaseChanges) -> None:
    line = _new_guarded_skip(old.conditional_skips, new.conditional_skips)
    if line and not old.markers:
        changes.conditional.append(ConditionalSkip(new, line))
    before = _siblings(old)
    found = []
    for key, cases in _siblings(new).items():
        for earlier, case in _skip_pairs(before.get(key, []), cases):
            if case.parent_skipped or earlier.markers or earlier.parent_skipped:
                continue
            if case.markers:
                found.append(SkippedSubtest(new, case))
            elif line := _new_guarded_skip(
                earlier.conditional_skips, case.conditional_skips
            ):
                changes.conditional.append(ConditionalSkip(new, line, case))
    changes.skipped.extend(sorted(found, key=lambda item: item.subtest.line))
