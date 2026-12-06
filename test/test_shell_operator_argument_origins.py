"""Where a shell path value comes from when it mixes the script's arguments
with command output.

A path built only from the script's own command-line arguments is a review
item: whoever runs the script chooses it. A command substitution that no
tainted text reaches (``$(date +%s)``) adds nothing to the value's sources,
and ``printf``/``echo`` piped through standard-input filters only prints the
text it was given. A command that reads a file or another program's output
still makes the value derived data, which stays listed. Inside a shell
function, ``$1`` carries the sources its call sites pass.
"""

from skylos.visitors.languages.shell.danger import scan_danger


def _traversal(source: str) -> list[dict]:
    return [
        finding
        for finding in scan_danger("tool.sh", source)
        if finding["rule_id"] == "SKY-D215"
    ]


def _is_review(finding: dict) -> bool:
    return finding.get("review_item") == {"kind": "unproven_source", "blocking": False}


def _only_review(source: str) -> None:
    findings = _traversal(source)
    assert findings
    assert all(_is_review(finding) for finding in findings), findings


def _listed(source: str) -> None:
    findings = _traversal(source)
    assert findings
    assert not any(_is_review(finding) for finding in findings), findings


def test_timestamp_beside_an_argument_is_still_the_operators_path():
    _only_review(
        '#!/usr/bin/env bash\n'
        'job="$1"\n'
        'run_dir="/var/lib/jobs/$(date -u +%Y%m%dT%H%M%S)-$job"\n'
        'echo started > "$run_dir/status"\n'
    )


def test_argument_mapped_by_printf_and_tr_is_still_the_operators_path():
    _only_review(
        '#!/usr/bin/env bash\n'
        'key="$(printf \'%s\' "$1" | tr \'/.\' \'--\')"\n'
        'cp report.json "/srv/reports/$key.json"\n'
    )


def test_argument_selected_by_grep_from_standard_input_is_still_the_operators_path():
    _only_review(
        '#!/usr/bin/env bash\n'
        'num="$(echo "$1" | grep -oE \'^[0-9]+\' || printf \'%s\' "$1")"\n'
        'cat "/srv/builds/$num.log"\n'
    )


def test_file_contents_named_by_an_argument_stay_listed():
    _listed(
        '#!/usr/bin/env bash\n'
        'name="$(cat "$1")"\n'
        'rm -rf "/srv/data/$name"\n'
    )


def test_grep_reading_a_file_operand_stays_listed():
    _listed(
        '#!/usr/bin/env bash\n'
        'name="$(printf \'%s\' "$1" | grep -f - /etc/app/names)"\n'
        'rm -rf "/srv/data/$name"\n'
    )


def test_program_output_from_an_argument_stays_listed():
    _listed(
        '#!/usr/bin/env bash\n'
        'target="$(python resolve.py "$1")"\n'
        'cat "/srv/data/$target"\n'
    )


def test_function_called_with_script_arguments_carries_their_source():
    _only_review(
        '#!/usr/bin/env bash\n'
        'wipe() {\n'
        '    local dir="$1"\n'
        '    rm -rf "$dir"\n'
        '}\n'
        'wipe "/srv/cache/$1"\n'
    )


def test_function_called_with_standard_input_stays_listed():
    _listed(
        '#!/usr/bin/env bash\n'
        'wipe() {\n'
        '    rm -rf "$1"\n'
        '}\n'
        'read -r dir\n'
        'wipe "/srv/cache/$dir"\n'
    )


def test_uncalled_function_stays_listed():
    _listed('wipe() {\n    rm -rf "$1"\n}\n')
