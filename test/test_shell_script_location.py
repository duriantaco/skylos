"""A path worked out from the script's own location is not outside input.

``$0`` names the script file. ``dirname``, ``realpath``, ``readlink`` and
``cd DIR && pwd`` keep it a path to where the script is installed, so a fixed
file under that folder is a fixed file. A value that someone else picks, a
name that is bound again, and data read through that folder stay reported.
"""

import pytest

from skylos.visitors.languages.shell.danger import scan_danger

HERE = 'HERE="$(cd "$(dirname "$0")" && pwd)"\n'


def _findings(source: str) -> list[dict]:
    rules = {"SKY-D212", "SKY-D215", "SKY-D216"}
    return [f for f in scan_danger("tool.sh", source) if f["rule_id"] in rules]


def _listed_rules(source: str) -> list[str]:
    return [
        finding["rule_id"]
        for finding in _findings(source)
        if finding.get("review_item", {}).get("kind") != "unproven_source"
    ]


@pytest.mark.parametrize(
    "source",
    [
        HERE + 'source "$HERE/_common.sh"\n',
        HERE + '. "${HERE}/_common.sh"\n',
        HERE + 'ROOT="$(dirname "$HERE")"\nsource "$ROOT/lib/common.sh"\n',
        HERE + 'ROOT="$(cd "$HERE/../.." && pwd)"\ncp "$ROOT/a.png" /tmp/a.png\n',
        HERE + 'out="${OUT_DIR:-$HERE/out}"\ncp "$HERE/a.png" "$out/a.png"\n',
        HERE + 'echo done > "$HERE/state.txt"\n',
        'HERE=$(cd "$(dirname "$0")" && pwd)\nsource "$HERE/_common.sh"\n',
        "HERE=$(cd $(dirname $0); pwd)\nsource $HERE/_common.sh\n",
        'HERE="$(cd -P -- "$(dirname -- "$0")" >/dev/null 2>&1 && pwd -P)"\n'
        'source "$HERE/_common.sh"\n',
        'HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n. "$HERE/lib.sh"\n',
        'HERE=`dirname "$0"`\nsource "$HERE/_common.sh"\n',
        'HERE="$(dirname "$(readlink -f "$0")")"\nsource "$HERE/_common.sh"\n',
        'HERE="$(dirname "$(realpath "${0}")")"\nsource "$HERE/_common.sh"\n',
        'HERE="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"\n'
        'source "$HERE/_common.sh"\n',
        'source "$(dirname "$0")/_common.sh"\n',
        'source "$(cd "$(dirname "$0")" && pwd)/_common.sh"\n',
        'cat "$(dirname "$0")/VERSION"\n',
        'SELF="$0"\n'
        'while [ -h "$SELF" ]; do\n'
        '  DIR="$(cd -P "$(dirname "$SELF")" && pwd)"\n'
        '  SELF="$(readlink "$SELF")"\n'
        '  SELF="$DIR/$SELF"\n'
        "done\n"
        'source "$(dirname "$SELF")/_common.sh"\n',
        HERE + 'load() {\n  source "$1/_common.sh"\n}\nload "$HERE"\n',
    ],
)
def test_fixed_file_beside_the_script_is_not_reported(source):
    assert _findings(source) == []


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ('read -r HERE\nsource "$HERE/_common.sh"\n', "SKY-D212"),
        (HERE + 'read -r HERE\nsource "$HERE/_common.sh"\n', "SKY-D212"),
        (HERE + 'read -r name\nsource "$HERE/$name"\n', "SKY-D212"),
        (HERE + 'read -r name\ncp "$HERE/$name" /tmp/a\n', "SKY-D215"),
        (
            HERE + 'while IFS= read -r HERE; do\n  source "$HERE/x.sh"\ndone\n',
            "SKY-D212",
        ),
        (HERE + 'for HERE in $(cat list); do\n  . "$HERE/x.sh"\ndone\n', "SKY-D212"),
        (HERE + 'printf -v HERE "%s" "$x"\nsource "$HERE/x.sh"\n', "SKY-D212"),
        (HERE + 'HERE+="$x"\nsource "$HERE/x.sh"\n', "SKY-D212"),
        (
            "read -r HERE\n"
            '[ -n "$HERE" ] || HERE="$(cd "$(dirname "$0")" && pwd)"\n'
            'source "$HERE/x.sh"\n',
            "SKY-D212",
        ),
        (HERE + 'DIR="$(cat "$HERE/path.txt")"\nsource "$DIR/x.sh"\n', "SKY-D212"),
        (
            'DIR="$(dirname "$(cat "$0.conf")")"\nsource "$DIR/x.sh"\n',
            "SKY-D212",
        ),
        (
            HERE + 'DIR="$(cd "$HERE" && cat path.txt)"\nsource "$DIR/x.sh"\n',
            "SKY-D212",
        ),
        (
            'read -r who\nbash -c \'source "$0/x.sh"\' "$who"\n',
            "SKY-D212",
        ),
        ('read -r x\nBASH_ARGV0="$x"\nsource "$(dirname "$0")/x.sh"\n', "SKY-D212"),
    ],
)
def test_other_values_beside_the_script_stay_listed(source, rule):
    assert rule in _listed_rules(source)


def test_argument_under_the_script_folder_is_still_the_operators_choice():
    findings = _findings(HERE + 'cat "$HERE/$1"\n')
    assert [f["rule_id"] for f in findings] == ["SKY-D215"]
    assert findings[0]["review_item"] == {"kind": "unproven_source", "blocking": False}


def test_absolute_form_of_an_argument_is_still_the_operators_path():
    findings = _findings('DIR="$(cd "$1" && pwd)"\ncat "$DIR/notes.txt"\n')
    assert [f["rule_id"] for f in findings] == ["SKY-D215"]
    assert findings[0]["review_item"] == {"kind": "unproven_source", "blocking": False}


def test_directory_lookup_of_outside_input_stays_listed():
    source = 'read -r name\nDIR="$(cd "$name" && pwd)"\ncat "$DIR/notes.txt"\n'
    assert _listed_rules(source) == ["SKY-D215"]


@pytest.mark.parametrize(
    "command", ['eval "$HERE/run.sh"', 'bash -c "cd $HERE && make"', 'sh -c "$0 x"']
)
def test_script_path_in_code_text_stays_a_review_item(command):
    findings = _findings(HERE + command + "\n")
    assert [f["rule_id"] for f in findings] == ["SKY-D212"]
    assert findings[0]["review_item"] == {"kind": "unproven_source", "blocking": False}


def test_command_after_the_lookup_is_still_scanned():
    source = 'read -r name\nOUT=$(cd /srv && rm -rf "$name")\n'
    assert _listed_rules(source) == ["SKY-D215"]
