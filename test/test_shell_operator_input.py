"""Shell values that only the operator chooses, and the script's own functions.

The script's command-line arguments stay an unlisted review item. Standard
input, file contents and program output stay listed, also when they pass
through a function the script defines on one line, calls inside ``$(...)``,
or that only prints the text it is given.
"""

from skylos.reporting.listing import is_unproven_source_review
from skylos.visitors.languages.shell.danger import scan_danger

HERE = '#!/usr/bin/env bash\nHERE="$(cd "$(dirname "$0")" && pwd)"\n'


def _rows(source: str, rule: str = "SKY-D215") -> list[tuple[int, str]]:
    return [
        (f["line"], "review" if is_unproven_source_review(f) else "listed")
        for f in scan_danger("tool.sh", source)
        if f["rule_id"] == rule
    ]


def test_a_word_read_inside_quoted_text_binds_no_variable():
    source = HERE + 'OUT="$HERE/out"\nsay "please read OUT first"\ncat "$OUT/log"\n'
    assert _rows(source) == []


def test_a_read_command_still_replaces_the_script_folder():
    source = (
        HERE
        + 'OUT="$HERE/out"\nwhile IFS= read -r OUT; do\n  cat "$OUT/log"\ndone < list.txt\n'
    )
    assert _rows(source) == [(5, "listed")]


def test_one_line_function_gets_the_data_its_callers_pass():
    wipe = '#!/usr/bin/env bash\nwipe() { rm -rf "$1"; }\n'
    assert _rows(wipe + 'read -r dir\nwipe "/srv/$dir"\n') == [(2, "listed")]
    assert _rows(wipe + "wipe /srv/cache\n") == []
    assert _rows(wipe + 'wipe "/srv/$1"\n') == [(2, "review")]


def test_uncalled_one_line_function_is_a_library_entry_point():
    assert _rows('wipe() { rm -rf "$1"; }\n') == [(1, "listed")]


def test_function_called_inside_a_substitution_is_called():
    size = '#!/usr/bin/env bash\nsize_of() { wc -c < "$1"; }\n'
    assert _rows(size + 'for f in a b; do n="$(size_of "$f")"; done\n') == []
    assert _rows(size + 'read -r f\nn="$(size_of "$f")"\n') == [(2, "listed")]


def test_function_that_only_prints_passes_on_the_arguments_source():
    helper = (
        "#!/usr/bin/env bash\n"
        'die() { echo "error: $*" >&2; exit 1; }\n'
        'entry() { [ -f "/srv/$1.md" ] || die "no entry $1"; echo "/srv/$1.md"; }\n'
    )
    assert _rows(helper + 'cat "$(entry "$1")"\n') == [(4, "review")]
    assert _rows(helper + 'read -r id\ncat "$(entry "$id")"\n') == [(5, "listed")]


def test_function_that_reads_a_file_still_derives_new_data():
    helper = '#!/usr/bin/env bash\nentry() { cat "/etc/map/$1"; }\n'
    assert _rows(helper + 'cat "$(entry "$1")"\n') == [(2, "review"), (3, "listed")]


def test_function_printing_a_tainted_variable_still_derives_new_data():
    helper = '#!/usr/bin/env bash\nread -r prefix\nshow() { echo "$prefix/$1"; }\n'
    assert _rows(helper + 'cat "$(show "$1")"\n') == [(4, "listed")]
    wrapped = helper + 'entry() { "show" "$1"; }\n'
    assert _rows(wrapped + 'cat "$(entry "$1")"\n') == [(5, "listed")]


def test_curl_output_from_an_argument_stays_listed():
    source = '#!/usr/bin/env bash\nname="$(curl -fsS "$1")"\nrm -rf "/srv/$name"\n'
    assert _rows(source) == [(3, "listed")]


def test_substitution_call_from_an_uncalled_function_leaves_a_library_entry():
    library = (
        "#!/usr/bin/env bash\n"
        'latest() { curl -fsS "$1"; }\n'
        'download() { v="$(latest "$1")"; echo "$v"; }\n'
    )
    assert _rows(library, "SKY-D216") == [(2, "listed")]
    assert _rows(library + "download pkg\n", "SKY-D216") == []


def test_literal_command_substitution_leaves_a_library_entry():
    header = 'read_file() { cat "$1"; }\n'
    assert _rows(header + "echo '$(read_file sample.txt)'\n") == [(1, "listed")]
    assert _rows(header + 'echo "\\$(read_file sample.txt)"\n') == [(1, "listed")]
    assert _rows(header + 'echo "$(read_file sample.txt)"\n') == []
    assert _rows(header + "n=$(read_file sample.txt; printf ok)\n") == []


def test_a_user_defined_printer_can_read_new_data():
    source = 'echo() { cat "$1"; }\nentry() { echo "$1"; }\ncat "$(entry "$1")"\n'
    assert _rows(source) == [(1, "review"), (3, "listed")]


def test_direct_call_from_uncalled_library_function_leaves_callee_reported():
    library = (
        "#!/usr/bin/env bash\n"
        'latest() { curl -fsS "$1"; }\n'
        'download() { latest "$1"; }\n'
    )
    assert _rows(library, "SKY-D216") == [(2, "listed")]
    assert _rows(library + "download https://example.com\n", "SKY-D216") == []


def test_pipeline_inside_printer_helper_stays_listed():
    source = (
        "#!/usr/bin/env bash\n"
        'entry() { true | cat "/etc/map/$1"; }\n'
        'cat "$(entry "$1")"\n'
    )
    assert _rows(source) == [(3, "listed")]


def test_quoted_binding_target_and_ansi_c_quote_still_bind_variable():
    quoted = HERE + 'OUT="$HERE/out"\nwhile IFS= read -r "OUT"; do\n  cat "$OUT/log"\ndone < list.txt\n'
    oneline = HERE + 'OUT="$HERE/out"\nwhile IFS= read -r "OUT"; do cat "$OUT/log"; done < list.txt\n'
    ansi = HERE + "OUT=\"$HERE/out\"\nwhile IFS=$'\\'' read -r OUT; do\n  cat \"$OUT/log\"\ndone < list.txt\n"
    assert _rows(quoted) == [(5, "listed")]
    assert _rows(oneline) == [(4, "listed")]
    assert _rows(ansi) == [(5, "listed")]


def test_inline_brace_group_inside_function_preserves_scope():
    source = (
        "#!/usr/bin/env bash\n"
        "wipe() {\n"
        '  [ -n "$1" ] || { echo err; return 1; }\n'
        '  rm -rf "$1"\n'
        "}\n"
        "read -r dir\n"
        'wipe "/srv/$dir"\n'
    )
    assert _rows(source) == [(4, "listed")]
