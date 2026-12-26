"""A scan that sees less of a project must not report live methods as unused.

A partial scan cannot prove that a method is dead. It still sees the receivers
that keep a method alive, so it keeps every method the full scan keeps.
"""

import json
import textwrap

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.deadcode import reachability

SAME_NAMED_METHODS = """
    class Csv:
        def rows(self):
            return ["csv"]

    class Xls:
        def rows(self):
            return ["xls"]

        def never_called(self):
            return 0

    class OldJson:
        def dump(self):
            return "{}"

    class OldYaml:
        def dump(self):
            return "-"

    def export(source):
        return source.rows()

    def old_export(source):
        return source.dump()

    print(export(Csv()), export(Xls()))
"""
LIVE = {"main.Csv.rows", "main.Xls.rows"}
DEAD = {
    "main.Xls.never_called",
    "main.OldJson.dump",
    "main.OldYaml.dump",
    "main.old_export",
}


def _write(path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, textwrap.dedent(source).lstrip())


def _scan(path, **options):
    options.setdefault("grep_verify", False)
    return json.loads(analyze(str(path.resolve()), trace_file=False, **options))


def _unused(result):
    """Every reported function and method, including those under a dead class."""
    return {
        item["qualified_name"]
        for item in result["dead_code_evidence"]["symbols"]
        if item["kind"] in {"function", "method"}
        and item["classification"] in {"dead", "likely_dead"}
    }


def _project(root):
    _write(root / "pyproject.toml", '[project]\nname = "demo"\nversion = "0"\n')
    _write(root / "src" / "main.py", SAME_NAMED_METHODS)
    _write(root / "run.py", "print('ready')\n")
    return root


@pytest.mark.parametrize("scope", ["full", "excluded", "subdirectory", "file"])
def test_partial_scan_keeps_live_same_named_methods(tmp_path, scope):
    root = _project(tmp_path)
    target, options = {
        "full": (root, {}),
        "excluded": (root, {"exclude_folders": ["legacy"]}),
        "subdirectory": (root / "src", {}),
        "file": (root / "src" / "main.py", {}),
    }[scope]

    unused = _unused(_scan(target, **options))

    assert not unused & LIVE
    assert unused & DEAD == DEAD


def test_unparsable_neighbour_keeps_live_same_named_methods(tmp_path):
    root = _project(tmp_path)
    _write(root / "broken.py", "def broken(:\n")

    result = _scan(root)

    assert result["analysis_errors"]
    assert not _unused(result) & LIVE
    assert _unused(result) & DEAD == DEAD


def test_partial_scan_keeps_what_live_methods_call(tmp_path):
    _write(
        tmp_path / "main.py",
        """
        def read_csv():
            return ["csv"]

        def read_xls():
            return ["xls"]

        class Csv:
            def rows(self):
                return read_csv()

        class Xls:
            def rows(self):
                return read_xls()

        def export(source):
            return source.rows()

        print(export(Csv()), export(Xls()))
        """,
    )

    assert not _unused(_scan(tmp_path, exclude_folders=["legacy"]))


@pytest.mark.parametrize("excluded", [None, ["legacy"]])
def test_receiver_in_dead_code_keeps_nothing(tmp_path, excluded):
    _write(
        tmp_path / "main.py",
        """
        class Csv:
            def rows(self):
                return ["csv"]

        class Xls:
            def rows(self):
                return ["xls"]

        def old_export(source):
            return source.rows()

        def old_main():
            return old_export(Csv()), old_export(Xls())

        print("ready")
        """,
    )

    unused = _unused(_scan(tmp_path, exclude_folders=excluded))

    assert {"main.old_main", *LIVE} <= unused


def test_partial_scan_reports_no_method_the_full_scan_keeps(tmp_path):
    root = _project(tmp_path)

    partial = _unused(_scan(root, exclude_folders=["legacy"]))

    assert partial <= _unused(_scan(root))


def test_partial_scan_ignores_names_in_excluded_folders(tmp_path):
    _write(
        tmp_path / "main.py",
        """
        import sys

        class Csv:
            def rows(self):
                return ["csv"]

        class Xls:
            def rows(self):
                return ["xls"]

        def stale():
            return 1

        print(getattr(Csv(), sys.argv[1]))
        """,
    )
    _write(tmp_path / "legacy" / "names.json", '{"handler": "stale"}\n')
    _write(
        tmp_path / "legacy" / "guide.md",
        "<!-- [[[cog\nfrom main import stale\n]]] -->\n",
    )

    unused = _unused(_scan(tmp_path, exclude_folders=["legacy"]))

    assert "main.stale" in unused
    assert "main.Csv.rows" not in unused


def test_partial_scan_keeps_methods_named_in_scanned_data(tmp_path):
    _write(
        tmp_path / "main.py",
        """
        import json

        def on_open():
            return "open"

        def on_close():
            return "close"

        for name in json.load(open("hooks.json")):
            print(globals()[name]())
        """,
    )
    _write(tmp_path / "hooks.json", '["on_open"]\n')

    unused = _unused(_scan(tmp_path, exclude_folders=["legacy"]))

    assert "main.on_open" not in unused


def test_lookup_on_a_module_does_not_keep_its_unused_functions(tmp_path):
    _write(
        tmp_path / "server.py",
        """
        import sys

        def convert(rows):
            return list(rows)

        def shared():
            return 1

        def stale():
            return stale_helper()

        def stale_helper():
            return 2

        class Csv:
            def rows(self):
                return convert(["csv"])

        class Xls:
            def rows(self):
                return convert(["xls"])

        def export(source):
            return source.rows()

        __all__ = [name for name in globals() if not name.startswith("__")]
        print(export(Csv()), export(Xls()))
        """,
    )
    _write(tmp_path / "tools.py", "from server import *\n\nprint(shared())\n")
    _write(
        tmp_path / "probe.py",
        "import sys\nimport server\n\nprint(getattr(server, sys.argv[1])())\n",
    )

    unused = _unused(_scan(tmp_path, exclude_folders=["legacy"]))

    assert unused == {"server.stale", "server.stale_helper"}


def test_partial_scan_keeps_functions_that_fit_a_computed_name(tmp_path):
    _write(
        tmp_path / "hooks.py",
        """
        def on_open():
            return "open"

        def stale():
            return 1
        """,
    )
    _write(
        tmp_path / "main.py",
        """
        import sys

        import hooks

        def run_open():
            return "open"

        def stale():
            return 1

        name = "run_" + sys.argv[1]
        print(globals()[name](), getattr(hooks, f"on_{sys.argv[1]}")())
        """,
    )

    unused = _unused(_scan(tmp_path, exclude_folders=["legacy"]))

    assert unused == {"hooks.stale", "main.stale"}


def test_single_file_scan_reads_no_neighbouring_documents(tmp_path, monkeypatch):
    root = _project(tmp_path)
    walks = []
    monkeypatch.setattr(
        reachability,
        "discover_source_files",
        lambda *args, **kwargs: walks.append(args) or [],
    )

    _scan(root / "src" / "main.py")

    assert not walks
