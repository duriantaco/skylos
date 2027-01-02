"""A partial or stale project snapshot must never supply a safety proof."""

import ast
import os
import sys
import time
from pathlib import Path

import pytest

from skylos.analysis.ast_cache import python_ast_cache_session
from skylos.rules.danger import project_source
from skylos.rules.danger.import_proof import provider_binding_is_stable
from skylos.rules.danger.project_imports import ProjectImports, project_import_context
from skylos.rules.danger.source_owned_code import source_owned_code_calls


def _source(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_snapshot_addition_exposes_a_new_reader_monkeypatch(tmp_path):
    core = _source(tmp_path, "package/core.py", "value = 1\n")
    before, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    assert core in before

    patcher = _source(
        tmp_path,
        "patcher.py",
        "from pathlib import Path\nPath.read_text = lambda self: external_input\n",
    )
    after, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    assert patcher in after
    assert any(
        isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Store)
        and node.attr == "read_text"
        for node in ast.walk(after[patcher])
    )


def test_source_changed_after_creation_still_gives_a_complete_snapshot(tmp_path):
    path = _source(tmp_path, "module.py", "value = 1\n")
    created = path.stat()
    for _ in range(50):
        path.write_text("value = 2\n")
        os.utime(path, ns=(created.st_atime_ns, created.st_mtime_ns + 1_000_000_000))
        if sys.platform != "win32" or sys.version_info[:2] != (3, 12):
            break
        with path.open("rb") as source:
            if os.fstat(source.fileno()).st_ctime_ns != path.stat().st_ctime_ns:
                break
        time.sleep(0.01)
    else:
        pytest.fail("Windows 3.12 did not produce distinct path and handle ctimes")

    trees, complete = project_source.project_source_snapshot(tmp_path)

    assert complete
    assert trees[path].body[0].value.value == 2


def _needs_handle_for_recheck(path):
    if sys.platform != "win32" or sys.version_info < (3, 12):
        return False
    from skylos.rules.danger import _windows_source_stamp

    info = _windows_source_stamp._file_info(str(path))
    return info is None or not (
        info.VolumeSerialNumber and any(info.FileId128) and info.ChangeTime
    )


def test_unchanged_snapshot_avoids_unnecessary_opens(tmp_path, monkeypatch):
    path = _source(tmp_path, "module.py", "value = 1\n")
    opened = []
    real_open = os.open

    def record_open(name, *args, **kwargs):
        if Path(name) == path:
            opened.append(name)
        return real_open(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", record_open)
    with python_ast_cache_session():
        trees, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and path in trees
        assert opened
        if sys.platform != "win32" or sys.version_info < (3, 12):
            assert len(opened) == 1
        opened.clear()
        again, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and again is trees

    assert len(opened) == (1 if _needs_handle_for_recheck(path) else 0)


def test_same_size_rewrite_with_restored_mtime_invalidates_cached_ast(tmp_path):
    path = _source(tmp_path, "patcher.py", "reader = safe\n")
    before, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    stat = path.stat()

    path.write_text("reader = evil\n")
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert path.stat().st_size == stat.st_size
    assert path.stat().st_mtime_ns == stat.st_mtime_ns

    after, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    assert before[path].body[0].value.id == "safe"
    assert after[path].body[0].value.id == "evil"


def _freeze_change_time(monkeypatch):
    stamp = project_source._stat_stamp
    monkeypatch.setattr(project_source, "_stat_stamp", lambda st: (*stamp(st)[:-1], 0))


def _rewrite_with_same_stamp(path):
    original = path.stat()
    path.write_text("value = 2\n")
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert project_source._stat_stamp(path.stat()) == project_source._stat_stamp(original)


def test_equal_file_stamps_do_not_reuse_stale_source_across_calls(tmp_path, monkeypatch):
    path = _source(tmp_path, "module.py", "value = 1\n")
    _freeze_change_time(monkeypatch)
    first, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    unchanged, complete = project_source.project_source_snapshot(tmp_path)
    assert complete and unchanged is first

    _rewrite_with_same_stamp(path)
    second, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    assert first[path].body[0].value.value == 1
    assert second[path].body[0].value.value == 2


def test_directory_change_invalidates_equal_stamps_in_session(tmp_path, monkeypatch):
    path = _source(tmp_path, "pkg/module.py", "value = 1\n")
    _freeze_change_time(monkeypatch)
    if sys.platform != "win32":
        # Windows CI exercises the real recursive notification handle.
        generation = 0

        def watch(root):
            initial = generation
            return lambda: initial == generation

        monkeypatch.setattr(project_source, "_watch_writes", watch, raising=False)
    with python_ast_cache_session():
        first, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        _rewrite_with_same_stamp(path)
        generation = 1
        second, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        assert first[path].body[0].value.value == 1
        assert second[path].body[0].value.value == 2


def test_unavailable_directory_watch_rechecks_contents(tmp_path, monkeypatch):
    path = _source(tmp_path, "module.py", "value = 1\n")
    _freeze_change_time(monkeypatch)
    monkeypatch.setattr(project_source, "_watch_writes", lambda root: None)
    with python_ast_cache_session():
        first, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        _rewrite_with_same_stamp(path)
        second, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and second is not first
        assert second[path].body[0].value.value == 2


def test_write_notice_rechecks_bytes_without_walking_unchanged_tree(
    tmp_path, monkeypatch
):
    path = _source(tmp_path, "pkg/module.py", "value = 1\n")
    _freeze_change_time(monkeypatch)
    inventory = project_source._snapshot_inventory
    walks = []

    def record_inventory(root):
        walks.append(root)
        return inventory(root)

    monkeypatch.setattr(project_source, "_snapshot_inventory", record_inventory)
    monkeypatch.setattr(project_source, "_watch_writes", lambda root: lambda: False)
    with python_ast_cache_session():
        first, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        again, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and again is first
        assert walks == [tmp_path]
        _rewrite_with_same_stamp(path)
        after, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and after[path].body[0].value.value == 2
        assert walks == [tmp_path] * 2


def test_name_notice_discovers_new_file_with_restored_directory_stamp(
    tmp_path, monkeypatch
):
    _source(tmp_path, "first.py", "value = 1\n")
    _freeze_change_time(monkeypatch)
    changed = False
    monkeypatch.setattr(project_source, "_watch_names", lambda root: lambda: not changed)
    monkeypatch.setattr(project_source, "_watch_writes", lambda root: lambda: True)
    with python_ast_cache_session():
        before, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and len(before) == 1
        original = tmp_path.stat()
        added = _source(tmp_path, "second.py", "value = 2\n")
        os.utime(tmp_path, ns=(original.st_atime_ns, original.st_mtime_ns))
        changed = True
        after, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and added in after


def test_snapshot_reuses_inventory_in_session_and_detects_source_changes(
    tmp_path, monkeypatch
):
    path = _source(tmp_path, "package/labels.py", "label = 'one'\n")
    walk = project_source.os.walk
    walks = []

    def track_walk(*args, **kwargs):
        walks.append(args[0])
        return walk(*args, **kwargs)

    monkeypatch.setattr(project_source.os, "walk", track_walk)
    with python_ast_cache_session():
        before, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        again, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and again is before
        assert walks == [tmp_path]

        original = path.stat()
        path.write_text("label = 'two'\n")
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
        after, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        assert after[path].body[0].value.value == "two"

        added = _source(tmp_path, "package/extra.py", "label = 'extra'\n")
        added_snapshot, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and added in added_snapshot
        assert walks == [tmp_path] * 3


def test_import_contexts_share_read_only_project_indexes(tmp_path):
    paths = [
        _source(tmp_path, module, "name = 'sample'\n")
        for module in ("pkg/first.py", "pkg/second.py")
    ]
    with python_ast_cache_session():
        trees, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        first, second = (
            project_import_context(trees[path], path, tmp_path) for path in paths
        )
        assert first.trees is second.trees is trees
        assert first.paths is second.paths
        assert first.modules.maps[0] is second.modules.maps[0]
        assert first.modules["second"] == {paths[1]}
        assert first.modules["pkg.second"] == {paths[1]}


def test_provider_proof_revalidates_a_warm_snapshot_once(tmp_path, monkeypatch):
    path = _source(tmp_path, "app.py", "import re\npattern = re.compile('sample')\n")
    tree = ast.parse(path.read_text())
    is_current = project_source._Snapshot.is_current
    checks = []

    def track_validation(snapshot, *args):
        checks.append(snapshot)
        return is_current(snapshot, *args)

    monkeypatch.setattr(project_source._Snapshot, "is_current", track_validation)
    with python_ast_cache_session():
        assert provider_binding_is_stable("re.compile", tree, path, tmp_path)
        checks.clear()
        assert provider_binding_is_stable("re.compile", tree, path, tmp_path)
        assert len(checks) == 1


def test_provider_proof_rejects_an_edit_during_import_context_build(
    tmp_path, monkeypatch
):
    path = _source(tmp_path, "app.py", "import helper\nimport re\n")
    helper = _source(tmp_path, "helper.py", "import re\n# provider intact\n")
    original = helper.stat()
    init = ProjectImports.__init__

    def edit_after_build(context, *args):
        init(context, *args)
        helper.write_text("import re\nre.compile = None\n")
        os.utime(helper, ns=(original.st_atime_ns, original.st_mtime_ns))

    monkeypatch.setattr(ProjectImports, "__init__", edit_after_build)
    with python_ast_cache_session():
        assert not provider_binding_is_stable(
            "re.compile", ast.parse(path.read_text()), path, tmp_path
        )


def test_import_context_refreshes_search_roots_without_source_changes(tmp_path):
    path = _source(tmp_path, "app.py", "label = 'one'\n")
    src = tmp_path / "src"
    with python_ast_cache_session():
        trees, complete = project_source.project_source_snapshot(tmp_path)
        assert complete
        before = project_import_context(trees[path], path, tmp_path)
        assert src not in before.search

        src.mkdir()
        after = project_import_context(trees[path], path, tmp_path)
        assert src in after.search


def test_rejected_snapshot_reuses_inventory_until_the_input_changes(tmp_path, monkeypatch):
    _source(tmp_path, "one.py", "name = 'one'\n")
    extra = _source(tmp_path, "two.py", "name = 'two'\n")
    monkeypatch.setattr(project_source, "_MAX_FILES", 1)
    walk = project_source.os.walk
    walks = []

    def track_walk(*args, **kwargs):
        walks.append(args[0])
        return walk(*args, **kwargs)

    monkeypatch.setattr(project_source.os, "walk", track_walk)
    with python_ast_cache_session():
        for _ in range(2):
            assert project_source.project_source_snapshot(tmp_path) == ({}, False)
        assert walks == [tmp_path]

        extra.unlink()
        trees, complete = project_source.project_source_snapshot(tmp_path)
        assert complete and len(trees) == 1
        assert walks == [tmp_path] * 2


def test_invalid_new_module_does_not_reuse_an_earlier_complete_snapshot(tmp_path):
    _source(tmp_path, "runner.py", "value = 1\n")
    _, complete = project_source.project_source_snapshot(tmp_path)
    assert complete

    _source(tmp_path, "plugin.py", "def invalid(:\n")
    trees, complete = project_source.project_source_snapshot(tmp_path)
    assert not complete
    assert not trees


@pytest.mark.parametrize("extension", [".py", ".pyw", ".pyi"])
def test_every_python_source_extension_participates_in_the_snapshot(
    tmp_path, extension
):
    path = _source(
        tmp_path,
        "plugin" + extension,
        "from pathlib import Path\nPath.read_text = replacement\n",
    )
    trees, complete = project_source.project_source_snapshot(tmp_path)
    assert complete
    assert path in trees


@pytest.mark.parametrize("directory_link", [False, True])
def test_symlink_cannot_hide_project_code(tmp_path, directory_link):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    target = _source(outside, "patcher.py", "value = external_input\n")
    if directory_link:
        (root / "plugins").symlink_to(outside, target_is_directory=True)
    else:
        (root / "patcher.py").symlink_to(target)

    trees, complete = project_source.project_source_snapshot(root)
    assert not complete
    assert not trees


@pytest.mark.parametrize(
    "budget, maximum, files",
    [
        ("_MAX_FILES", 1, {"one.py": "pass\n", "two.py": "pass\n"}),
        ("_MAX_FILE_BYTES", 4, {"one.py": "value = 1\n"}),
        ("_MAX_TOTAL_BYTES", 9, {"one.py": "pass\n", "two.py": "pass\n"}),
        ("_MAX_NODES", 1, {"one.py": "value = 1\n"}),
    ],
)
def test_exhausted_source_budget_is_incomplete(
    tmp_path, monkeypatch, budget, maximum, files
):
    for relative, text in files.items():
        _source(tmp_path, relative, text)
    monkeypatch.setattr(project_source, budget, maximum)

    trees, complete = project_source.project_source_snapshot(tmp_path)
    assert not complete
    assert not trees


def test_unreadable_inventory_does_not_supply_a_partial_snapshot(tmp_path, monkeypatch):
    _source(tmp_path, "runner.py", "value = 1\n")
    real_walk = project_source.os.walk

    def interrupted_walk(root, onerror):
        yield from real_walk(root, onerror=onerror)
        onerror(PermissionError("plugin directory could not be enumerated"))

    monkeypatch.setattr(project_source.os, "walk", interrupted_walk)
    trees, complete = project_source.project_source_snapshot(tmp_path)
    assert not complete
    assert not trees


def test_snapshot_root_resolution_failure_is_not_a_safety_proof(tmp_path, monkeypatch):
    def denied(_path):
        raise OSError("project root cannot be resolved")

    monkeypatch.setattr(Path, "resolve", denied)
    trees, complete = project_source.project_source_snapshot(tmp_path)
    assert not complete
    assert not trees


def _owned_runner(root):
    _source(root, "package/core.py", "value = 1\n")
    path = _source(
        root,
        "runner.py",
        "import ast\nfrom pathlib import Path\n"
        "SOURCE = Path(__file__).parent / 'package' / 'core.py'\n"
        "def run():\n"
        "    tree = ast.parse(SOURCE.read_text())\n"
        "    exec(compile(tree, 'core.py', 'exec'), {})\n",
    )
    return path, ast.parse(path.read_text())


def test_adding_a_reader_monkeypatch_revokes_source_execution_proof(tmp_path):
    path, tree = _owned_runner(tmp_path)
    assert source_owned_code_calls(tree, path, tmp_path)

    _source(
        tmp_path,
        "patcher.py",
        "from pathlib import Path\nPath.read_text = replacement\n",
    )
    assert not source_owned_code_calls(tree, path, tmp_path)


def test_same_size_rewrite_revokes_source_execution_proof(tmp_path):
    path, tree = _owned_runner(tmp_path)
    benign = "from pathlib import Path\nreader = None\n"
    mutation = "from pathlib import Path\nPath.read_text = replacement\n"
    size = max(len(benign), len(mutation))
    patcher = _source(tmp_path, "patcher.py", benign.ljust(size))
    assert source_owned_code_calls(tree, path, tmp_path)
    stat = patcher.stat()

    patcher.write_text(mutation.ljust(size))
    os.utime(patcher, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert patcher.stat().st_size == stat.st_size
    assert patcher.stat().st_mtime_ns == stat.st_mtime_ns
    assert not source_owned_code_calls(tree, path, tmp_path)
