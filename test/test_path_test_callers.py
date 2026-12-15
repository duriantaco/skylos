"""Data a test downloads says nothing about who controls a path in the program
the test exercises. The program's own callers still do."""

import json

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink

PATH_RULES = {"SKY-D215", "SKY-D324", "SKY-D325"}
READER = "def status(path):\n    return _read(path)\n\n\ndef _read(path):\n    with open(path, 'rb') as stream:\n        return stream.read()\n"
DOWNLOAD = (
    "import json\nimport unittest\nfrom urllib.request import urlopen\n\n"
    "from pkg.reader import status\n\n\n"
    "class ReleaseTests(unittest.TestCase):\n"
    "    def test_release(self):\n"
    "        with urlopen('https://example.invalid/releases') as reply:\n"
    "            names = json.load(reply)\n"
    "        for name in names:\n"
    "            self.assertTrue(status(name))\n"
)


def _reported(tmp_path, files):
    (tmp_path / ".git").mkdir()
    for name, content in {"pyproject.toml": '[project]\nname="pkg"\n', **files}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        assert write_text_no_symlink(path, content, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), enable_danger=True))
    return {
        (row["rule_id"], row["file"].rsplit("/", 1)[-1])
        for row in result.get("danger", [])
        if row["rule_id"] in PATH_RULES
    }


@pytest.mark.parametrize("name", ["tests/test_release.py", "test_release.py"])
def test_download_in_a_test_is_not_program_input(tmp_path, name):
    assert _reported(tmp_path, {"pkg/reader.py": READER, name: DOWNLOAD}) == set()


def test_download_in_the_program_stays_reported_beside_the_test(tmp_path):
    fetch = (
        "from urllib.request import urlopen\n\nfrom pkg.reader import status\n\n\n"
        "def latest():\n"
        "    name = urlopen('https://example.invalid/latest').read().decode()\n"
        "    return status(name)\n"
    )
    found = _reported(
        tmp_path,
        {"pkg/reader.py": READER, "pkg/fetch.py": fetch, "tests/test_release.py": DOWNLOAD},
    )
    assert ("SKY-D215", "reader.py") in found


def test_a_test_like_name_without_tests_is_program_code(tmp_path):
    program = (
        DOWNLOAD.replace("import unittest\n", "")
        .replace("(unittest.TestCase)", "")
        .replace("def test_release", "def run")
        .replace("self.assertTrue(status(name))", "print(status(name))")
        .replace("class ReleaseTests", "class Release")
    )
    found = _reported(tmp_path, {"pkg/reader.py": READER, "pkg/smoke_test.py": program})
    assert ("SKY-D215", "reader.py") in found


RENDERER = (
    "from pathlib import Path\n\n\nclass Renderer:\n"
    "    def render(self, output: Path) -> None:\n        output.write_bytes(b'')\n"
)
TMP_TEST = (
    "from pathlib import Path\n\nfrom pkg.render import Renderer\n\n\n"
    "def test_render():\n    Renderer().render(Path('/tmp/out.bin'))\n"
)


def _program_writes_to(path_expression):
    return (
        "import tempfile\nfrom pathlib import Path\n\nfrom pkg.render import Renderer\n\n\n"
        f"def main():\n    Renderer().render({path_expression})\n"
    )


@pytest.mark.parametrize(
    ("test_path", "test_source"),
    [
        ("tests/test_render.py", TMP_TEST),
        (
            "tests with spaces/test_render.py",
            "import tempfile\n" + TMP_TEST.replace(
                "Path('/tmp/out.bin')", "Path(tempfile.gettempdir()) / 'out.bin'"
            ),
        ),
    ],
)
def test_a_temp_path_only_a_test_passes_is_not_the_programs_location(
    tmp_path, test_path, test_source
):
    files = {
        "pkg/render.py": RENDERER,
        "pkg/cli.py": _program_writes_to("Path('./out.bin')"),
        test_path: test_source,
    }
    assert ("SKY-D324", "render.py") not in _reported(tmp_path, files)


@pytest.mark.parametrize(
    "location", ["Path('/tmp/out.bin')", "Path(tempfile.gettempdir()) / 'out.bin'"]
)
def test_a_program_writing_to_shared_temp_stays_reported_beside_the_test(tmp_path, location):
    files = {
        "pkg/render.py": RENDERER,
        "pkg/cli.py": _program_writes_to(location),
        "tests/test_render.py": TMP_TEST,
    }
    assert ("SKY-D324", "render.py") in _reported(tmp_path, files)


def test_many_test_callers_do_not_evict_program_shared_temp_write(tmp_path):
    many_tests = (
        "from pathlib import Path\nfrom pkg.render import Renderer\n"
        "def test_1(): Renderer().render(Path('/tmp/t1.bin'))\n"
        "def test_2(): Renderer().render(Path('/tmp/t2.bin'))\n"
        "def test_3(): Renderer().render(Path('/tmp/t3.bin'))\n"
        "def test_4(): Renderer().render(Path('/tmp/t4.bin'))\n"
    )
    files = {
        "pkg/render.py": RENDERER,
        "zz_pkg/cli.py": _program_writes_to("Path('/tmp/prod.bin')"),
        "tests/test_render.py": many_tests,
    }
    assert ("SKY-D324", "render.py") in _reported(tmp_path, files)


def test_test_uuid_path_does_not_suppress_program_predictable_shared_temp(tmp_path):
    uuid_test = (
        "import uuid\nfrom pathlib import Path\nfrom pkg.render import Renderer\n"
        "def test_u(): Renderer().render(Path(f'/tmp/{uuid.uuid4()}.bin'))\n"
    )
    files = {
        "pkg/render.py": RENDERER,
        "pkg/cli.py": _program_writes_to("Path('/tmp/prod.bin')"),
        "tests/test_render.py": uuid_test,
    }
    assert ("SKY-D324", "render.py") in _reported(tmp_path, files)
