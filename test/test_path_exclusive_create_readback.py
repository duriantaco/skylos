"""Exclusive creation protects that operation. Analyze each later open independently."""

import json
from pathlib import Path

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink

SYMLINK_RULES = {"SKY-D324", "SKY-D325"}


def _project(tmp_path: Path, source: str) -> Path:
    root = tmp_path / "proj"
    (root / ".git").mkdir(parents=True)
    assert write_text_no_symlink(root / "pyproject.toml", '[project]\nname = "proj"\n')
    assert write_text_no_symlink(root / "unpack.py", source)
    return root


def _reported_lines(tmp_path: Path, body: str) -> dict[str, list[int]]:
    source = (
        "import hashlib\n"
        "import os\n"
        "import shutil\n"
        "import sys\n"
        "import tarfile\n"
        "from pathlib import Path, PurePosixPath\n\n\n"
        "def unpack(archive, destination):\n"
        "    with tarfile.open(archive) as bundle:\n"
        "        for member in bundle:\n"
        "            parts = PurePosixPath(member.name).parts\n"
        "            if '..' in parts or PurePosixPath(member.name).is_absolute():\n"
        "                raise ValueError('unsafe member')\n"
        "            target = destination / member.name\n"
        f"{body}"
        "\n\n"
        "if __name__ == '__main__':\n"
        "    unpack(sys.argv[1], Path(sys.argv[2]))\n"
    )
    result = json.loads(analyze(str(_project(tmp_path, source)), enable_danger=True))
    lines: dict[str, list[int]] = {}
    for finding in result.get("danger") or []:
        if finding.get("rule_id") in SYMLINK_RULES and finding.get("symbol") == "unpack":
            lines.setdefault(finding["rule_id"], []).append(finding["line"])
    return lines


def test_reading_back_an_exclusively_created_file_is_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with bundle.extractfile(member) as stream, target.open('xb') as out:\n"
        "                shutil.copyfileobj(stream, out)\n"
        "            print(hashlib.sha256(target.read_bytes()).hexdigest())\n",
    )
    assert lines == {"SKY-D325": [18]}


def test_bounded_read_on_the_exclusive_handle_is_quiet(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with target.open('x+b') as out:\n"
        "                out.write(b'header')\n"
        "                out.seek(0)\n"
        "                print(out.read(16))\n",
    )
    assert lines == {}


def test_guarded_reopen_still_checks_read_size(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with target.open('xb') as out:\n"
        "                out.write(b'header')\n"
        "            if target.is_symlink():\n"
        "                raise ValueError('unexpected link')\n"
        "            with target.open('rb') as data:\n"
        "                print(data.read(16))\n"
        "            print(target.read_bytes())\n",
    )
    assert lines == {"SKY-D325": [22]}


def test_reopen_inside_the_exclusive_with_block_is_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with open(target, 'x') as out:\n"
        "                out.write('header')\n"
        "                print(target.read_text())\n",
    )
    assert lines == {"SKY-D325": [18]}


def test_os_open_exclusive_then_write_back_is_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
        "            os.close(fd)\n"
        "            target.write_bytes(bundle.extractfile(member).read())\n",
    )
    assert lines == {"SKY-D324": [18]}


def test_reading_back_after_a_truncating_create_is_still_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with bundle.extractfile(member) as stream, target.open('wb') as out:\n"
        "                shutil.copyfileobj(stream, out)\n"
        "            print(hashlib.sha256(target.read_bytes()).hexdigest())\n",
    )
    assert lines.get("SKY-D325") == [18]


def test_exclusive_create_on_one_branch_only_is_still_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            if member.size:\n"
        "                with target.open('xb') as out:\n"
        "                    shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            print(target.read_text())\n",
    )
    assert lines.get("SKY-D325") == [19]


def test_rebinding_after_the_exclusive_create_is_still_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with target.open('xb') as out:\n"
        "                shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            target = destination / (member.name + '.sum')\n"
        "            print(target.read_text())\n",
    )
    assert lines.get("SKY-D325") == [19]


def test_removing_or_moving_the_file_after_the_create_is_still_reported(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with target.open('xb') as out:\n"
        "                shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            if member.size > 10:\n"
        "                os.remove(target)\n"
        "            print(target.read_text())\n"
        "            with target.open('xb') as out:\n"
        "                shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            shutil.move(target, destination / 'old')\n"
        "            print(target.read_text())\n"
        "            with target.open('xb') as out:\n"
        "                shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            target.unlink()\n"
        "            print(target.read_text())\n",
    )
    assert lines.get("SKY-D325") == [20, 24, 28]


def test_logging_the_path_leaves_readback_checks_required(tmp_path):
    lines = _reported_lines(
        tmp_path,
        "            with target.open('xb') as out:\n"
        "                shutil.copyfileobj(bundle.extractfile(member), out)\n"
        "            print('wrote', target, os.path.getsize(target))\n"
        "            print(hashlib.sha256(target.read_bytes()).hexdigest())\n",
    )
    assert lines == {"SKY-D325": [19]}
