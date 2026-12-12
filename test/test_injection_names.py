"""SKY-D260: a name is judged apart from text. A disguised identifier is
reported on its own line, and an invisible character in a key or a dependency
name is reported even though one in a sentence is not."""

import pytest

from skylos.cicd.review import filter_findings_to_diff
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.security.injection_scanner import scan_file

ZW, BOM = "\u200b", "\ufeff"
A = "а"
LIST = [f"p{A}y{word}" for word in ("pal", "ment", "day", "out", "roll", "back")]


def _scan(tmp_path, name, content):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    assert write_text_no_symlink(path, content, encoding="utf-8")
    return scan_file(path, scan_path=name)


def _lines(findings, kind):
    return [item["line"] for item in findings if item["type"] == kind]


def test_each_disguised_identifier_is_reported_on_its_own_line(tmp_path):
    source = "".join(f"is_{A}dmin_{n} = {n}\n" for n in range(12))
    findings = _scan(tmp_path, "app.py", source)
    assert _lines(findings, "mixed_script") == list(range(1, 13))


@pytest.mark.parametrize(
    "listed",
    [
        "".join(f"# {word}\n" for word in LIST),
        "WORDS = [\n" + "".join(f'    "{word}",\n' for word in LIST) + "]\n",
        'WORDS = """\n' + "".join(f"{word}\n" for word in LIST) + '"""\n',
    ],
    ids=["comments", "strings", "long_string"],
)
def test_identifier_beside_a_word_list_is_seen_by_a_diff(tmp_path, listed):
    source = f"{listed}if user.is_{A}dmin:\n    grant()\n"
    line = source.split("\n").index(f"if user.is_{A}dmin:") + 1
    findings = _scan(tmp_path, "app.py", source)
    assert len(_lines(findings, "mixed_script")) == 2
    for item in findings:
        item["file"] = str(tmp_path / "app.py")
    changed = [{"file": "app.py", "start": line, "end": line}]
    kept = filter_findings_to_diff(findings, changed, project_root=str(tmp_path))
    assert _lines(kept, "mixed_script") == [line]


@pytest.mark.parametrize(
    "source",
    [
        "".join(f"x = 1  # {word}\n" for word in LIST),
        "TABLE = {\n" + "".join(f'    "{word}": "pay",\n' for word in LIST) + "}\n",
        "def check(text):\n"
        + "".join(f'    assert text != "{word}"\n' for word in LIST),
    ],
    ids=["comments", "table", "compared_strings"],
)
def test_word_list_in_code_is_one_finding(tmp_path, source):
    findings = _scan(tmp_path, "words.py", source)
    assert len(_lines(findings, "mixed_script")) == 1
    assert "5 more lines" in findings[0]["message"]


def test_line_numbers_hold_after_a_form_feed(tmp_path):
    source = f"x = 1\n\f\nis_{A}dmin = 2\n"
    assert _lines(_scan(tmp_path, "app.py", source), "mixed_script") == [3]


@pytest.mark.parametrize(
    "name,content",
    [
        ("data/feed.json", f'{{"rows": [{{"name{ZW}": "x"}}]}}\n'),
        ("data/feed.json", f'{{"id{BOM}": 4}}\n'),
        ("tsconfig.json", f'{{\n  // checks\n  "strict{ZW}": true\n}}\n'),
        ("package.json", f'{{"dependencies": {{"left-pad{ZW}": "1.0.0"}}}}\n'),
        ("package.json", f'{{"scripts": {{"test{ZW}": "jest"}}}}\n'),
        ("manifest.json", f'{{"requirements": ["requests{ZW}==2.0"]}}\n'),
        ("config.yaml", f"server:\n  debug{ZW}: true\n"),
        ("config.yml", f'"debug{ZW}": true\n'),
        ("config.yaml", f"rows:\n  - {{debug{ZW}: true}}\n"),
        ("environment.yml", f"dependencies:\n  - numpy{ZW}=1.2\n"),
        ("environment.yml", f"dependencies:\n  - pip:\n      - numpy{ZW}\n"),
        ("pyproject.toml", f'[project]\ndependencies = ["requests{ZW}>=2"]\n'),
        (
            "pyproject.toml",
            f'[project.optional-dependencies]\ndev = [\n  "pytest{ZW}",\n]\n',
        ),
        ("pyproject.toml", f'[build-system]\nrequires = ["hatchling{ZW}"]\n'),
        ("settings.toml", f'"debug{ZW}" = true\n'),
        ("requirements.txt", f"requests{ZW}==2.0\n"),
        ("requirements-dev.txt", f"pytest\nrequests{ZW}\n"),
        ("requirements/base.txt", f"uvicorn[standard]{ZW}>=0.2\n"),
    ],
)
def test_invisible_character_in_a_name_is_reported(tmp_path, name, content):
    assert len(_lines(_scan(tmp_path, name, content), "hidden_char")) == 1


@pytest.mark.parametrize(
    "name,content",
    [
        ("data/feed.json", f'{{"name": "x{ZW}", "note": "Read this:{ZW} now"}}\n'),
        ("data/feed.json", f'{{"note": "say \\"name{ZW}\\": x"}}\n'),
        ("package.json", f'{{"description": "Pads a string{ZW}"}}\n'),
        ("config.yaml", f"title: Hello{ZW}\n"),
        ("config.yaml", f"text: |\n  Note{ZW}: read this\n"),
        ("config.yaml", f"debug: true  # checked{ZW}: yes\n"),
        ("config.yaml", f"dependencies: You need Python{ZW} first.\n"),
        ("chart.yaml", f"{{{{ if .Values.on }}}}\ntitle: Hello{ZW}\n"),
        ("pyproject.toml", f'[project]\ndescription = "Reads feeds{ZW}"\n'),
        (
            "pyproject.toml",
            f'[project]\ndependencies = [\n  "requests",  # kept{ZW} for now\n]\n',
        ),
        ("requirements.txt", f"requests==2.0  # needed{ZW} by the client\n"),
        ("requirements.txt", f"You need a machine{ZW} with 4 GB.\n"),
        ("notes.txt", f"requests{ZW}\n"),
    ],
)
def test_one_invisible_character_in_text_is_quiet(tmp_path, name, content):
    assert _lines(_scan(tmp_path, name, content), "hidden_char") == []
