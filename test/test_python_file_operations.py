"""File operations that read, change or list a path chosen by a client."""

import json

import pytest

from skylos.analyzer import analyze

_HEAD = """from flask import Flask, request
from werkzeug.utils import secure_filename
import os.path
{imports}
app = Flask(__name__)
@app.route("/", methods=["POST"])
def view():
    name = request.args["name"]
    upload = request.files["file"]
"""


def _lines(tmp_path, imports, body):
    source = _HEAD.format(imports=imports)
    source += "".join(f"    {line}\n" for line in body.split("\n")) + '    return "ok"\n'
    (tmp_path / "views.py").write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))
    return [item["line"] for item in result.get("danger", []) if item["rule_id"] == "SKY-D215"]


@pytest.mark.parametrize(
    "imports, body",
    [
        ("from os import remove", 'remove("/srv/" + name)'),
        ("import os as system", 'system.remove("/srv/" + name)'),
        ("from shutil import rmtree", 'rmtree("/srv/" + name)'),
        ("from shutil import move as put", 'put("/a", "/srv/" + name)'),
        ("import json, os", 'os.listdir("/srv/" + name)'),
        ("import os", 'os.rename("/a", "/srv/" + name)'),
        ("import os", 'os.replace("/srv/" + name, "/a")'),
        ("import os", 'list(os.walk("/srv/" + name))'),
        ("import shutil", 'shutil.copyfile("/a", "/srv/" + name)'),
        ("import shutil", 'shutil.move(src="/a", dst="/srv/" + name)'),
        ("import gzip", 'gzip.open("/srv/" + name)'),
        ("import aiofiles", 'aiofiles.open("/srv/" + name)'),
        ("from pathlib import Path", 'list(Path("/srv/" + name).iterdir())'),
        ("from pathlib import Path", 'Path("/a").rename("/srv/" + name)'),
        ("", 'from os import remove\nremove("/srv/" + name)'),
    ],
)
def test_path_reaches_a_file_operation(tmp_path, imports, body):
    assert _lines(tmp_path, imports, body)


@pytest.mark.parametrize(
    "imports, body",
    [
        ("import shutil", 'shutil.move("/a", "/srv/" + secure_filename(name))'),
        ("import os", 'os.rename("/a", os.path.join("/srv", os.path.basename(name)))'),
        (
            "import os",
            'path = os.path.realpath("/srv/" + name)\nif not path.startswith("/srv/"):\n'
            '    return "no"\nos.rename("/a", path)',
        ),
        ("import os", 'os.listdir(f"/srv/{int(name)}")'),
        ("import os", 'for item in os.listdir("/a"):\n    os.rename("/a/" + item, "/b/" + item)'),
        ("from os import remove\ndef remove(value): pass", 'remove("/srv/" + name)'),
        ("import storage", "storage.open(name)"),
        ("import ast", "ast.walk(name)"),
        ("from pathlib import Path", 'str(Path("/a")).replace("a", name)'),
        ("import pandas", "pandas.DataFrame().rename(name)"),
    ],
)
def test_checked_paths_and_other_functions(tmp_path, imports, body):
    assert _lines(tmp_path, imports, body) == []


@pytest.mark.parametrize(
    "body",
    [
        'upload.save(os.path.join("/srv", upload.filename))',
        'upload.save(f"/srv/{upload.filename}")',
        'path = "/srv/" + upload.filename\nupload.save(path)',
        'upload.save(dst="/srv/" + upload.filename)',
        'for item in request.files.getlist("more"):\n    item.save("/srv/" + item.filename)',
        'item = request.files.get("other")\nitem.save("/srv/" + item.filename)',
    ],
)
def test_upload_saved_under_the_name_of_the_client(tmp_path, body):
    assert _lines(tmp_path, "", body)


@pytest.mark.parametrize(
    "imports, body",
    [
        ("", 'upload.save(os.path.join("/srv", secure_filename(upload.filename)))'),
        ("", 'upload.save(os.path.join("/srv", os.path.basename(upload.filename)))'),
        ("import uuid", 'upload.save(f"/srv/{uuid.uuid4().hex}.png")'),
        ("from models import Photo", "photo = Photo(name)\nphoto.save(name)"),
        (
            "",
            'path = os.path.realpath("/srv/" + upload.filename)\n'
            'if not path.startswith("/srv/"):\n    return "no"\nupload.save(path)',
        ),
    ],
)
def test_upload_saved_under_a_safe_name(tmp_path, imports, body):
    assert _lines(tmp_path, imports, body) == []


@pytest.mark.parametrize(
    "imports, body",
    [
        ("import os", "return list(os.walk(folder))"),
        ("import os", "return os.listdir(folder)"),
        ("import shutil", 'shutil.copy(folder, "/backup")'),
        ("from pathlib import Path", "return list(Path(folder).iterdir())"),
    ],
)
def test_listing_a_parameter_is_reported_only_when_request_data_is_seen(tmp_path, imports, body):
    source = f"{imports}\n\n\ndef scan(folder):\n    {body}\n"
    (tmp_path / "tools.py").write_text(source, encoding="utf-8")
    result = json.loads(analyze(str(tmp_path), enable_danger=True, conf=0))
    assert [item for item in result.get("danger", []) if item["rule_id"] == "SKY-D215"] == []
