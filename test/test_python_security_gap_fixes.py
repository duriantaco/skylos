import ast
import json
import textwrap

from skylos.rules.danger.danger import scan_ctx
from skylos.rules.danger.danger_web import xss_flow
from skylos.rules.secret_credentials import scan_credential_records
from skylos.rules.secret_key_material import scan_private_jwk_objects


def _write(root, rel_path, content):
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return path


def test_archive_extractall_rejects_bag_of_tokens_and_backslash_mismatch(tmp_path):
    p = _write(
        tmp_path,
        "archives.py",
        """
        import os
        import tarfile
        from pathlib import Path

        def normpath_only_bypass(archive_path, dest):
            dest = os.path.normpath(dest)
            with tarfile.open(archive_path) as tf:
                tf.extractall(dest)

        def missing_hardlink_check(archive_path, dest):
            with tarfile.open(archive_path) as tf:
                for member in tf.getmembers():
                    if member.issym() or Path(member.name).is_absolute() or ".." in Path(member.name).parts:
                        raise ValueError("bad")
                tf.extractall(dest)

        def backslash_normalization_mismatch(archive_path, dest):
            with tarfile.open(archive_path) as tf:
                for member in tf.getmembers():
                    norm = Path(member.name.replace("\\\\", "/"))
                    if member.issym() or member.islnk() or norm.is_absolute() or ".." in norm.parts:
                        raise ValueError("bad")
                tf.extractall(dest)

        def valid_member_guard(archive_path, dest):
            with tarfile.open(archive_path) as tf:
                for member in tf.getmembers():
                    p = Path(member.name)
                    if member.issym() or member.islnk() or p.is_absolute() or ".." in p.parts:
                        raise ValueError("bad")
                tf.extractall(dest)
        """,
    )
    findings = scan_ctx(tmp_path, [p])
    d326_lines = sorted(f["line"] for f in findings if f["rule_id"] == "SKY-D326")
    assert d326_lines == [8, 15, 23]


def test_archive_audit_loop_does_not_prove_member_rejection(tmp_path):
    source = _write(
        tmp_path,
        "archive_reports.py",
        """
        import tarfile
        from pathlib import Path

        def report_and_extract(archive_path, dest):
            results = []
            with tarfile.open(archive_path) as archive:
                for member in archive.getmembers():
                    path = Path(member.name)
                    results.append((
                        member.issym(), member.islnk(), path.is_absolute(),
                        ".." in path.parts,
                    ))
                archive.extractall(dest)
            return results
        """,
    )
    assert [
        finding["symbol"] for finding in scan_ctx(tmp_path, [source])
        if finding["rule_id"] == "SKY-D326"
    ] == ["report_and_extract"]


def test_xss_safe_ascii_encoders_are_clean(tmp_path):
    code = textwrap.dedent(
        """
        import base64
        import hashlib

        def render_safe_img(raw_bytes, user):
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            digest = hashlib.sha256(user.encode()).hexdigest()
            return f'<img data-id="{digest}" src="data:image/png;base64,{b64}">'

        def render_unsafe(user):
            return f"<div>{user}</div>"
        """
    ).lstrip()
    findings = []
    xss_flow.scan(ast.parse(code), str(tmp_path / "views.py"), findings)
    d228_lines = [f["line"] for f in findings if f["rule_id"] == "SKY-D228"]
    assert d228_lines == [10]


def test_xss_ascii_encoder_requires_native_receiver_and_alphabet(tmp_path):
    code = textwrap.dedent(
        """
        import base64

        def render_method(value):
            return f"<span>{value.hexdigest()}</span>"

        def render_alphabet(raw, alphabet):
            value = base64.b64encode(raw, altchars=alphabet).decode("ascii")
            return f"<span>{value}</span>"
        """
    ).lstrip()
    findings = []
    xss_flow.scan(ast.parse(code), str(tmp_path / "views.py"), findings)
    assert [
        finding["symbol"] for finding in findings
        if finding["rule_id"] == "SKY-D228"
    ] == ["render_method", "render_alphabet"]


def test_dictionary_lookup_requires_proven_constant_values(tmp_path):
    source = _write(
        tmp_path,
        "catalog.py",
        """
        import os
        from flask import Flask, request
        from preferences import configure_pages

        app = Flask(__name__)

        @app.get("/defaults")
        def defaults():
            pages = {"/": "welcome.txt"}
            name = pages.get(request.args["page"], "welcome.txt")
            with open(os.path.join("/srv/support", name), "rb") as stream:
                return stream.read()

        @app.get("/fallback")
        def request_fallback():
            pages = {"/": "welcome.txt"}
            name = pages.get(request.args["page"], request.args["fallback"])
            with open(os.path.join("/srv/support", name), "rb") as stream:
                return stream.read()

        @app.get("/configured")
        def configured():
            pages = {"/": "welcome.txt"}
            alias = pages
            configure_pages(alias)
            name = pages.get(request.args["page"])
            with open(os.path.join("/srv/support", name), "rb") as stream:
                return stream.read()
        """,
    )
    assert {
        item["symbol"] for item in scan_ctx(tmp_path, [source])
        if item["rule_id"] == "SKY-D215"
    } == {"request_fallback", "configured"}


def test_direct_archive_import_keeps_d326_visible(tmp_path):
    source = _write(
        tmp_path,
        "archive_reader.py",
        """
        from shutil import unpack_archive as unpack

        def restore(archive_path, target):
            unpack(archive_path, target)
        """,
    )
    assert [
        item["symbol"] for item in scan_ctx(tmp_path, [source])
        if item["rule_id"] == "SKY-D326"
    ] == ["restore"]


def test_urllib_urlretrieve_covered_for_url_scheme_and_ssrf(tmp_path):
    p = _write(
        tmp_path,
        "fetch.py",
        """
        import urllib.request
        from urllib.request import urlretrieve
        from flask import Flask, abort, request

        app = Flask(__name__)

        @app.route("/fetch")
        def fetch():
            url = request.args["url"]
            urllib.request.urlretrieve(url, "/tmp/out.bin")
            return "ok"

        @app.route("/https")
        def fetch_https():
            url = request.args["url"]
            if not url.startswith("https://"):
                abort(400)
            urlretrieve(url, "/tmp/out.bin")
            return "ok"

        def download(url):
            urlretrieve(url=url, filename="/tmp/dl.bin")

        def fetch_fixed():
            urllib.request.urlretrieve("https://example.com/a.bin", "/tmp/a.bin")
        """,
    )
    by_rule = {(f["rule_id"], f["line"]) for f in scan_ctx(tmp_path, [p])}
    assert ("SKY-D218", 10) in by_rule
    assert ("SKY-D216", 10) in by_rule
    assert ("SKY-D218", 18) not in by_rule
    assert ("SKY-D216", 18) in by_rule
    assert ("SKY-D218", 22) in by_rule
    assert not {("SKY-D218", 25), ("SKY-D216", 25)} & by_rule


def test_large_numeric_vocab_json_does_not_trigger_secret_record_limits(monkeypatch):
    import skylos.rules.secret_credentials as creds

    monkeypatch.setattr(creds, "MAX_RECORD_TEXT", 64)
    vocab = json.dumps(
        {"Asia": 48231, "asian": 48232, "kty": 91827, "d": 67, "private_key": 999, "token": 1}
    )
    assert len(vocab) > 64
    assert scan_credential_records(vocab, file_kind="vocab.json").issues == ()
    assert scan_private_jwk_objects(vocab).issues == ()
    keyed = vocab[:-1] + ', "private_key": "-----BEGIN PRIVATE KEY-----"}'
    assert scan_credential_records(keyed, file_kind="vocab.json").issues == (
        "credential_record_text_limit",
    )
