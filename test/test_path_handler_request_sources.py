"""Request data read in a standard-library handler method, dict lookups and
the POSIX final path segment, through repository provenance."""

import ast

import pytest

from skylos.rules.danger.danger_fs.path_flow import scan
from skylos.rules.danger.danger_fs.path_provenance import (
    resolve_helper_parameter_findings,
)


HEADER = (
    "import os\nfrom http.server import BaseHTTPRequestHandler\n"
    "BASE = '/srv/files'\n"
)


def _kept(tmp_path, source):
    (tmp_path / "pyproject.toml").write_text('[project]\nname="handler"\n')
    path = tmp_path / "server.py"
    path.write_text(source)
    findings = []
    scan(ast.parse(source), path, findings)
    suppressed = []
    kept = resolve_helper_parameter_findings(
        findings, scan_path=tmp_path, project_root=tmp_path, suppressed=suppressed
    )
    return sorted(f["rule_id"] for f in kept), kept


OPEN = "with open(os.path.join(BASE, name), 'rb') as f: self.wfile.write(f.read())"
SEND = "self._send(name)"


def _handler(body, *, base="BaseHTTPRequestHandler", extra=""):
    return (
        HEADER
        + extra
        + f"class Handler({base}):\n    def do_GET(self):\n"
        + "".join(f"        {line}\n" for line in body)
        + f"    def _send(self, name):\n        {OPEN}\n"
    )


@pytest.mark.parametrize(
    "body",
    [
        ["name = self.path", OPEN],
        ["name = self.path.split('?')[0][len('/files/'):]", OPEN],
        ["name = self.headers.get('X-File')", OPEN],
        ["name = self.path.split('/', 2)[-1]", OPEN],
        ["name = self.path.partition('/')[2]", OPEN],
    ],
    ids=["raw-path", "sliced-path", "header", "split-with-limit", "partition-after-first"],
)
def test_handler_request_data_in_the_same_method_is_traversal(tmp_path, body):
    rules, kept = _kept(tmp_path, _handler(body))
    assert rules == ["SKY-D215", "SKY-D325"]
    assert "HTTP request `self." in kept[0]["message"]


def test_handler_subclass_through_a_module_base_is_traversal(tmp_path):
    source = (
        HEADER
        + "class Base(BaseHTTPRequestHandler):\n    pass\n"
        + "class Handler(Base):\n    def do_GET(self):\n"
        + f"        name = self.path\n        {OPEN}\n"
    )
    assert _kept(tmp_path, source)[0] == ["SKY-D215", "SKY-D325"]


@pytest.mark.parametrize(
    "source",
    [
        _handler(["name = self.path", OPEN], base="object"),
        "import os\nBASE = '/srv/files'\n"
        "class Handler:\n    path = 'index.html'\n    def do_GET(self):\n"
        f"        name = self.path\n        {OPEN}\n",
        _handler(["name = 'index.html'", OPEN]),
    ],
    ids=["not-a-handler", "class-attribute", "literal"],
)
def test_other_attributes_are_not_request_data(tmp_path, source):
    assert _kept(tmp_path, source)[0] == []


@pytest.mark.parametrize(
    "body",
    [
        ["name = self.path.split('/')[-1]", OPEN],
        ["name = self.path.rsplit('/', 1)[-1]", OPEN],
        ["name = self.path.rpartition('/')[2]", OPEN],
    ],
    ids=["split", "rsplit", "rpartition"],
)
def test_final_segment_is_trusted_like_posixpath_basename(tmp_path, body):
    rules, _ = _kept(tmp_path, _handler(body))
    assert rules == ["SKY-D325"]
    basename = _handler(["name = posixpath.basename(self.path)", OPEN])
    rules, _ = _kept(tmp_path, basename.replace("import os\n", "import os\nimport posixpath\n"))
    assert rules == ["SKY-D325"]


@pytest.mark.parametrize(
    "body, extra",
    [
        (["name = {'/': 'index.html', '/app.js': 'app.js'}.get(self.path)", SEND], ""),
        (["files = {'/': 'index.html', '/app.js': 'app.js'}", "name = files.get(self.path)", SEND], ""),
        (["name = FILES.get(self.path, 'index.html')", SEND], "FILES = {'/': 'index.html'}\n"),
        (["name = FILES[self.path]", SEND], "FILES = {'/': 'index.html'}\n"),
    ],
    ids=["inline-display", "local-dict", "module-table-default", "module-table-subscript"],
)
def test_constant_dict_lookup_is_not_the_key(tmp_path, body, extra):
    assert _kept(tmp_path, _handler(body, extra=extra))[0] == []


@pytest.mark.parametrize(
    "body, extra",
    [
        (["files = {'/': self.headers.get('X-File')}", "name = files.get(self.path)", SEND], ""),
        (["name = {'/': self.headers.get('X-File')}.get(self.path)", SEND], ""),
        (["files = {'/': 'index.html'}", "files['/x'] = self.headers.get('X-File')",
          "name = files.get(self.path)", SEND], ""),
        (["name = FILES.get(self.path, self.path)", SEND], "FILES = {'/': 'index.html'}\n"),
        (["register('/x', self.headers.get('X-File'))", "name = FILES.get(self.path)", SEND],
         "FILES = {'/': 'index.html'}\ndef register(key, value):\n    FILES[key] = value\n"),
        (["name = LOOKUP.get(self.path)", SEND],
         "class Lookup:\n    def get(self, key):\n        return key\nLOOKUP = Lookup()\n"),
    ],
    ids=["request-value", "inline-request-value", "stored-request-value", "request-default", "table-changed", "custom-get"],
)
def test_lookup_that_can_return_request_data_is_traversal(tmp_path, body, extra):
    assert _kept(tmp_path, _handler(body, extra=extra))[0] == ["SKY-D215", "SKY-D325"]
