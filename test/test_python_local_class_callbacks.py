import ast
import json
from textwrap import dedent

import pytest

from skylos.analyzer import analyze
from skylos.core.safe_cache_io import write_text_no_symlink
from skylos.visitors.base import Visitor


def _unused(root, source, grep_verify=False):
    assert write_text_no_symlink(root / "app.py", dedent(source), encoding="utf-8")
    report = json.loads(analyze(str(root), grep_verify=grep_verify))
    assert not report.get("analysis_errors")
    return {entry["full_name"] for entry in report.get("unused_functions", [])}


@pytest.mark.parametrize("grep_verify", [True, False])
@pytest.mark.parametrize("feed", ["Reader().feed(text)", "p = Reader(); p.feed(text)"])
def test_local_parser_dispatch_keeps_only_its_callbacks(tmp_path, feed, grep_verify):
    unused = _unused(
        tmp_path,
        f"""
        from html.parser import HTMLParser as Base

        def render(text):
            class Reader(Base):
                def handle_endtag(self, tag):
                    print(tag)
                def handle_startendtag(self, tag, attrs):
                    print(tag, attrs)
                def spare(self):
                    return 1
            {feed}

        def other():
            class Reader:
                def handle_endtag(self, tag):
                    return tag
            return Reader()

        render("<br/>")
        other()
        """,
        grep_verify,
    )
    assert "app.Reader.render.handle_endtag" not in unused
    assert "app.Reader.render.handle_startendtag" not in unused
    assert "app.Reader.render.spare" in unused
    assert "app.Reader.other.handle_endtag" in unused


@pytest.mark.parametrize("grep_verify", [True, False])
def test_local_handler_is_registered_with_the_server(tmp_path, grep_verify):
    unused = _unused(
        tmp_path,
        """
        def serve():
            import http.server
            import socketserver as servers
            class Handler(http.server.SimpleHTTPRequestHandler):
                def do_POST(self):
                    return self.path
                def log_message(self, *args):
                    pass
                def spare(self):
                    return 1
            with servers.ThreadingTCPServer(("", 0), Handler) as server:
                server.serve_forever()

        serve()
        """,
        grep_verify,
    )
    assert "app.Handler.serve.do_POST" not in unused
    assert "app.Handler.serve.log_message" not in unused
    assert "app.Handler.serve.spare" in unused


@pytest.mark.parametrize(
    "body",
    [
        "return Reader()",
        "p = Reader(); p = other; p.feed(text)",
        "other.feed(text)",
        "Reader = other; Reader().feed(text)",
    ],
)
def test_unproven_dispatch_keeps_the_method_report(tmp_path, body):
    unused = _unused(
        tmp_path,
        f"""
        from html.parser import HTMLParser
        def parse(text, other):
            class Reader(HTMLParser):
                def handle_endtag(self, tag):
                    return tag
            {body}
        parse("", object())
        """,
    )
    assert "app.Reader.parse.handle_endtag" in unused


def test_dead_outer_function_does_not_keep_callbacks_alive(tmp_path):
    unused = _unused(
        tmp_path,
        """
        from html.parser import HTMLParser
        def abandoned(text):
            class Reader(HTMLParser):
                def handle_endtag(self, tag):
                    print(tag)
            Reader().feed(text)
        """,
    )
    assert "app.abandoned" in unused
    assert "app.Reader.abandoned.handle_endtag" in unused


@pytest.mark.parametrize(
    "registration",
    [
        "return OtherServer(('', 0), Handler)",
        "return HTTPServer(('', 0), other)",
        "HTTPServer = OtherServer; return HTTPServer(('', 0), Handler)",
        "Handler = other; return HTTPServer(('', 0), Handler)",
    ],
)
def test_handler_requires_the_right_server_and_argument(tmp_path, registration):
    unused = _unused(
        tmp_path,
        f"""
        from http.server import HTTPServer, SimpleHTTPRequestHandler
        def serve(OtherServer, other):
            class Handler(SimpleHTTPRequestHandler):
                def do_POST(self):
                    return 1
            {registration}
        serve(object, object)
        """,
    )
    assert "app.Handler.serve.do_POST" in unused


@pytest.mark.parametrize("registered", [True, False])
def test_callback_edges_are_owned_by_the_registering_function(registered):
    visitor = Visitor("app", "app.py")
    visitor.visit(
        ast.parse(
            "from http.server import HTTPServer, BaseHTTPRequestHandler\n"
            "def serve(other):\n"
            "    class Handler(BaseHTTPRequestHandler):\n"
            "        def do_POST(self): pass\n"
            "    return HTTPServer(('', 0), RequestHandlerClass="
            + ("Handler" if registered else "other")
            + ")\n"
        )
    )
    assert ("app.Handler.serve.do_POST" in visitor.call_graph["app.serve"]) == registered


def test_parser_that_replaces_dispatch_keeps_the_method_report(tmp_path):
    unused = _unused(
        tmp_path,
        """
        from html.parser import HTMLParser
        def parse(text):
            class Reader(HTMLParser):
                def feed(self, data):
                    return data
                def handle_endtag(self, tag):
                    print(tag)
            Reader().feed(text)
        parse("")
        """,
    )
    assert "app.Reader.parse.handle_endtag" in unused
