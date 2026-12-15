"""SKY-D216: a table of commands is an entry point for whoever sends the
command. When the program's own command line fills it, that is the person who
runs the program, like any other command line argument."""

import textwrap

import pytest

from skylos.rules.danger.danger import scan_ctx

PROGRAM = textwrap.dedent(
    """
    import argparse
    import os
    import requests

    DATA = os.environ.get("DATA_URL", "https://data.example.com")


    def export(a):
        for path in [f"/data/{a.date}"]:
            requests.get(f"{DATA}{path}", timeout=3)


    def status(a):
        print(a)


    parser = argparse.ArgumentParser()
    parser.add_argument("cmd")
    parser.add_argument("--date")
    args = parser.parse_args()
    {"export": export, "status": status}[args.cmd](args)
    """
)
RUN = '{"export": export, "status": status}[args.cmd](args)'
IN_MAIN = PROGRAM.split("parser = argparse")[0] + textwrap.dedent(
    """
    def main():
        parser = argparse.ArgumentParser()
        parser.add_argument("cmd")
        args = parser.parse_args()
        handlers = {"export": export, "status": status}
        if args.cmd not in handlers:
            return 2
        return handlers[args.cmd](args)
    """
)


def _reports(tmp_path, code, others=None):
    for name, text in {"tool.py": code, **(others or {})}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    findings = scan_ctx(tmp_path, [tmp_path / "tool.py"])
    return any(item["rule_id"] == "SKY-D216" for item in findings)


@pytest.mark.parametrize(
    "run",
    [
        RUN,
        "TABLE = {'export': export, 'status': status}\nTABLE[args.cmd](args)",
        "TABLE = {'export': export, 'status': status}\nTABLE.get(args.cmd, status)(args)",
        "TABLE = {'export': export, 'status': status}\nrun = TABLE.get(args.cmd)\n"
        "if run is None:\n    raise SystemExit(2)\nrun(args)",
        "{'export': export, 'status': status}[args.cmd](args.date)",
    ],
)
def test_command_line_table_is_operator_input(tmp_path, run):
    assert not _reports(tmp_path, PROGRAM.replace(RUN, run))


def test_table_inside_a_function(tmp_path):
    assert not _reports(tmp_path, IN_MAIN)


@pytest.mark.parametrize(
    "run",
    [
        "{'export': export, 'status': status}[args.cmd](receive())",
        "{'export': export, 'status': status}[args.cmd](args, receive())",
        "{'export': export, 'status': status}[args.cmd](a=args)",
        "{'export': export, 'status': status}[args.cmd](*receive())",
        "{'export': export, 'status': status}[args.cmd](merge(args, receive()))",
        "args.date = receive()\n" + RUN,
        "setattr(args, 'date', receive())\n" + RUN,
        "args = receive()\n" + RUN,
        "TABLE = {'export': export, 'status': status}\nTABLE[args.cmd](args)\nserve(TABLE)",
        "TABLE = {'export': export, 'status': status}\nTABLE[args.cmd](args)\n"
        "def peer(command):\n    TABLE[command.name](command)",
        "TABLE = {'export': export, 'status': status}\nrun = TABLE[args.cmd]\nrun(args)\nserve(run)",
        "TABLE = {'export': export, 'status': status}",
        "serve({'export': export, 'status': status})",
        RUN + "\n{'export': export, 'status': status}[receive()](receive())",
    ],
)
def test_table_that_anything_else_can_fill_is_reported(tmp_path, run):
    assert _reports(tmp_path, PROGRAM.replace(RUN, run))


def test_parser_of_request_data_is_reported(tmp_path):
    code = PROGRAM.replace("import argparse", "from flask_restful import reqparse as argparse")
    assert _reports(tmp_path, code.replace("ArgumentParser", "RequestParser"))


def test_table_another_file_uses_is_reported(tmp_path):
    code = PROGRAM.replace(RUN, "TABLE = {'export': export, 'status': status}\nTABLE[args.cmd](args)")
    user = "from tool import TABLE\n\n\ndef peer(command):\n    TABLE[command.name](command)\n"
    assert _reports(tmp_path, code, {"server.py": user})
    (tmp_path / "server.py").unlink()
    assert not _reports(tmp_path, code)
    assert _reports(tmp_path, code, {"broken.py": "def broken(:\n"})


def test_base_from_outside_is_reported(tmp_path):
    code = PROGRAM.replace('requests.get(f"{DATA}{path}", timeout=3)', "requests.get(input(), timeout=3)")
    assert _reports(tmp_path, code)
