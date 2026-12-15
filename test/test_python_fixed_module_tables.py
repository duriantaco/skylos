"""SKY-D357: a module name picked from a table written in the file is one of
the names in it, also when it goes through a variable first."""

import ast
import textwrap

import pytest

from skylos.rules.danger import python_security_gaps

PROGRAM = textwrap.dedent(
    """
    import argparse
    from importlib import import_module

    PACKAGE = "tool"
    COMMANDS = {
        "prepare": ("s0_prepare", "Split the text"),
        "train": ("s1_train", "Run the loop"),
    }
    MODULES = {"prepare": "tool.prepare", "train": "tool.train"}


    def main(argv=None):
        parser = argparse.ArgumentParser(
            epilog=", ".join(f"{name} {text}" for name, (_, text) in COMMANDS.items())
        )
        parser.add_argument("command", choices=COMMANDS)
        args = parser.parse_args(argv)
        module_name, _ = COMMANDS[args.command]
        import_module(f".workflows.{module_name}", package="tool").main()
    """
)
PICK = "module_name, _ = COMMANDS[args.command]"
LOAD = 'import_module(f".workflows.{module_name}", package="tool").main()'


def _lines(code):
    findings = []
    python_security_gaps.scan(ast.parse(code), "main.py", findings)
    return [item["line"] for item in findings if item["rule_id"] == "SKY-D357"]


def _with(pick=PICK, load=LOAD, **more):
    code = PROGRAM.replace(PICK, pick).replace(LOAD, load)
    for old, new in more.values():
        assert old in code
        code = code.replace(old, new, 1)
    return code


@pytest.mark.parametrize(
    ("pick", "load"),
    [
        (PICK, LOAD),
        ("row = COMMANDS[args.command]", "import_module('tool.' + row[0])"),
        ("row = COMMANDS.get(args.command)", "import_module('tool.' + row[0])"),
        ("pass", "import_module(COMMANDS[args.command][0])"),
        ("module_name = MODULES[args.command]", "import_module(module_name)"),
        ("module_name = MODULES.get(args.command, 'tool.help')", "import_module(module_name)"),
        ("module_name = f'{PACKAGE}.{MODULES[args.command]}'", "import_module(module_name)"),
        ("known = sorted(MODULES)", "import_module(MODULES[args.command])"),
    ],
)
def test_name_from_a_fixed_table_is_quiet(pick, load):
    assert _lines(_with(pick, load)) == []


@pytest.mark.parametrize(
    ("pick", "load"),
    [
        (PICK, 'import_module(f"{args.command}.{module_name}")'),
        ("_, module_name = COMMANDS.get(args.command, (0, args.command))", LOAD),
        ("module_name = MODULES.get(args.command, args.command)", LOAD),
        ("module_name = MODULES.get(args.command) or args.command", LOAD),
        (PICK + "\n    module_name = args.command", LOAD),
        (PICK + "\n    module_name += args.command", LOAD),
        (PICK + "\n    if args.raw:\n        module_name = args.command", LOAD),
        (PICK + "\n    for module_name in args.names:\n        pass", LOAD),
        ("(module_name := args.command)", LOAD),
        ("module_name, _ = args.command, COMMANDS[args.command]", LOAD),
        ("COMMANDS = load()\n    " + PICK + "\n    module_name = args.command", LOAD),
        ("def local():\n        " + PICK + "\n    module_name = args.command", LOAD),
    ],
)
def test_name_that_can_hold_the_argument_is_reported(pick, load):
    assert len(_lines(_with(pick, load))) == 1


@pytest.mark.parametrize(
    "change",
    [
        ("def main(", "COMMANDS[name] = (name, name)\n\n\ndef main("),
        ("def main(", "COMMANDS.update(load())\n\n\ndef main("),
        ("def main(", "extend(COMMANDS)\n\n\ndef main("),
        ("def main(", "alias = COMMANDS\n\n\ndef main("),
        ("def main(", "def sorted(x): x.clear()\nsorted(COMMANDS)\n\n\ndef main("),
        ("def main(", "def reset():\n    global COMMANDS\n    COMMANDS = load()\n\n\ndef main("),
        ("def main(argv=None):", "def main(argv=None, COMMANDS=None):"),
        ("choices=COMMANDS", "mapping=COMMANDS"),
        ('("s1_train", "Run the loop")', "(TRAIN, 'Run the loop')"),
        ('("s1_train", "Run the loop")', "['s1_train', 'Run the loop']"),
    ],
)
def test_table_that_can_change_is_reported(change):
    assert len(_lines(_with(change=change))) == 1


def test_choices_alone_do_not_hide_the_argument():
    assert len(_lines(_with("pass", "import_module(args.command)"))) == 1
