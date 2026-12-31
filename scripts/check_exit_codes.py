#!/usr/bin/env python3
"""Exit codes mean the same thing in every script here: 0 verified, 1 wrong, 2 usage, 3 cannot decide.

The fleet settled this on 2026-12-31 because two lanes chose differently within an hour. The rule that
matters is that 2 belongs to argparse and to nothing else: a script that invents 2 for "could not fetch"
collides with the code every shell reads as "I invoked this wrong", so a wrapper testing rc == 2 reports
its own mistake and a wrapper testing rc == 3 misses the failure. And calling an outage a disagreement
(1) is a false accusation: the code has to distinguish "I looked and it is wrong" from "I could not
look".

Two things are mechanically checkable:

  a literal outside 0..3      - a code no caller can interpret
  a 2 outside the argument    - the rule is that 2 belongs to argparse and to nothing else, so every
    parsing function           2 has to sit in a function that actually parses arguments. The claim is
                               checked against the function's own body, not against a list of line
                               numbers: an entry whose function does not mention argparse,
                               add_argument or parse_args is itself the failure.

WHAT IS OUT OF SCOPE, and why: `dastavej.py` is the product, not a checker. Its exit codes are a
published interface - the README documents them, every test asserts them, and its I/O failures answer
2 - so changing them is a product decision, not a lint. The checkers (`scripts/*.py`, `measure.py`)
are what this reads.

    python3 scripts/check_exit_codes.py
"""

from __future__ import annotations

import ast
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHELL_EXIT = re.compile(r"\bexit\s+(\d+)\b")


# the codes a caller can tell apart: success, found a fault, cannot look, and a refused push.
# Named so a case can ask the guard what it accepts instead of restating it.
INTERPRETABLE = (0, 1, 2, 3)


def python_files() -> list:
    paths = sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py")))
    measure = os.path.join(ROOT, "measure.py")
    if os.path.exists(measure):
        paths.append(measure)
    return paths


def shell_files() -> list:
    return sorted(glob.glob(os.path.join(ROOT, "scripts", "*.sh")))


def code_of(node):
    """The literal an exit call or a return carries, or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    return None


PARSES = ("parse_args", "add_argument", "argparse")


def exit_calls(tree):
    """(line, code, enclosing function node) for every literal exit a module makes.

    All three forms count. `SystemExit(N)` raised inside a nested function is the one that bit two
    lanes on 2026-12-31: it escaped the caller, printed an honest line and returned 0, so a guard that
    only looks for sys.exit and return misses the form that actually occurred.
    """
    owner = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            for inner in ast.walk(node):
                owner.setdefault(id(inner), node)
    out = []
    for node in ast.walk(tree):
        value = None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "exit" and node.args:
            value = code_of(node.args[0])
        elif isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call) \
                and getattr(node.exc.func, "id", None) == "SystemExit" and node.exc.args:
            value = code_of(node.exc.args[0])
        elif isinstance(node, ast.Return) and node.value is not None:
            value = code_of(node.value)
        if value is not None:
            out.append((node.lineno, value, owner.get(id(node))))
    return out


def parses_arguments(function) -> bool:
    """Does this function contain the argument parser? The claim behind every 2."""
    if function is None:
        return False
    return any(isinstance(node, ast.Attribute) and node.attr in PARSES
               or isinstance(node, ast.Name) and node.id in PARSES
               for node in ast.walk(function))


def main() -> int:
    problems = []
    checked = 0
    for path in python_files():
        rel = os.path.relpath(path, ROOT)
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read(), filename=rel)
        for line, value, function in exit_calls(tree):
            checked += 1
            if value not in INTERPRETABLE:
                problems.append("%s:%d exits %d, which is not 0, 1, 2 or 3" % (rel, line, value))
            elif value == 2 and not parses_arguments(function):
                problems.append("%s:%d exits 2 outside a function that parses arguments: 2 is "
                                "argparse's, and \"could not look\" is 3" % (rel, line))
    if not checked:
        print("PROBLEM no exit code was found in any checker: this guard would pass on nothing")
        return 1
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("%d exit code(s) read, each 0, 1, 2 or 3, and every 2 inside an argument parser" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
