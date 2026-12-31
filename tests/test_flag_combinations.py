"""A flag that returns early must not silently switch off another flag.

A lane's script began with `if args.check_states: ... return`, so `--check
--check-states` ran one check and returned before the other - and the planted-fault
case proving the second check went from catching the fault to passing it. Nobody
noticed because nobody had passed both.

These tests pass both, and require a refusal rather than a quiet choice.
"""

import subprocess
import sys
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(script, *args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", script)] + list(args),
                          cwd=ROOT, capture_output=True, text=True)


def test_check_all_refuses_self_test_with_state():
    done = run("check_all.py", "--self-test", "--state", "/tmp/should-not-be-written")
    assert done.returncode == 2, done.stdout + done.stderr
    assert "cannot be combined" in (done.stderr + done.stdout)


def test_check_all_refuses_self_test_with_quiet():
    done = run("check_all.py", "--self-test", "--quiet")
    assert done.returncode == 2, done.stdout + done.stderr


def test_guards_fail_refuses_self_test_with_probe():
    done = run("check_guards_fail.py", "--self-test", "--probe", "check_staged")
    assert done.returncode == 2, done.stdout + done.stderr
    assert "cannot be combined" in (done.stderr + done.stdout)


def test_guards_fail_refuses_list_with_probe():
    done = run("check_guards_fail.py", "--list", "--probe", "check_staged")
    assert done.returncode == 2, done.stdout + done.stderr
