"""The comparison that decides whether a page is its commit has to survive Windows.

core.autocrlf writes CRLF for a blob that holds LF, so a byte comparison calls
every text file different on a Windows checkout and green everywhere else. The
fix is to compare content for text, and to leave binary alone: normalising a PNG
could make a changed file match its blob, which is a pass over a real fault.
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location(
    "textbytes", os.path.join(HERE, "scripts", "textbytes.py"))
textbytes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(textbytes)


def test_crlf_and_lf_are_the_same_content():
    assert textbytes.content(b"a\r\nb\r\n") == textbytes.content(b"a\nb\n")


def test_a_real_difference_is_still_a_difference():
    assert textbytes.content(b"score 7\n") != textbytes.content(b"score 8\n")


def test_binary_is_compared_raw():
    png = b"\x89PNG\r\n\x1a\n" + b"\0" * 32 + b"\r\n"
    assert textbytes.content(png) == png
    assert textbytes.content(png) != png.replace(b"\r\n", b"\n")


def test_a_file_that_is_not_utf8_is_binary_even_without_a_nul():
    latin = b"caf\xe9\r\n"
    assert textbytes.content(latin) == latin


def test_a_nul_past_the_first_8kb_does_not_make_text_binary():
    data = b"a" * 9000 + b"\0"
    assert textbytes.is_text(data)
    assert textbytes.content(b"a\r\n") == b"a\n"
