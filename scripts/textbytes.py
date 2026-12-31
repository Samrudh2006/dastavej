#!/usr/bin/env python3
"""Compare content, not bytes: a Windows checkout's line endings are not an edit.

Every comparison in this repository that puts a file on disk against a file in a
commit - or a served page against a blob - has the same trap. `core.autocrlf`
writes CRLF into the working tree for a blob that holds LF, so a byte comparison
calls every text file different on Windows and green everywhere else. That is the
leg nobody runs locally.

The rule is one rule, in one place:

    text    compares with LF on both sides, so a checkout's line endings vanish
    binary  compares raw, so a PNG or a zip is never normalised into bytes a
            reader would not download

A file is text when its first 8 KB carry no NUL and the whole of it decodes as
UTF-8. Anything else is compared as it is.
"""

from __future__ import annotations

BINARY_SNIFF = 8192


def is_text(data: bytes) -> bool:
    """True when this is text a line-ending difference could apply to."""
    if b"\0" in data[:BINARY_SNIFF]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def content(data: bytes) -> bytes:
    """The bytes a comparison is about: LF for text, unchanged for binary."""
    if not is_text(data):
        return data
    return data.replace(b"\r\n", b"\n")
