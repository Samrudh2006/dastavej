#!/usr/bin/env python3
"""Write a tracked file so a run killed mid-write cannot leave a prefix of it behind.

A page written with a plain `open(path, "w")` is truncated the moment it opens and filled as the
script goes. Killed in between, the file keeps whatever had been written: a 60%-written page that
still draws its header and has lost its footer and its script tag is worse than an empty one, because
it is plausible - it renders, it looks like a page, and it ships. beaconhunter measured the class on
2026-12-30: five of five interrupted plain writes left a prefix, five of five temp-then-rename writes
were intact.

So every writer in this repository goes through here. The write lands in a temporary file in the same
directory as its target (same filesystem, so the rename is atomic), is flushed and fsynced, and only
then replaces the target. A reader sees the old file or the new one, never a part of either.

    from atomic_io import writing, write_text

    with writing("results/figures.json") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")

    write_text("GUARDS.md", text)

`scripts/check_atomic_writes.py` fails when any script the gate runs opens a file for writing some
other way, so this is the only path there is rather than the path most code takes.
"""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile


def _target_mode(path):
    """The mode the file should end up with: its own if it exists, else what open() would give.

    mkstemp creates 0600, and os.replace keeps the temporary file's mode, so without this every file
    this tool writes would narrow to owner-only - a case folder shared with a colleague, or a page
    served by a web server running as another user, would break in a way nobody would connect to the
    write. Measured on 2026-12-30: an unpacked artefact came out 0600 where a plain write had given
    0644.
    """
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mask = os.umask(0)
        os.umask(mask)
        return 0o666 & ~mask

@contextlib.contextmanager
def writing(path, encoding="utf-8"):
    """Yield a text handle on a temp file; replace `path` with it only if the block completes."""
    target = os.path.abspath(path)
    folder = os.path.dirname(target) or "."
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".atomic-", suffix=".part")
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, _target_mode(target))
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def write_text(path, text, encoding="utf-8"):
    """The one-shot form, for a caller that already holds the whole document."""
    with writing(path, encoding=encoding) as fh:
        fh.write(text)


@contextlib.contextmanager
def writing_bytes(path):
    """A binary handle on a temp file; the target is replaced only if the block completes.

    For a caller that streams: an archive member copied straight into an artefact must not be able
    to leave half a member behind if the run dies in the middle of it.
    """
    target = os.path.abspath(path)
    folder = os.path.dirname(target) or "."
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".atomic-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, _target_mode(target))
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def write_bytes(path, data):
    """Bytes, same contract: temp beside the target, fsync, replace."""
    target = os.path.abspath(path)
    folder = os.path.dirname(target) or "."
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".atomic-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, _target_mode(target))
        os.replace(tmp, target)
        tmp = None
    finally:
        if tmp is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
