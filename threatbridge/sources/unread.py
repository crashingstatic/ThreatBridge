"""What of a case's evidence wasn't read, and why (D39): whole files and folders, and parts of the
files that were read. The case keeps the list; the map and the report show it."""
import logging
import os
from collections import Counter
from typing import NamedTuple

from ..model import SourceError, Stopped
from .values import as_name, shown

log = logging.getLogger(__name__)

SHOWN = 10       # files named in a question or an error


class NotRead(NamedTuple):
    """`count` of what `reason` names, or None when there is nothing to count. `whole`: nothing
    of the file or folder was read. `ask`: it may well be evidence, so the analyst decides
    whether to go on without it. `reading`: found out while reading, not while looking for files."""
    file: str
    reason: str
    count: int | None = None
    whole: bool = False
    ask: bool = False
    reading: bool = False

    def __str__(self):
        return f"{shown(self.file)}: " + (self.reason if self.count is None else f"{self.count:,} {self.reason}")


class Unreadable(Exception):
    """A file can't be read at all; the message says why, without its path."""


class NoRoom(Exception):
    """There is no room for the temporary files: nothing to do with the evidence."""


PASSED = (NoRoom, Stopped)       # not a file's fault: these stop the case


class Failed(NamedTuple):
    """Why a file couldn't be read, as a worker process passes it back."""
    reason: str


def why(error):
    if isinstance(error, (Unreadable, SourceError)):
        return str(error)
    if isinstance(error, OSError):
        return f"can't be read ({error.strerror or error})"
    return f"can't be read ({type(error).__name__}: {error})"


def attempt(read, path, *args):
    """read(path, *args), or Failed: whatever is wrong with one file, the others are still read."""
    try:
        return read(path, *args)
    except PASSED:
        raise
    except Exception as e:                       # one file never stops the case (D39)
        if not isinstance(e, (Unreadable, SourceError, OSError)):
            log.exception("%s", shown(path))
        return Failed(why(e))


class Unread:
    """The list. `strict`: for a caller with nowhere to put it, a file that can't be read is an
    error (SourceError). `quiet`: for files read again, nothing is logged."""

    def __init__(self, strict=False, quiet=False):
        self.strict, self.quiet, self.reading, self.items = strict, quiet, False, []

    def whole(self, path, reason, ask=True):
        item = NotRead(as_name(path), reason, None, True, ask, self.reading)
        if self.strict and ask:
            raise SourceError(str(item))
        if not self.quiet:
            log.log(logging.WARNING if ask else logging.INFO, "not read: %s", item)
        self.items.append(item)

    def failed(self, path, error, ask=True):
        self.whole(path, error.reason if isinstance(error, Failed) else why(error), ask)

    def part(self, path, reason, count=None):
        item = NotRead(as_name(path), reason, count, reading=self.reading)
        if not self.quiet:
            log.warning("%s", item)
        self.items.append(item)

    def parts(self, path, left):
        """`left`: {reason: count or None}, what was left out of one file."""
        for reason, count in left.items():
            self.part(path, reason, count)

    def to_ask(self, since=0):
        """The files and folders to ask about, among the items from number `since` on."""
        return [i for i in self.items[since:] if i.ask]


def named(items):
    """A few items as text, one a line. Files that share a reason are named together."""
    reasons = Counter(i.reason for i in items)
    lines = []
    for reason, n in reasons.most_common(SHOWN):
        first = shown(next(i.file for i in items if i.reason == reason))
        lines.append(f"  {first}: {reason}" if n == 1 else f"  {n:,} files, {first} and others: {reason}")
    if len(reasons) > SHOWN:
        lines.append(f"  and {len(reasons) - SHOWN:,} more")
    return "\n".join(lines)


def size_of(path):
    """A file's size, 0 if it can't be told: for the progress shown."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
