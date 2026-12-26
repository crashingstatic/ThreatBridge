"""Opening evidence files: gzip-compressed ones are read through, as far as they are whole, and logs
are decoded from UTF-8 or, as Windows writes many, UTF-16."""
import io
import zlib

from .unread import Unreadable

GZIP = b"\x1f\x8b"
_CHUNK = 1 << 16
LONGEST = 1 << 20          # characters in a line of a log; the longest real ones have some thousands
MOST_TEXT = 1 << 28        # characters in a log that is read whole (DHCP's)
TOO_LONG = f"line(s) of over {LONGEST:,} characters, which no log has"


class _Gunzip(io.RawIOBase):
    """What a gzip file holds (all its members), read forward. Damage and a missing end aren't
    errors: the contents end there, and `problem` says so."""

    def __init__(self, fh):
        self.fh, self.inflate = fh, zlib.decompressobj(wbits=31)
        self.waiting = self.out = b""              # compressed bytes not used, contents not taken
        self.done, self.problem = False, None

    def readable(self):
        return True

    def readinto(self, buffer):
        while not self.out and not self.done:
            self._more()
        n = min(len(buffer), len(self.out))
        buffer[:n], self.out = self.out[:n], self.out[n:]
        return n

    def _more(self):
        if self.inflate.eof:                       # another member may follow, after padding
            self.waiting = self.inflate.unused_data.strip(b"\0") and self.inflate.unused_data.lstrip(b"\0") \
                or self.fh.read(_CHUNK).lstrip(b"\0")
            if not self.waiting:
                self.done = True
                return
            self.inflate = zlib.decompressobj(wbits=31)
        data = self.waiting or self.fh.read(_CHUNK)
        try:
            self.out = self.inflate.decompress(data, 16 * _CHUNK)
        except zlib.error:
            self.done, self.problem = True, "its compressed data is damaged: what follows the damage is lost"
            return
        self.waiting = self.inflate.unconsumed_tail
        if not data and not self.out and not self.inflate.eof:
            self.done, self.problem = True, "its compressed data is cut off"


class File:
    """An evidence file open for reading forward, decompressed if it is gzip. `problem` says, once
    it is read, what was wrong with the compressed data, if anything."""

    def __init__(self, path):
        self.raw = open(path, "rb")
        try:
            compressed = self.raw.read(2) == GZIP
            self.raw.seek(0)
        except BaseException:
            self.raw.close()
            raise
        self._gunzip = _Gunzip(self.raw) if compressed else None
        self.fh = io.BufferedReader(self._gunzip, _CHUNK) if compressed else self.raw
        self.read = self.fh.read

    @property
    def compressed(self):
        return self._gunzip is not None

    @property
    def problem(self):
        return self._gunzip.problem if self._gunzip else None

    def place(self):
        """How many of the file's own bytes have been read."""
        return self.raw.tell()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.raw.close()


def head(path, size):
    """The first `size` bytes of what a file holds."""
    with File(path) as f:
        return f.read(size)


def encoding(start):
    """The encoding of a log that begins with the bytes `start`."""
    if start.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if start.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if start[1:2] == b"\0" and start[:1] != b"\0":         # ASCII in UTF-16, without its mark
        return "utf-16-le"
    if start[:1] == b"\0" and start[1:2] not in (b"", b"\0"):
        return "utf-16-be"
    return "utf-8"


def text(start):
    """A log's first bytes as text."""
    return start.decode(encoding(start), errors="replace")


def lines(path, left):
    """The lines of a log, as text. What was wrong with a compressed one goes in `left` ({reason:
    count or None}), and so do lines too long to be a log's: some megabytes can hold one of many gigabytes."""
    with File(path) as f:
        log = io.TextIOWrapper(f.fh, encoding=encoding(f.fh.peek(4)[:4]), errors="replace", newline="\n")
        while line := log.readline(LONGEST):
            if len(line) == LONGEST and line[-1] != "\n":
                left[TOO_LONG] = left.get(TOO_LONG, 0) + 1
                while line and line[-1] != "\n":
                    line = log.readline(LONGEST)
                continue
            yield line
        if f.problem:
            left[f.problem] = None


def read_text(path, left):
    """A whole log as text; `left` as for lines."""
    out = io.StringIO()
    for line in lines(path, left):
        out.write(line)
        if out.tell() > MOST_TEXT:
            raise Unreadable(f"holds over {MOST_TEXT:,} characters, more than ThreatBridge reads of such a log")
    return out.getvalue()


def contained(a, b):
    """The one of two files whose contents the other's begin with, or equal (then `b`); None if they
    differ."""
    with File(a) as x, File(b) as y:
        while True:
            p, q = x.read(_CHUNK), y.read(_CHUNK)
            if len(q) <= len(p) and p.startswith(q):
                if len(q) < _CHUNK:
                    return b
            elif len(p) < len(q) and q.startswith(p):
                return a
            else:
                return None
