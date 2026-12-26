"""A file read forward through a buffer, so that what follows a damaged place can be searched."""

CHUNK = 1 << 20


class Buffer:
    """`data` holds a stretch of the file that starts at byte `base`; `ended`: it reaches the end."""
    __slots__ = ("file", "data", "base", "ended")

    def __init__(self, file):
        self.file, self.data, self.base, self.ended = file, b"", 0, False

    def ahead(self, at, size):
        """Have `size` bytes from data[at] on, or all there are, and give up those before. Returns
        where data[at] is now."""
        if self.ended or len(self.data) - at >= size:
            return at
        want = max(CHUNK, size)
        more = self.file.read(want)
        self.ended = len(more) < want
        self.data = self.data[at:] + more
        self.base += at
        return 0

    def search(self, at, pattern, fits, size):
        """The next place from data[at] on that `pattern` (a look-ahead) finds and fits(place)
        accepts, which may look at `size` bytes from there; None if there is none (then what was
        searched is given up)."""
        while True:
            at = self.ahead(at, size + CHUNK)
            last = len(self.data) if self.ended else len(self.data) - size
            for m in pattern.finditer(self.data, at):
                if m.start() >= last:
                    break
                if fits(m.start()):
                    return m.start()
            if self.ended:
                return None
            at = last
