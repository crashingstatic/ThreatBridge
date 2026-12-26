"""What each side of a connection sent, counted apart for each sensor that saw it (D60)."""


class Counts:
    """The packets and bytes of a connection's first side (o) and other side (r), as `by` (a capture, or a NetFlow
    exporter) has them. Most connections are seen by one: the others' are kept only where there are some."""
    __slots__ = ("opackets", "rpackets", "obytes", "rbytes", "by", "others")

    def __init__(self, by):
        self.opackets = self.rpackets = self.obytes = self.rbytes = 0
        self.by, self.others = by, None

    def turn(self, by):
        """Count what another saw."""
        self.others = self.others or {}
        self.others[self.by] = self.opackets, self.rpackets, self.obytes, self.rbytes
        self.opackets, self.rpackets, self.obytes, self.rbytes = self.others.pop(by, (0, 0, 0, 0))
        self.by = by

    def settle(self, most):
        """Where several saw it, take for each side what most({by: (packets, bytes)}) gives."""
        if self.others:
            self.turn(None)
            self.opackets, self.obytes = most({by: (c[0], c[2]) for by, c in self.others.items()})
            self.rpackets, self.rbytes = most({by: (c[1], c[3]) for by, c in self.others.items()})
