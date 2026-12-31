"""How far apart the clocks behind a case's evidence are (D42).

A source is what has one clock: a sensor, whose captures may have been rotated; a NetFlow
exporter; a Zeek sensor. Where two sources saw the same TCP connections start, the times they give
say how far apart their clocks are, and the times of one are corrected to the other's. Where they
saw none in common nothing can be told, and TB_CLOCK_TOLERANCE says how far apart they may be."""
import ipaddress
import os
import re
from bisect import bisect_right
from collections import Counter
from hashlib import blake2b
from os.path import commonprefix
from statistics import median
from typing import NamedTuple

AT_LEAST = 3           # connections two sources must share
AGREE = 5.0            # seconds: a shared connection further off than this from the rest doesn't count
NEGLIGIBLE = 0.1       # seconds: a smaller difference isn't corrected, but allowed for
SAME = 1.0             # seconds: clocks no further apart than this agree
PIECE = 600.0          # a clock may run fast or slow: it is compared anew every so many seconds, ...
PIECE_OF = 10          # ... with at least this many connections


def ends(a, aport, b, bport):
    """A TCP connection's two ends (packed addresses and ports) as one key, the same whoever is named
    first."""
    a, b = a + aport.to_bytes(2, "big"), b + bport.to_bytes(2, "big")
    return a + b if a <= b else b + a


def ends_of(record):
    """The same of a flow or NetFlow record, its addresses as text."""
    return ends(ipaddress.ip_address(record.src).packed, record.sport, ipaddress.ip_address(record.dst).packed, record.dport)


def _draw(key):
    """A number for a key that looks like chance, and is the same in every process."""
    return int.from_bytes(blake2b(key, digest_size=4).digest(), "big")


class Starts:
    """When a source saw each TCP connection start: `at`, {ends(): the first time}. Of many, only
    some are kept, those that drew a low number (_draw), so that every source keeps the same ones."""
    MOST = 200_000
    __slots__ = ("at", "below")

    def __init__(self):
        self.at, self.below = {}, 1 << 32

    def add(self, key, t):
        known = self.at.get(key)
        if known is None:
            if self.below == 1 << 32 or _draw(key) < self.below:
                self.at[key] = t
                while len(self.at) > self.MOST:
                    self.below //= 2
                    self.at = {k: v for k, v in self.at.items() if _draw(k) < self.below}
        elif t < known:
            self.at[key] = t

    def update(self, other):
        for key, t in other.at.items():
            self.add(key, t)

    @property
    def count(self):
        """About how many connections it saw start, those not kept included."""
        return len(self.at) * ((1 << 32) // self.below)


class Shift(NamedTuple):
    """What to add to a clock's times: (time by that clock, seconds) at points in time, and in between
    in proportion, as a clock that runs fast or slow drifts."""
    points: tuple

    def __call__(self, t):
        points = self.points
        if t <= points[0][0]:
            return points[0][1]
        if t >= points[-1][0]:
            return points[-1][1]
        i = bisect_right(points, (t, float("inf")))
        (t0, a), (t1, b) = points[i - 1], points[i]
        return a + (b - a) * (t - t0) / (t1 - t0) if t1 > t0 else b

    def corrected(self, t):
        return t + self(t)

    @property
    def most(self):
        return max(abs(s) for _, s in self.points)


class Source(NamedTuple):
    """`name`: as the analyst is told; `files`: how many files it has; `starts`: Starts."""
    name: str
    files: int
    starts: Starts


class Clock(NamedTuple):
    """What was found out about a source's clock. Sources in the same `group` are linked by shared
    connections; one of them, the `reference`, sets the time. `behind`, `behind_last`: how many
    seconds the clock was behind the reference (less than 0: ahead), first and last; `shared`
    connections, `agreeing` of them within `spread` seconds of that; None for a reference.
    `corrected`: whether the source's times were."""
    name: str
    files: int
    group: int
    reference: bool
    behind: float | None = None
    behind_last: float | None = None
    shared: int = 0
    agreeing: int = 0
    spread: float | None = None
    corrected: bool = False

    @property
    def left(self):
        """How far its times may still be from the reference's."""
        if self.reference:
            return 0.0
        return self.spread + (0.0 if self.corrected else max(abs(self.behind), abs(self.behind_last)))


class _Link(NamedTuple):
    shift: Shift
    shared: int
    agreeing: int
    spread: float


_SET = _Link(Shift(((0.0, 0.0),)), 0, 0, 0.0)          # the reference's own


def _compare(samples):
    """The _Link that `samples` ([(time by one clock, what to add for the other's)], one for each
    shared connection) make; None if too few of them agree. A connection one source saw only later,
    or another between the same ports, is far off: they are outvoted."""
    samples = sorted(samples)
    pieces = [[]]
    for sample in samples:
        if len(pieces[-1]) >= PIECE_OF and sample[0] - pieces[-1][0][0] >= PIECE:
            pieces.append([])
        pieces[-1].append(sample)
    if len(pieces) > 1 and len(pieces[-1]) < PIECE_OF:
        last = pieces.pop()
        pieces[-1] += last
    points = []
    for piece in pieces:
        t, off = median(t for t, _ in piece), median(off for _, off in piece)
        if 2 * sum(abs(o - off) <= AGREE for _, o in piece) >= len(piece):
            points.append((t, off))
    if not points:
        return None
    shift = Shift(tuple(points))
    near = sorted(d for d in (abs(off - shift(t)) for t, off in samples) if d <= AGREE)
    if len(near) < AT_LEAST or 2 * len(near) < len(samples):
        return None
    return _Link(shift, len(samples), len(near), near[(19 * len(near) - 1) // 20])     # 19 of 20 are no further off


def _linked(sources, seen_by, keys, root):
    """{source: _Link to the root's clock} of the sources linked to `root`, itself included, by
    connections shared with it or with one linked to it."""
    found, new = {root: _SET}, root
    times, common, tried = {}, Counter(), {}         # times: when each shared connection started, by the root's clock
    while new is not None:
        shift = found[new].shift
        for key in keys[new]:
            if key not in times:
                times[key] = shift.corrected(sources[new].starts.at[key])
                common.update(i for i in seen_by[key] if i not in found)
        new = None
        for i, n in sorted(common.items(), key=lambda c: (-c[1], c[0])):
            if i in found or n < AT_LEAST or tried.get(i) == n:
                continue
            tried[i] = n
            at = sources[i].starts.at
            link = _compare([(at[key], times[key] - at[key]) for key in keys[i] if key in times])
            if link is not None:
                found[i], new = link, i
                break
    return found


def _offset(link):
    return median(s for _, s in link.shift.points)


def measure(sources):
    """[(Clock, Shift or None)] for each of `sources` (Source), in their order: the Shift is what
    corrects its times. The reference of a group is a source that most of the others agree with
    and, of those, the one that saw the most connections."""
    first, seen_by = {}, {}
    for i, source in enumerate(sources):
        for key in source.starts.at:
            if key in first:
                seen_by.setdefault(key, [first[key]]).append(i)
            else:
                first[key] = i
    del first
    keys = [[] for _ in sources]
    for key, seen in seen_by.items():
        for i in seen:
            keys[i].append(key)
    out, group = {}, 0
    for root in sorted(range(len(sources)), key=lambda i: (-sources[i].starts.count, i)):
        if root in out:
            continue
        links = _linked(sources, seen_by, keys, root)
        links = {i: link for i, link in links.items() if i not in out}
        off = {i: _offset(link) for i, link in links.items()}
        best = max(links, key=lambda i: (sum(abs(off[i] - o) <= SAME for o in off.values()), sources[i].starts.count, -i))
        if best != root:
            again = {i: link for i, link in _linked(sources, seen_by, keys, best).items() if i not in out}
            if again.keys() >= links.keys():
                links, root = again, best
        for i, link in links.items():
            name, files, _ = sources[i]
            if i == root:
                out[i] = Clock(name, files, group, True), None
                continue
            fix = link.shift.most >= NEGLIGIBLE
            points = link.shift.points
            out[i] = (Clock(name, files, group, False, points[0][1], points[-1][1], link.shared, link.agreeing, link.spread,
                            fix), link.shift if fix else None)
        group += 1
    return [out[i] for i in range(len(sources))]


def behind(clock):
    """A Clock's difference in words: "30.0 s behind", or "29.8 to 31.2 s behind" if it changed."""
    a, b = clock.behind, clock.behind_last
    side = "behind" if a + b >= 0 else "ahead"
    sign = 1 if a + b >= 0 else -1
    a, b = f"{sign * a:,.1f}", f"{sign * b:,.1f}"
    return f"{a} s {side}" if a == b else f"{a} s {side} at first, {b} s at last"


def by_group(clocks):
    """The clocks in the order they are shown: those compared with others first, each group's
    reference before what was compared with it."""
    size = Counter(c.group for c in clocks)
    return sorted(clocks, key=lambda c: (-size[c.group], c.group, not c.reference))


def tolerance(clocks, apart):
    """How far the wrong way round two times of a case may be: what is left between corrected clocks
    and, where some share no connections, `apart` seconds at least."""
    left = sum(sorted((c.left for c in clocks), reverse=True)[:2])
    return max(left, apart) if len({c.group for c in clocks}) > 1 else left


# ---- which files have one clock -------------------------------------------------------------

def undated(folder):
    """A folder without the days its files are archived under: 2024-05-01, 2024/05/01."""
    return re.sub(r"/(19|20)\d\d(-\d\d){0,2}(/\d{1,3})*$", "", folder)


def rotated(captures):
    """The captures that one sensor wrote one after the other, together: lists of paths, in time order.
    `captures`: [(path, first time, last time)]. They are in one folder (undated), named alike but for
    their digits, and none begins before the one before it ends."""
    sensors = []                                       # [paths, folder and name without digits, last time]
    for path, start, end in sorted(captures, key=lambda c: (c[1], c[0])):
        folder, name = os.path.split(path)
        alike = undated(folder), re.sub(r"\d+", "", name)
        before = [s for s in sensors if s[1] == alike and s[2] <= start + NEGLIGIBLE]
        if before:
            sensor = max(before, key=lambda s: (len(commonprefix([s[0][-1], path])), s[2]))
            sensor[0].append(path)
            sensor[2] = max(end, start)
        else:
            sensors.append([[path], alike, max(end, start)])
    return [paths for paths, _, _ in sensors]


def zeek_sensor(path):
    """What tells one Zeek sensor's logs from another's: their folder (undated), and what a name says
    besides the log's kind and the time."""
    folder, name = os.path.split(path)
    rest = re.sub(r"^(conn|dns|dhcp)", "", name)
    if sum(c.isdigit() for c in rest) >= 6:            # a time: conn.13:00:00-14:00:00.log.gz
        rest = re.sub(r"[\d:._-]*(?=\.log|\.json|$)", "", rest, count=1)
    return undated(folder), re.sub(r"\.gz$", "", rest)
