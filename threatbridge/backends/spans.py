"""Times and spans of time as the case's searches use them, and as answers tell them.

Times reach the browser rounded down to the millisecond (fmt_time) and come back that way, so what
is asked of a case allows for TIME_SLACK either side. The searches allow for the sources' clocks, too
(CaseFiles.slack).
"""
import math
from datetime import datetime, timezone

from .. import analysis
from ..graph import count_open, first_open, last_open
from ..query import fmt_time, parse_time

TIME_SLACK = 0.001


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc)


def iso(epoch):
    """Epoch seconds as answers and marks write a time; None for None."""
    return None if epoch is None else fmt_time(utc(epoch))


def since_epoch(t):
    return t.timestamp() if t else None


def epoch_of(text):
    """A time as answers and marks write it, in epoch seconds."""
    return parse_time(text).timestamp()


def epochs(bounds):
    """A time range (datetimes, None: open) in epoch seconds, widened by TIME_SLACK."""
    lo, hi = bounds
    return (lo.timestamp() - TIME_SLACK if lo else -analysis.INF,
            hi.timestamp() + TIME_SLACK if hi else analysis.INF)


def to_ms(epoch):
    """Epoch seconds as they are once written by fmt_time() and read again."""
    part, whole = math.modf(epoch)
    return (int(whole) * 1000 + round(part * 1e6) // 1000) / 1000


def slacked(intervals):
    """Intervals [(first, last)], in epoch seconds, widened by TIME_SLACK."""
    return [(first - TIME_SLACK, last + TIME_SLACK) for first, last in intervals]


def clipped(intervals, lo, hi):
    """What of the intervals lies in [lo, hi]."""
    return [(max(a, lo), min(b, hi)) for a, b in intervals if max(a, lo) <= min(b, hi)]


def as_told(intervals):
    """Intervals widened by TIME_SLACK, as an answer tells them."""
    return [[iso(a + TIME_SLACK), iso(b - TIME_SLACK)] for a, b in intervals]


def open_span(first, end, intervals):
    """The first and last moment within `intervals` (sorted, disjoint) at which flows were open that
    were each open in one of them: the first of them started at `first`, the last ended at `end`."""
    return (next(max(lo, first) for lo, hi in intervals if hi >= first),
            next(min(hi, end) for lo, hi in reversed(intervals) if lo <= end))


def between(g, a, b, lo, hi):
    """(flows, first moment, last moment) of the flows from a to b open in [lo, hi]; (0, None, None)
    if none."""
    n = count_open(g[a][b], lo, hi) if g.has_edge(a, b) else 0
    return (n, *unslacked(first_open(g[a][b], lo, hi), last_open(g[a][b], lo, hi), lo, hi)) if n else (0, None, None)


def unslacked(first, last, lo, hi):
    """The first and last moment at which flows were open that were in [lo, hi], a span widened by TIME_SLACK, back
    within that span: asked for with these times, the same flows are found."""
    lo, hi = lo + TIME_SLACK, hi - TIME_SLACK
    return min(max(first, lo), hi), max(min(last, hi), lo)
