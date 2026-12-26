"""Connection graph: a NetworkX DiGraph with one edge per host pair, initiator -> responder.

Each edge carries the sorted start times (`starts`) and the sorted end times (`ends`) of the
flows from src to dst, epoch seconds. That is enough to tell when any of them was open: as many
as had started by then, less those that had ended. `paired` has the end of each flow in the
order of `starts`; it is the same array as `ends` when that is their order too. The flows
themselves are in the FlowStore (store.py). Time-ordered searches visit each host pair once
instead of every flow.
"""
from array import array
from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import islice
from operator import gt

import networkx as nx

from .work import check

INF = float("inf")


def build_graph(flows, like=None):
    """flows: (src, dst, start, end) of each. An edge that `like`, another graph, has with the same times is used in
    both: most pairs' flows all pass a filter, and the edges are most of a graph's memory."""
    starts, ends = defaultdict(lambda: array("d")), defaultdict(lambda: array("d"))
    for src, dst, start, end in flows:
        starts[(src, dst)].append(start)
        ends[(src, dst)].append(end if end > start else start)
    g = nx.DiGraph()
    g.edge_attr_dict_factory = lambda: edge                    # add_edge() would copy it
    for pair in list(starts):
        check()
        edge = _edge(starts.pop(pair), ends.pop(pair))
        known = like.get_edge_data(*pair) if like is not None else None
        if known and known["starts"] == edge["starts"] and known["paired"] == edge["paired"]:
            edge = known
        g.add_edge(*pair)
    del g.edge_attr_dict_factory
    return g


def _edge(starts, ends):
    """An edge's times, from the start and the end of each flow, in the same order."""
    if any(map(gt, starts, islice(starts, 1, None))):          # not by start yet
        rows = sorted(zip(starts, ends))
        starts, ends = array("d", (s for s, _ in rows)), array("d", (e for _, e in rows))
    by_end = array("d", sorted(ends))
    return {"starts": starts, "ends": by_end, "paired": by_end if ends == by_end else ends}


def closed_during(edge, lo, hi):
    """The edge with only the flows that weren't open at any time in [lo, hi]; None if there are none."""
    if lo > hi:
        return edge
    starts, paired = edge["starts"], edge["paired"]
    i = bisect_right(starts, hi)
    before = [(s, e) for s, e in zip(starts[:i], paired) if e < lo] if lo > -INF else []
    if not before and i == len(starts):
        return None
    return _edge(array("d", (s for s, _ in before)) + starts[i:], array("d", (e for _, e in before)) + paired[i:])


def count_open(edge, lo, hi):
    """How many of the edge's flows were open at some moment in [lo, hi]."""
    return max(0, bisect_right(edge["starts"], hi) - bisect_left(edge["ends"], lo)) if lo <= hi else 0


def first_open(edge, lo, hi):
    """The first moment in [lo, hi] at which one of the edge's flows was open, or None."""
    if lo > hi:
        return None
    starts = edge["starts"]
    i = bisect_right(starts, lo)
    if i > bisect_left(edge["ends"], lo):                      # more have started than ended
        return lo
    return starts[i] if i < len(starts) and starts[i] <= hi else None


def last_open(edge, lo, hi):
    """The last moment in [lo, hi] at which one of the edge's flows was open, or None."""
    if lo > hi:
        return None
    ends = edge["ends"]
    i = bisect_left(ends, hi)
    if bisect_right(edge["starts"], hi) > i:                   # more have started than ended
        return hi
    return ends[i - 1] if i and ends[i - 1] >= lo else None


def runs(edge, window, lo, hi):
    """When the edge's flows were open in [lo, hi], as runs [(first, last), ...]: within a run no
    flow was open for at most `window` at a time, and between runs for longer than that."""
    first = first_open(edge, lo, hi)
    if first is None:
        return []
    last = last_open(edge, lo, hi)
    starts, ends, breaks = edge["starts"], edge["ends"], _breaks(edge, window)
    i, j = bisect_right(starts, first) - 1, bisect_right(starts, last) - 1
    out = []
    for k in breaks[bisect_left(breaks, i):bisect_left(breaks, j)]:
        out.append((first, ends[k]))
        first = starts[k + 1]
    out.append((first, last))
    return out


def _breaks(edge, window):
    """Indices k where no flow was open for longer than `window` before starts[k + 1], kept on the
    edge for the last window asked for, so finding runs costs a binary search instead of a scan.
    (If the k + 1 earliest ends come before that start, they are those of the k + 1 flows that
    started before it: the others end after they start.)"""
    if window == INF:
        return ()
    cached = edge.get("breaks")
    if cached is None or cached[0] != window:
        starts, ends = edge["starts"], edge["ends"]
        cached = edge["breaks"] = (window, array("l", (k for k in range(len(starts) - 1)
                                                       if starts[k + 1] - ends[k] > window)))
    return cached[1]
