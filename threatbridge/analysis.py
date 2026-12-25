"""Time-respecting traversal of the connection graph: threat lines and attack paths.

The attacker moves over a connection X -> Y at some moment while it is open, no earlier than
they reached X, and leaves a host at most `window` seconds after reaching it. A host the analyst
marked compromised (Mark) stays compromised: it can be left at any later time. Where a host
called a marked one, the attacker may control the caller through that connection (a reverse
shell): the first step out of a marked host may be such a call back, and only the first. An
optional `bounds` (lo, hi) is the analyst's time range: only what is open within it counts,
while it is within it. `slack` is how far apart two clocks may be: every comparison of two times
allows for it.

The searches are exact under that rule. The attacker may have reached a host at many times,
and a later arrival can open a hop an earlier one can't (its window ends later), so each host
keeps every time it could be left at (forward) or entered at (backward) as a set of intervals,
not just the earliest arrival. A hop over a busy host pair is found by binary search on the
pair's sorted flow times (graph.py), so it costs no more than over a quiet one.

Times are epoch seconds. Interval sets are sorted lists of disjoint closed intervals.

The hot loops read the DiGraph's adjacency dicts (g._succ, g._pred) directly: networkx's
read-only views around them cost about half the time of a search on a busy case.
"""
import heapq
from collections import namedtuple
from dataclasses import dataclass, field

from .graph import closed_during, first_open, last_open, runs

INF = float("inf")

# One step, at a moment its flow was open: from src to dst. A call back runs over a flow the
# other way, that dst opened to src.
Hop = namedtuple("Hop", "src dst time back", defaults=(False,))

# What a mark says of its host: the attacker was in by `by`, and active on it from `since` on
# (epoch; None: unknown).
Mark = namedtuple("Mark", "by since", defaults=(None, None))


def _stays(marks, slack):
    """{marked host: the earliest time the attacker may have left it at}."""
    return {h: -INF if m.since is None else m.since - slack for h, m in (marks or {}).items()}


def _calls(marks, host, slack, bounds, g, blocked):
    """Who called the marked `host`, other than as the attacker's way in: {caller: edge}, with
    only the flows that weren't open at any time in `bounds` at which the attacker could have
    come over them: by the time they were in, and once they were active on the caller, if it is
    marked."""
    stays, by = _stays(marks, slack), marks[host].by
    by = INF if by is None else by + slack
    out = {}
    for caller, edge in g._pred[host].items():
        if caller != host and caller not in blocked:
            edge = closed_during(edge, max(stays.get(caller, -INF), bounds[0]), min(by, bounds[1]))
            if edge:
                out[caller] = edge
    return out


# ---- interval sets ------------------------------------------------------------------------

def merge(intervals):
    out = []
    for lo, hi in sorted(intervals):
        if out and lo <= out[-1][1]:
            if hi > out[-1][1]:
                out[-1] = (out[-1][0], hi)
        else:
            out.append((lo, hi))
    return out


def intersect(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def subtract(a, b):
    """The parts of `a` not in `b`. A shared end point may stay in; that only repeats work.

    Both are sorted, so one pass: each interval of `a` is cut at the intervals of `b` that
    overlap it, and `j` skips those of `b` that end before it."""
    out, j = [], 0
    for lo, hi in a:
        while j < len(b) and b[j][1] < lo:
            j += 1
        k, start, cut = j, lo, False
        while k < len(b) and b[k][0] <= hi:
            if b[k][0] > start:
                out.append((start, b[k][0]))
            start, cut = max(start, b[k][1]), True
            k += 1
        if start < hi or (start == hi and not cut):
            out.append((start, hi))
    return out


def _clip(intervals, bounds):
    return intersect(intervals, [bounds]) if bounds != (-INF, INF) else intervals


def _found(edge, intervals, window):
    """Runs of the moments within the interval set at which one of the edge's flows was open."""
    return [r for lo, hi in intervals for r in runs(edge, window, lo, hi)]


# ---- reachability: threat lines -----------------------------------------------------------

@dataclass
class Reach:
    forward: bool
    # host -> interval set of the times a hop out of it (forward) or into it (backward) may be
    # made at. For a source, what it was given; for others, what the hops found give.
    allowed: dict
    hops: dict = field(default_factory=dict)   # host -> fewest hops from the sources
    via: dict = field(default_factory=dict)    # host -> the Hop that reached it in that many
    truncated: bool = False                    # stopped at max_hosts


def spread(g, sources, window, max_hops, forward=True, blocked=frozenset(), max_hosts=None,
           bounds=(-INF, INF), record=None, stays=None, slack=0.0):
    """Every host reachable from `sources` ({host: interval set}) under the time rule, within
    max_hops hops: forward along flows out of hosts, backward along flows into them.

    Layer k adds what k-hop chains reach. Each layer starts only from the time intervals the
    previous layer added, so a flow is looked at about once per search. With `record` (a
    dict), every hop of those chains goes into it: {(src, dst): [runs of the moments it was
    made]}. `stays`: the marked hosts (_stays)."""
    r = Reach(forward, {h: _clip(merge(iv), bounds) for h, iv in sources.items()})
    r.hops = {h: 0 for h in sources}
    rule = _Rule(window, stays or {}, slack)
    delta = dict(r.allowed)
    for k in range(1, max_hops + 1):
        found, best = _layer(g, delta, rule, forward, blocked, record)
        delta = {}
        for y, intervals in sorted(found.items()):
            new = subtract(_clip(merge(intervals), bounds), r.allowed.get(y, []))
            if not new:
                continue
            if y not in r.allowed:                    # reached for the first time
                if max_hosts and len(r.allowed) >= max_hosts:
                    r.truncated = True
                    continue
                r.hops[y], r.via[y] = k, best[y]
            r.allowed[y] = merge(r.allowed.get(y, []) + new)
            delta[y] = new
        if not delta:
            break
    return r


class _Rule:
    """The time rule between two hops: how long after a host is reached it may be left."""

    def __init__(self, window, stays, slack):
        self.window, self.stays, self.slack = window, stays, slack

    def leave(self, host, arrivals):
        """When `host` may be left, having been reached at `arrivals` (runs)."""
        if host in self.stays:
            return [(max(arrivals[0][0] - self.slack, self.stays[host]), INF)]
        return [(a - self.slack, b + self.window + self.slack) for a, b in arrivals]

    def enter(self, host, departures):
        """When `host` may be reached, to be left at `departures` (runs)."""
        if host in self.stays:
            return [(-INF, departures[-1][1] + self.slack)]
        return [(a - self.window - self.slack, b + self.slack) for a, b in departures]

    def leaving(self, host, intervals):
        """`intervals`, but for the times before the attacker was active on `host`."""
        since = self.stays.get(host, -INF)
        return intervals if since == -INF else intersect(intervals, [(since, INF)])


def _layer(g, delta, rule, forward, blocked, record):
    """One hop on from each host in `delta` ({host: the intervals newly allowed there}):
    ({next host: the intervals those hops allow there, unmerged}, {next host: the Hop shown
    for it}). With `record`, the runs of every hop found go into it (see spread)."""
    found, best = {}, {}
    for x, intervals in delta.items():
        if x not in g:
            continue
        for y, edge in (g._succ[x] if forward else g._pred[x]).items():
            if y == x or y in blocked:
                continue
            found_runs = _found(edge, intervals if forward else rule.leaving(y, intervals), rule.window)
            if not found_runs:
                continue
            if record is not None:
                record.setdefault((x, y) if forward else (y, x), []).extend(found_runs)
            if forward:
                found.setdefault(y, []).extend(rule.leave(y, found_runs))
                hop = Hop(x, y, found_runs[0][0])                 # earliest arrival
                if y not in best or hop.time < best[y].time:
                    best[y] = hop
            else:
                found.setdefault(y, []).extend(rule.enter(y, found_runs))
                hop = Hop(y, x, found_runs[-1][1])                # latest departure
                if y not in best or hop.time > best[y].time:
                    best[y] = hop
    return found, best


def tree_edges(r):
    """(src, dst, interval set) for the hop that reached each host: the times at which open flows
    on that host pair fit the line."""
    return [(h.src, h.dst, r.allowed[h.src] if r.forward else r.allowed[h.dst])
            for h in r.via.values()]


def threat_line(g, a, b, first, last, window, max_hops, blocked=frozenset(), max_hosts=None,
                bounds=(-INF, INF), marks=None, slack=0.0):
    """Everything time-consistent with the conversation a -> b, whose flows were open in
    [first, last]: who could have reached `a` before it (up), and where `b` could have gone
    after it (down). marks: {host: Mark}."""
    selected = runs(g[a][b], window, max(first, bounds[0]), min(last, bounds[1]))
    stays = _stays(marks, slack)
    rule = _Rule(window, stays, slack)
    up = spread(g, {a: rule.enter(a, selected) if selected else []}, window, max_hops, False,
                blocked, max_hosts, bounds, stays=stays, slack=slack)
    down = spread(g, {b: rule.leave(b, selected) if selected else []}, window, max_hops, True,
                  blocked, max_hosts, bounds, stays=stays, slack=slack)
    return up, down


# ---- suspect flows: the lines into and out of marked hosts --------------------------------

# When flows are suspect, {(src, dst): interval set}: on a line into or out of a marked host
# (lines), or because src called the marked host dst (back).
Suspects = namedtuple("Suspects", "lines back")


def suspects(g, marks, window, max_hops, blocked=frozenset(), bounds=(-INF, INF), slack=0.0):
    """The suspect flows (D16): a flow is suspect if, at a moment it was open, it is a hop of a
    time-ordered chain that ends at a marked host by the time the attacker was in, or of one that
    starts at a marked host while they were active on it; at most max_hops hops, as spread()
    follows them. So is one to a marked host while they were active on it that can't have been
    their way in (_calls): they may control its other end through it. That is one step: the lines
    don't go on from there. marks: {host: Mark}."""
    lines, back = {}, {}
    stays = _stays(marks, slack)
    for host, mark in sorted(marks.items()):
        if host not in g or host in blocked:
            continue
        into = [(-INF, INF if mark.by is None else mark.by + slack)]
        active = [(stays[host], INF)]
        spread(g, {host: into}, window, max_hops, False, blocked, bounds=bounds, record=lines, stays=stays, slack=slack)
        spread(g, {host: active}, window, max_hops, True, blocked, bounds=bounds, record=lines, stays=stays, slack=slack)
        for caller, edge in _calls(marks, host, slack, bounds, g, blocked).items():
            back[(caller, host)] = _found(edge, _clip(active, bounds), window)
    return Suspects(*({pair: merge(found) for pair, found in kind.items() if found} for kind in (lines, back)))


# ---- every path between two hosts: attack paths -------------------------------------------

MAX_STEPS = 500_000   # hops tried per search, so a pathological graph can't hang a request


def spread_into(g, b, marks, max_hops, blocked=frozenset(), slack=0.0, bounds=(-INF, INF)):
    """What the path search needs to prune with: the hosts that might still reach b in time, fewer
    than max_hops hops away, each with its fewest hops to b and the latest time it could be
    reached at.

    Both are optimistic (hops ignore time, times ignore the Window and the number of hops), so
    pruning on them never loses a path; paths_between() checks every hop exactly. The deadline at
    b itself is exact: nothing else checks it."""
    stays, by = _stays(marks, slack), marks[b].by if b in marks else None
    deadline = min(INF if by is None else by + slack, bounds[1])
    hops = _hops_to(g, b, max_hops, blocked)
    if deadline == INF:                          # time can't rule anything out
        return Reach(False, {h: [(-INF, INF)] for h in hops}, hops=hops)
    # Each hop may be made up to `slack` after the next. All of that is allowed at once, so that
    # going back never gains time: each host is then settled once, the latest first.
    spare = max_hops * slack
    latest, heap = {b: deadline}, [(-deadline, b)]
    while heap:
        t, y = heapq.heappop(heap)
        t = -t
        if t < latest[y]:
            continue
        for x, edge in g._pred[y].items():
            if x not in hops or latest.get(x, -INF) >= t:
                continue
            last = last_open(edge, max(bounds[0], stays.get(x, -INF)), t + spare)
            if last is not None and min(last, t) > latest.get(x, -INF):
                latest[x] = min(last, t)
                heapq.heappush(heap, (-latest[x], x))
    return Reach(False, {h: [(-INF, t if h == b else min(t + spare, bounds[1]))] for h, t in latest.items()},
                 hops={h: hops[h] for h in latest})


def _hops_to(g, b, max_hops, blocked):
    """{host: the fewest hops from it to b}, time ignored, for the hosts fewer than max_hops
    away."""
    hops, frontier = {b: 0}, [b]
    for k in range(1, max_hops):
        nxt = []
        for y in frontier:
            for x in g._pred[y]:
                if x not in hops and x not in blocked:
                    hops[x] = k
                    nxt.append(x)
        frontier = nxt
    return hops


def paths_between(g, a, b, marks, window, max_hops, blocked=frozenset(), slack=0.0,
                  bounds=(-INF, INF), max_paths=None, into_b=None, calls=None):
    """Every path a -> ... -> b, no host twice, whose hops chain under the time rule: the first
    leaves a when the attacker was active on it (marks[a].since; None: any time), the last reaches
    b by the time they were in (marks[b].by; None: any time). marks: {host: Mark}, those of
    other hosts on the way included; a and b count as marked.
    into_b: spread_into() for b, to share between searches towards the same b.
    calls: {host: edge}, the flows to a, one edge for each host that called it; the first hop
    may be a call back over one of them.

    Returns ([[Hop, ...], ...], truncated). Paths come shortest first, then by arrival at b.
    Each is shown by one chain of moves: the earliest arrival at b, and before each hop the
    latest move that leads to it. truncated: stopped at max_paths or MAX_STEPS.
    """
    if a == b or a not in g or b not in g or a in blocked or b in blocked:
        return [], False
    marks = {a: Mark(), b: Mark(), **(marks or {})}
    rule = _Rule(window, _stays(marks, slack), slack)
    if into_b is None:
        into_b = spread_into(g, b, marks, max_hops, blocked, slack, bounds)
    found, steps = [], 0
    nexts = {}

    def onward(x):
        # x's successors that can still reach b, in a fixed order: computed once per host, so
        # a hub with many dead-end peers is scanned once, and a capped list doesn't depend on
        # the order the evidence was read in. Out of a, who called it too.
        if x not in nexts:
            nexts[x] = sorted(((y, False, e) for y, e in g._succ[x].items() if y in into_b.hops), key=lambda n: n[0])
            if x == a:
                nexts[x] += sorted(((y, True, e) for y, e in (calls or {}).items() if y in into_b.hops), key=lambda n: n[0])
        return nexts[x]

    class Stop(Exception):
        pass

    def search(x, leave, hosts, entered, length):
        # leave: when hosts[-1] can be left; entered[i]: hop i's edge, whether it is a call back,
        # and the times it could be made at.
        nonlocal steps
        left = length - (len(hosts) - 1)              # hops still to take, including this one
        for y, back, edge in onward(x):
            if y in hosts:                            # (blocked hosts never reach b)
                continue
            if (y == b) != (left == 1) or into_b.hops.get(y, INF) > left - 1:
                continue                # b not reached in exactly `length` hops, or not in time
            steps += 1
            if steps > MAX_STEPS:
                raise Stop
            allowed = intersect(leave, into_b.allowed[y])
            arrivals = _found(edge, allowed, window)
            if not arrivals:
                continue
            taken = entered + [(edge, back, allowed)]
            if y == b:
                found.append(_chain(hosts + [b], taken, rule))
                if max_paths and len(found) > max_paths:
                    raise Stop
                continue
            search(y, _clip(merge(rule.leave(y, arrivals)), bounds), hosts + [y], taken, length)

    truncated = False
    try:
        for length in range(1, max_hops + 1):     # shortest first, so a cut keeps those
            search(a, _clip([(rule.stays[a], INF)], bounds), [a], [], length)
    except Stop:
        truncated = True
    found.sort(key=lambda p: (len(p), p[-1].time, [(h.dst, h.back) for h in p]))
    return found[:max_paths] if max_paths else found, truncated


def _chain(hosts, entered, rule):
    """One chain of moves along `hosts`: the earliest arrival at the last host, and before each
    hop the latest move that fits (allowed for that hop, and in time for the next)."""
    edge, back, allowed = entered[-1]
    t = min(s for s in (first_open(edge, lo, hi) for lo, hi in allowed) if s is not None)
    hops = [Hop(hosts[-2], hosts[-1], t, back)]
    for i in range(len(hosts) - 2, 0, -1):
        edge, back, allowed = entered[i - 1]
        t = max(s for s in (last_open(edge, lo, hi) for lo, hi in intersect(allowed, rule.enter(hosts[i], [(t, t)])))
                if s is not None)
        hops.append(Hop(hosts[i - 1], hosts[i], t, back))
    return hops[::-1]


def attack_paths(g, marks, window, max_hops, blocked=frozenset(), slack=0.0, bounds=(-INF, INF),
                 max_paths=None):
    """The paths between each ordered pair of marked hosts (see paths_between). marks: {host:
    Mark}. Returns [(a, b, [[Hop, ...], ...], truncated), ...] for the pairs with paths;
    max_paths per pair."""
    out = []
    usable = [h for h in sorted(marks) if h in g and h not in blocked]
    calls = {h: called(g, marks, h, blocked, slack, bounds) for h in usable}
    for b in usable:
        into_b = spread_into(g, b, marks, max_hops, blocked, slack, bounds)
        for a in usable:
            paths, cut = paths_between(g, a, b, marks, window, max_hops, blocked, slack, bounds, max_paths, into_b, calls[a])
            if paths:
                out.append((a, b, paths, cut))
    out.sort(key=lambda pair: pair[:2])
    return out


def called(g, marks, host, blocked=frozenset(), slack=0.0, bounds=(-INF, INF)):
    """The calls back that a path out of the marked `host` may start with, {caller: edge}: every
    flow from a host nobody marked, and from a marked one those that can't have been the way in
    (_calls), as the paths from there to `host` have the rest."""
    others = {y: e for y, e in g._pred[host].items() if y != host and y not in blocked and y not in marks}
    return {**others, **{y: e for y, e in _calls(marks, host, slack, bounds, g, blocked).items() if y in marks}}
