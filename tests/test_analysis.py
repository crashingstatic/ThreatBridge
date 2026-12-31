"""Threat lines and attack paths: time-respecting traversal of the connection graph."""
import itertools
import random
import time

import pytest

from threatbridge import analysis
from threatbridge import graph
from threatbridge.analysis import Hop, Mark
from threatbridge.model import Flow


H = 3600.0
DAY = 24 * H
W = DAY  # per-hop window used in most tests
INF = analysis.INF


def f(src, dst, start, end=None):
    """A flow; over at once if no end is given."""
    return Flow(src, dst, 50000, 445, "tcp", start, start if end is None else end, 2, 120, "x")


def build_graph(flows):
    return graph.build_graph((x.src, x.dst, x.start, x.end) for x in flows)


def paths_between(g, a, b, since, by, window, max_hops, marks=None, **kw):
    """analysis.paths_between, with the attacker active on a from `since` and in on b by `by`."""
    return analysis.paths_between(g, a, b, {**(marks or {}), a: Mark(since=since), b: Mark(by=by)}, window, max_hops, **kw)


def at(**times):
    """Marks of hosts the attacker reached, and was active on, at these times (None: unknown)."""
    return {h: Mark(t, t) for h, t in times.items()}


def hosts(path):
    return [path[0].src] + [h.dst for h in path]


def path_hosts(pairs):
    return [(a, b, [hosts(p) for p in paths], cut) for a, b, paths, cut in pairs]


# phish -> ws -> fs -> dc -> backup, with noise that breaks time order or the window.
FLOWS = [
    f("evil", "ws", 1 * H),
    f("ws", "fs", 2 * H),
    f("fs", "dc", 3 * H),
    f("dc", "backup", 4 * H),
    f("dc", "printer", 2.5 * H),       # before dc was reached: not part of the line
    f("fs", "nas", 3 * H + 2 * DAY),   # more than a window after fs was reached
    f("old", "ws", 0.5 * H),           # also reached ws before the selected hop
    f("ws", "ws", 2 * H),              # self-connection
]


G = build_graph(FLOWS)


# ---- interval sets ------------------------------------------------------------------------

@pytest.mark.parametrize("given,merged", [
    ([], []),
    ([(3, 4), (1, 2)], [(1, 2), (3, 4)]),                  # unsorted
    ([(1, 2), (2, 3)], [(1, 3)]),                          # touching
    ([(1, 10), (2, 3)], [(1, 10)]),                        # nested
    ([(5, 5), (5, 5)], [(5, 5)]),                          # repeated point
])
def test_merge(given, merged):
    assert analysis.merge(given) == merged
    assert analysis.merge(iter(given)) == merged           # any iterable


@pytest.mark.parametrize("a,b,out", [
    ([], [(0, 1)], []),
    ([(0, 5)], [(5, 9)], [(5, 5)]),                        # touching: one point in common
    ([(0, 2), (4, 6), (8, 10)], [(1, 9)], [(1, 2), (4, 6), (8, 9)]),
    ([(0, 10)], [(2, 3), (5, 6)], [(2, 3), (5, 6)]),
])
def test_intersect(a, b, out):
    assert analysis.intersect(a, b) == out
    assert analysis.intersect(b, a) == out


@pytest.mark.parametrize("a,b,out", [
    ([(0, 10)], [], [(0, 10)]),
    ([(0, 10)], [(0, 10)], []),                            # covered exactly
    ([(0, 10)], [(-5, 20)], []),
    ([(0, 10)], [(3, 4)], [(0, 3), (4, 10)]),              # a hole
    ([(0, 10)], [(2, 3), (5, 6)], [(0, 2), (3, 5), (6, 10)]),  # several holes
    ([(5, 5)], [(0, 10)], []),                             # a covered point
    ([(5, 5)], [(6, 10)], [(5, 5)]),                       # a point outside
    ([(0, 4), (6, 10)], [(2, 8)], [(0, 2), (8, 10)]),
])
def test_subtract(a, b, out):
    assert analysis.subtract(a, b) == out


@pytest.mark.parametrize("seed", range(40))
def test_interval_sets_against_point_sets(seed):
    rng = random.Random(seed)

    def rand_set():
        return analysis.merge((x, x + rng.choice([0, 0, 1, 2, 3]))
                              for x in (rng.randint(0, 30) for _ in range(rng.randint(0, 6))))

    def points(s):
        return {x / 2 for x in range(-2, 70) if any(lo <= x / 2 <= hi for lo, hi in s)}
    a, b = rand_set(), rand_set()
    assert points(analysis.intersect(a, b)) == points(a) & points(b)
    left = points(analysis.subtract(a, b))
    assert points(a) - points(b) <= left <= points(a)       # nothing lost; extras only on b's edges
    assert all(x in points(b) and (x - 0.5 not in points(b) or x + 0.5 not in points(b))
               for x in left & points(b))


# ---- graph helpers ------------------------------------------------------------------------

def test_when_connections_were_open():
    # Open 10 to 14, 12 to 13 and at 20.
    e = build_graph([f("a", "b", 12, 13), f("a", "b", 10, 14), f("a", "b", 20)])["a"]["b"]
    assert [graph.count_open(e, *span) for span in ((0, 9), (0, 10), (12, 12), (13.5, 19), (14, 20), (15, 19), (21, 30), (5, 4))] == \
        [0, 1, 2, 1, 2, 0, 0, 0]
    assert [graph.first_open(e, *span) for span in ((0, 9), (0, 30), (11, 30), (14, 30), (15, 30), (15, 19), (21, 30), (30, 0))] == \
        [None, 10, 11, 14, 20, None, None, None]
    assert [graph.last_open(e, *span) for span in ((0, 9), (0, 30), (0, 13.5), (0, 19), (0, 14), (15, 19), (21, 30), (30, 0))] == \
        [None, 20, 13.5, 14, 14, None, None, None]
    assert graph.first_open(e, -INF, INF) == 10 and graph.last_open(e, -INF, INF) == 20
    # A clock that went back: a flow never ends before it starts.
    assert list(build_graph([f("a", "b", 5, 3)])["a"]["b"]["ends"]) == [5]


def test_graphs_share_the_edges_that_are_the_same():
    """A graph per filter took 165 MB each on a million flows, nearly all of it copies."""
    rows = [("a", "b", 1, 2), ("a", "b", 3, 4), ("b", "c", 5, 6), ("c", "d", 7, 8), ("d", "e", 9, 10)]
    whole = graph.build_graph(rows)
    g = graph.build_graph([rows[1], rows[0], rows[2], ("c", "d", 7, 9), ("d", "e", 8, 10), ("e", "f", 1, 1)], whole)
    assert g["a"]["b"] is whole["a"]["b"] is g.pred["b"]["a"] and g["b"]["c"] is whole["b"]["c"]
    # As many flows, but others: a filter can name connections that were refused, which aren't in the main graph.
    assert [list(zip(e["starts"], e["paired"])) for e in (g["c"]["d"], g["d"]["e"], g["e"]["f"])] == [[(7, 9)], [(8, 10)], [(1, 1)]]
    assert [list(zip(whole[x][y]["starts"], whole[x][y]["paired"])) for x, y in (("a", "b"), ("c", "d"), ("d", "e"))] == \
        [[(1, 2), (3, 4)], [(7, 8)], [(9, 10)]] and "f" not in whole
    g.add_edge("x", "y")                                                       # what is added later is its own
    g.add_edge("y", "z")
    assert g["x"]["y"] == g["y"]["z"] == {} and g["x"]["y"] is not g["y"]["z"]


def test_an_edge_without_the_flows_open_at_some_time():
    # Open 10 to 14, 12 to 13 and at 20: read out of order, so an end belongs to its start.
    e = build_graph([f("a", "b", 20), f("a", "b", 12, 13), f("a", "b", 10, 14)])["a"]["b"]
    left = lambda lo, hi: list(zip(c["starts"], c["paired"])) if (c := graph.closed_during(e, lo, hi)) else None  # noqa: E731
    assert left(13.5, 19) == [(12, 13), (20, 20)] and left(14, 20) == [(12, 13)] and left(-INF, 11) == [(12, 13), (20, 20)]
    assert left(13, INF) is None and left(-INF, INF) is None and left(5, 4) == [(10, 14), (12, 13), (20, 20)]
    c = graph.closed_during(build_graph([f("a", "b", 1, 9), f("a", "b", 2, 3), f("a", "b", 20)])["a"]["b"], 15, 25)
    assert (list(c["starts"]), list(c["ends"])) == ([1, 2], [3, 9])     # its ends sorted again


def test_runs_edge_cases():
    g = build_graph([f("a", "b", t) for t in (1, 1, 2, 4, 4, 9)])
    e = g["a"]["b"]
    assert graph.runs(e, 0, 0, 10) == [(1, 1), (2, 2), (4, 4), (9, 9)]   # equal times: one run
    assert graph.runs(e, 2, 0, 10) == [(1, 4), (9, 9)]
    assert graph.runs(e, 2, 5, 3) == []                                  # empty range
    assert graph.runs(e, 2, -INF, INF) == [(1, 4), (9, 9)]
    assert graph.runs(e, 5, 0, 10) == [(1, 9)]                           # the cache follows the window
    assert graph.runs(e, 2, 4, 4) == [(4, 4)]
    assert graph.runs(e, INF, 0, 10) == [(1, 9)]
    # A long session bridges the gaps beneath it; the range cuts it.
    e = build_graph([f("a", "b", 0, 20), f("a", "b", 2, 3), f("a", "b", 25)])["a"]["b"]
    assert graph.runs(e, 1, 5, 30) == [(5, 20), (25, 25)] and graph.runs(e, 1, 5, 7) == [(5, 7)]


# ---- reachability and threat lines --------------------------------------------------------

def test_threat_line_follows_time_order():
    up, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 6)
    assert set(up.via) == {"evil", "old"}
    assert set(down.via) == {"dc", "backup"}
    assert {h: hop.time for h, hop in down.via.items()} == {"dc": 3 * H, "backup": 4 * H}
    assert down.hops["backup"] == 2 and not down.truncated


def test_window_and_hop_limit():
    _, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, 3 * DAY, 6)
    assert "nas" in down.via                         # a wider window lets the late hop in
    _, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 1)
    assert set(down.via) == {"dc"}


def test_blocked_hosts_are_not_traversed_and_cap_truncates():
    _, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 6, blocked={"dc"})
    assert down.via == {}
    up, _ = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 6, max_hosts=2)
    assert len(up.allowed) == 2 and up.truncated


def test_tree_edges_carry_the_times_that_fit():
    up, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 6)
    assert sorted(analysis.tree_edges(down)) == [("dc", "backup", [(3 * H, 3 * H + W)]),
                                                 ("fs", "dc", [(2 * H, 2 * H + W)])]
    assert sorted(analysis.tree_edges(up)) == [("evil", "ws", [(2 * H - W, 2 * H)]),
                                               ("old", "ws", [(2 * H - W, 2 * H)])]


def test_time_range_bounds_both_searches():
    # Only flows starting 1.5h-3.5h: evil's and old's hops into ws, and dc -> backup, fall outside.
    up, down = analysis.threat_line(G, "ws", "fs", 2 * H, 2 * H, W, 6, bounds=(1.5 * H, 3.5 * H))
    assert up.via == {} and set(down.via) == {"dc"}
    assert analysis.tree_edges(down) == [("fs", "dc", [(2 * H, 3.5 * H)])]


def test_a_later_arrival_can_open_a_hop_the_earliest_cannot():
    # a -> b at 1h and at 10h; b -> c at 30h. Only the 10h arrival is within a day of it.
    g = build_graph([f("a", "b", 1 * H), f("a", "b", 10 * H), f("b", "c", 30 * H)])
    r = analysis.spread(g, {"a": [(0, W)]}, W, 6)
    assert set(r.via) == {"b", "c"} and r.via["b"].time == 1 * H      # shown: earliest arrival
    up = analysis.spread(g, {"c": [(30 * H - W, 30 * H)]}, W, 6, forward=False)
    assert set(up.via) == {"b", "a"} and up.via["a"].time == 10 * H    # shown: latest departure
    paths, cut = paths_between(g, "a", "c", 0, None, W, 6)
    assert paths == [[Hop("a", "b", 10 * H), Hop("b", "c", 30 * H)]] and not cut


def test_the_hop_shown_is_the_one_nearest_the_selected_connection():
    # v reached both a and b, which both reached x: of v's hops, the later one is shown before
    # the connection, and of x's ways on to t, the earlier one after it, whatever the order.
    for order in ((0, 500), (500, 0)):
        g = build_graph([f("v", "a", order[0]), f("v", "b", order[1]), f("a", "x", 1000), f("b", "x", 1000),
                         f("x", "y", 1100), f("y", "c", 1200), f("y", "d", 1200),
                         f("c", "t", 2000 + order[0]), f("d", "t", 2000 + order[1])])
        up, down = analysis.threat_line(g, "x", "y", 1100, 1100, W, 6)
        late, soon = ("b", "c") if order == (0, 500) else ("a", "d")
        assert up.via["v"] == Hop("v", late, 500)
        assert down.via["t"] == Hop(soon, "t", 2000)


def test_threat_line_through_a_connection_with_several_flows():
    # a -> b at 1h and again at 40h (two runs a day apart). Each run has its own before/after.
    g = build_graph([f("a", "b", 1 * H), f("a", "b", 40 * H),
                     f("x", "a", 0.5 * H), f("y", "a", 39 * H),          # before each run
                     f("b", "p", 2 * H), f("b", "q", 41 * H)])           # after each run
    up, down = analysis.threat_line(g, "a", "b", 0, 50 * H, W, 6)
    assert set(up.via) == {"x", "y"} and set(down.via) == {"p", "q"}


def test_threat_line_caps_both_directions():
    g = build_graph([f("u1", "a", 1), f("u2", "a", 1), f("a", "b", 2), f("b", "d1", 3), f("b", "d2", 3)])
    up, down = analysis.threat_line(g, "a", "b", 2, 2, W, 6, max_hosts=2)
    assert up.truncated and down.truncated and len(down.allowed) == 2


def test_threat_line_leaves_a_marked_host_only_while_the_attacker_was_active_on_it():
    # p -> a before and after p's time, long before a -> b; b -> q -> z likewise.
    g = build_graph([f("p", "a", 0), f("o", "a", 0), f("a", "b", 100 * DAY), f("b", "q", 101 * DAY), f("q", "z", 101 * DAY + H),
                     f("q", "y", 200 * DAY)])
    line = lambda marks, **kw: [set(r.via) for r in analysis.threat_line(      # noqa: E731
        g, "a", "b", 100 * DAY, 100 * DAY, W, 6, marks=marks, **kw)]
    assert line(at(a=None)) == [{"p", "o"}, {"q", "z"}]                         # a marked host may be left at any later time
    assert line(at(a=None, p=10, q=102 * DAY)) == [{"o"}, {"q", "y"}]
    assert line(at(a=None, p=10, q=102 * DAY), slack=10) == [{"p", "o"}, {"q", "y"}]
    assert line(at(a=None, p=10, q=101 * DAY + 2 * H), slack=2 * H) == [{"p", "o"}, {"q", "z", "y"}]


def test_threat_line_with_no_selected_flows_reaches_nothing():
    up, down = analysis.threat_line(G, "ws", "fs", 5 * H, 4 * H, W, 6)
    assert up.via == {} and down.via == {}


def test_window_edges_are_inclusive():
    g = build_graph([f("a", "b", 10), f("b", "c", 10 + W), f("b", "d", 10 + W + 0.001),
                     f("b", "e", 10)])                       # same instant as the hop in: allowed
    r = analysis.spread(g, {"a": [(0, W)]}, W, 6)
    assert set(r.via) == {"b", "c", "e"}
    paths = paths_between(g, "a", "e", 0, None, W, 6)[0]
    assert [hosts(p) for p in paths] == [["a", "b", "e"]]


def test_hop_limits():
    g = build_graph([f("a", "b", 1), f("b", "c", 2), f("a", "c", 3)])
    r = analysis.spread(g, {"a": [(0, W)]}, W, 0)
    assert r.via == {} and r.allowed == {"a": [(0, W)]}
    assert [hosts(p) for p in paths_between(g, "a", "c", 0, None, W, 1)[0]] == [["a", "c"]]


def test_reach_may_revisit_a_host_but_paths_never_do():
    # x -> a -> b -> a -> c: back on a at 2, and only from then can a reach c within the window.
    g = build_graph([f("x", "a", 0), f("a", "b", 1), f("b", "a", 2), f("a", "c", 3.5)])
    r = analysis.spread(g, {"x": [(0, 2)]}, 2, 6)
    assert set(r.via) == {"a", "b", "c"} and r.hops["c"] == 4
    assert paths_between(g, "x", "c", 0, None, 2, 6) == ([], False)


def test_sources_need_not_be_sorted_or_disjoint():
    g = build_graph([f("a", "b", 4), f("b", "c", 5)])
    messy = analysis.spread(g, {"a": [(3, 6), (0, 4)]}, W, 6)
    clean = analysis.spread(g, {"a": [(0, 6)]}, W, 6)
    assert (messy.via, messy.allowed) == (clean.via, clean.allowed)


def test_spread_carries_on_past_a_source_missing_from_the_graph():
    g = build_graph([f("a", "b", 1)])
    r = analysis.spread(g, {"ghost": [(0, W)], "a": [(0, W)]}, W, 6)
    assert set(r.via) == {"b"}


# ---- paths between two hosts --------------------------------------------------------------

# A small network with several ways from a to d.
ROUTES = build_graph([
    f("a", "d", 9 * H),
    f("a", "b", 1 * H), f("b", "d", 2 * H),
    f("a", "c", 1 * H), f("c", "d", 3 * H),
    f("b", "c", 1.5 * H),
    f("c", "b", 4 * H),                  # after b was left for c: b -> c -> b is no use
    f("d", "a", 5 * H),                  # leads back out of d: paths end at d
])


def test_every_path_shortest_first():
    paths, cut = paths_between(ROUTES, "a", "d", 0, None, W, 6)
    # a -> c -> b -> d is not one: b -> d happened before c -> b.
    assert [hosts(p) for p in paths] == [["a", "d"], ["a", "b", "d"], ["a", "c", "d"],
                                         ["a", "b", "c", "d"]]
    assert not cut
    # Each is shown by a chain of flows that follows the rule.
    assert paths[3] == [Hop("a", "b", 1 * H), Hop("b", "c", 1.5 * H),
                        Hop("c", "d", 3 * H)]


def test_paths_respect_hops_deadline_cap_and_excludes():
    def found(**kw):
        args = dict(ta=0, tb=None, window=W, max_hops=6)
        args.update(kw)
        return [hosts(p) for p in paths_between(
            ROUTES, "a", "d", args.pop("ta"), args.pop("tb"), args.pop("window"),
            args.pop("max_hops"), **args)[0]]
    assert found(max_hops=2) == [["a", "d"], ["a", "b", "d"], ["a", "c", "d"]]
    assert found(tb=2.5 * H) == [["a", "b", "d"]]                     # d compromised at 2.5h
    assert found(blocked={"b"}) == [["a", "d"], ["a", "c", "d"]]
    assert found(window=1 * H) == [["a", "d"], ["a", "b", "d"]]      # b -> d within the hour; a any time later
    paths, cut = paths_between(ROUTES, "a", "d", 0, None, W, 6, max_paths=2)
    assert [hosts(p) for p in paths] == [["a", "d"], ["a", "b", "d"]] and cut
    found = {(a, b): (paths, cut) for a, b, paths, cut in analysis.attack_paths(ROUTES, at(a=None, d=None), W, 6, max_paths=3)}
    assert set(found) == {("a", "d"), ("d", "a")} and len(found[("a", "d")][0]) == 3 and found[("a", "d")][1]
    assert paths_between(ROUTES, "a", "d", 0, None, W, 6, max_paths=4)[1] is False
    assert paths_between(ROUTES, "a", "a", 0, None, W, 6) == ([], False)
    assert paths_between(ROUTES, "a", "zz", 0, None, W, 6) == ([], False)


def test_compromise_times_and_slack():
    g = build_graph([f("a", "b", 100), f("b", "c", 200)])
    ok = lambda since, by, slack=0.0: bool(paths_between(g, "a", "c", since, by, W, 6, slack=slack)[0])  # noqa: E731
    assert ok(100, 200)                                # both ends inclusive
    assert not ok(100.5, 200)                          # first hop before the attacker was active on a
    assert ok(100.0005, 200, slack=0.001)              # ... unless within the UI's rounding
    assert not ok(0, 199.9)                            # reached c after they were in
    assert ok(0, 199.9995, slack=0.001)
    assert not ok(300, 200)                            # deadline before the start
    assert ok(None, None)                              # both unknown: any time


def test_default_slack_is_zero():
    g = build_graph([f("a", "b", 100), f("b", "c", 200)])
    assert analysis.attack_paths(g, {"a": Mark(None, 100.5), "c": Mark()}, W, 6) == []         # left a too early
    assert analysis.attack_paths(g, {"a": Mark(), "c": Mark(199.5)}, W, 6) == []               # reached c too late
    assert paths_between(g, "a", "c", 0, 199.5, W, 6) == ([], False)


def test_a_path_needs_an_order():
    assert paths_between(build_graph([f("a", "b", 2), f("b", "c", 1)]), "a", "c", None, None, W, 6) == ([], False)


def layers(width, late):
    """a -> every host of four layers, each to every host of the next -> x -> b, `late` after x was reached."""
    rows = [[f"{r}{i:02d}" for i in range(width)] for r in "pqrs"]
    flows = [f("a", y, 1) for y in rows[0]] + [f(x, "x", 5) for x in rows[3]] + [f("x", "b", 5 + late)]
    return flows + [f(x, y, t + 2) for t, (one, two) in enumerate(zip(rows, rows[1:])) for x in one for y in two]


def test_the_search_runs_to_its_end_down_each_dead_end_once(monkeypatch):
    # D43. 160,000 ways lead to x, which came to b too late: the old search gave up on the way
    # there, and said there was no path. Now none is said to be there only when that is so.
    looked, found = [], analysis._found
    monkeypatch.setattr(analysis, "_found", lambda *a: looked.append(1) or found(*a))
    g = build_graph(layers(20, late=11))
    assert paths_between(g, "a", "b", 0, None, 10, 6) == ([], False)
    assert len(looked) < 3 * g.number_of_edges()
    g = build_graph(layers(20, late=11) + [f("late", "x", 6), f("a", "late", 5)])
    paths, cut = paths_between(g, "a", "b", 0, None, 10, 6)
    assert [hosts(p) for p in paths] == [["a", "late", "x", "b"]] and not cut


def test_a_dead_end_holds_only_for_paths_that_were_at_the_hosts_in_the_way():
    # From y only x leads on. After a -> x -> y that is a dead end; after a -> y it isn't.
    g = build_graph([f("a", "x", 1), f("x", "y", 2), f("a", "y", 2), f("y", "x", 3), f("x", "b", 4)])
    assert [hosts(p) for p in paths_between(g, "a", "b", 0, None, W, 4)[0]] == [["a", "x", "b"], ["a", "y", "x", "b"]]


def test_a_dead_end_holds_only_for_the_times_it_was_left_at():
    # y -> z is made at 100 only. Reached at 2 with a window of 10, y leads nowhere; at 95 it does.
    g = build_graph([f("a", "x", 1), f("x", "y", 2), f("a", "w", 90), f("w", "y", 95), f("y", "z", 100), f("z", "b", 101)])
    assert [hosts(p) for p in paths_between(g, "a", "b", 0, None, 10, 6)[0]] == [["a", "w", "y", "z", "b"]]


def test_what_one_search_learns_of_a_target_serves_the_next():
    g, marks = build_graph(layers(5, late=9)), {"b": Mark(), "a": Mark(), "p01": Mark()}
    target = analysis.path_target(g, "b", marks, 6)
    for a, n in (("a", 625), ("p01", 125), ("a", 625)):
        shared = analysis.paths_between(g, a, "b", marks, 10, 6, target=target)
        assert shared == analysis.paths_between(g, a, "b", marks, 10, 6) and len(shared[0]) == n


@pytest.mark.parametrize("seed", range(30))
def test_a_capped_list_keeps_the_shortest_paths(seed):
    rng = random.Random(seed)
    names = "abcdefgh"
    flows = [f(s, d, float(rng.randint(0, 30))) for s, d in
             (rng.sample(names, 2) for _ in range(rng.randint(15, 45)))]
    g = build_graph(flows)
    every, cut = paths_between(g, "a", "b", 0.0, None, 10.0, 5)
    assert not cut
    for n in range(1, len(every)):
        kept, cut = paths_between(g, "a", "b", 0.0, None, 10.0, 5, max_paths=n)
        assert cut and len(kept) == n
        assert max(map(len, kept)) <= min(len(p) for p in every if p not in kept)
        assert all(p in every for p in kept)


def test_results_do_not_depend_on_the_order_flows_were_read():
    # Five same-length paths a -> m -> b. Which ones a capped list keeps must not depend on
    # the order the evidence was read in.
    flows = [f("a", m, 1) for m in "pqrst"] + [f(m, "b", 2) for m in "pqrst"]
    expect = paths_between(build_graph(flows), "a", "b", 0, None, W, 6, max_paths=2)
    for seed in range(5):
        shuffled = flows[:]
        random.Random(seed).shuffle(shuffled)
        g = build_graph(shuffled)
        assert paths_between(g, "a", "b", 0, None, W, 6, max_paths=2) == expect
        _, down = analysis.threat_line(g, "a", "p", 1, 1, W, 6)
        assert down.via == analysis.threat_line(build_graph(flows), "a", "p", 1, 1, W, 6)[1].via


def test_a_hub_with_many_dead_ends_is_not_rescanned():
    # 400 ways from a to the hub; the hub talks to 60k hosts, one of which leads to b.
    flows = [f("a", f"m{i}", 1) for i in range(400)] + [f(f"m{i}", "hub", 2) for i in range(400)]
    flows += [f("hub", f"x{i}", 3) for i in range(60000)] + [f("hub", "y", 3), f("y", "b", 4)]
    g = build_graph(flows)
    t = time.perf_counter()
    paths, cut = paths_between(g, "a", "b", 0, None, W, 6, max_paths=1000)
    assert len(paths) == 400 and not cut
    assert time.perf_counter() - t < 1.5


def test_pruning_bounds_for_the_path_search():
    # a -> b at 1, b -> c at 5, a -> c at 10; target c.
    g = build_graph([f("a", "b", 1), f("b", "c", 5), f("a", "c", 10)])
    into = lambda by=None, max_hops=6, since=None, **kw: analysis.spread_into(  # noqa: E731
        g, "c", {"c": Mark(by), "a": Mark(since=since)}, max_hops, **kw)
    latest = lambda r: {h: iv[0][1] for h, iv in r.allowed.items()}   # noqa: E731
    r = into(7)                                          # in on c by 7: a -> c at 10 is too late
    assert latest(r) == {"c": 7, "b": 5, "a": 1}         # latest hop towards c
    assert r.hops == {"c": 0, "b": 1, "a": 1}            # hops alone, whatever their times
    assert into().hops == r.hops and latest(into()) == {"c": INF, "b": INF, "a": INF}   # no deadline
    assert into(7, blocked={"b"}).hops == {"c": 0}       # only via b in time
    assert into(None, 1).hops == {"c": 0}                # no hops left to use
    assert latest(into(7, bounds=(2, INF))) == {"c": 7, "b": 5}
    assert into(7, since=2).hops == {"c": 0, "b": 1}     # a -> b was before the attacker was on a


def test_pruning_allows_for_clocks_at_every_hop():
    # u -> x at 8, x -> y1 at 5 and x -> y2 at 6, both on to b: 2 s apart is still in order for y2 only.
    g = build_graph([f("u", "x", 8), f("x", "y1", 5), f("x", "y2", 6), f("y1", "b", 9), f("y2", "b", 9)])
    into = analysis.spread_into(g, "b", {"b": Mark(9)}, 6, slack=2.0).allowed
    assert into["x"][0][1] >= 8 and into["b"] == [(-INF, 11)]       # the deadline itself, 2 s more
    assert [hosts(p) for p in paths_between(g, "u", "b", None, None, W, 6, slack=2.0)[0]] == [["u", "x", "y2", "b"]]
    # Two long sessions between the same hosts don't push each other on for ever.
    g = build_graph([f("x", "y", 0, 1e6), f("y", "x", 0, 1e6), f("y", "b", 5)])
    assert analysis.spread_into(g, "b", {"b": Mark(100)}, 6, slack=0.001).allowed["x"][0][1] < 5.01


def test_pruning_bounds_reach_past_self_loops_and_improvements():
    # Target b, by 100. y1 -> b at 100 and y2 -> b at 50; x reaches y1 at 5 and y2 at 40; z -> x at 2, w -> z
    # at 1. A self-connection on b comes first among its predecessors.
    g = build_graph([f("b", "b", 0), f("y1", "b", 100), f("y2", "b", 50), f("x", "y1", 5),
                     f("x", "y2", 40), f("z", "x", 2), f("w", "z", 1), f("far", "w", 0.5)])
    r = analysis.spread_into(g, "b", {"b": Mark(100)}, 5)          # hosts up to 4 hops from b: not "far"
    assert {h: iv[0][1] for h, iv in r.allowed.items()} == {"b": 100, "y1": 100, "y2": 50, "x": 40, "z": 2, "w": 1}
    paths, _ = paths_between(g, "w", "b", 0, 100, W, 5)
    assert [hosts(p) for p in paths] == [["w", "z", "x", "y2", "b"], ["w", "z", "x", "y1", "b"]]


# ---- attack paths between compromised hosts -----------------------------------------------

def test_attack_paths_between_compromised_hosts():
    found = analysis.attack_paths(G, at(ws=1.5 * H, dc=5 * H), W, 6)
    assert path_hosts(found) == [("ws", "dc", [["ws", "fs", "dc"]], False)]
    # In on dc before the path could reach it: no path.
    assert analysis.attack_paths(G, at(ws=1.5 * H, dc=2.5 * H), W, 6) == []
    # Unknown times: the first hop may happen any time in the data.
    found = analysis.attack_paths(G, at(evil=None, backup=None), W, 6)
    assert path_hosts(found) == [("evil", "backup", [["evil", "ws", "fs", "dc", "backup"]], False)]
    # An excluded host breaks the path.
    assert analysis.attack_paths(G, at(ws=0, dc=None), W, 6, blocked={"fs"}) == []
    # So does a time range that leaves out a hop, even an unbounded first one.
    assert analysis.attack_paths(G, at(evil=None, backup=None), W, 6, bounds=(1.5 * H, INF)) == []


def test_a_marked_host_can_be_left_at_any_later_time():
    # b left 4 days after it was reached: past the Window, unless b is marked too.
    g = build_graph([f("a", "b", 5 * DAY), f("b", "c", 5 * DAY + H), f("b", "d", 9 * DAY)])
    found = analysis.attack_paths(g, at(a=None, c=None, d=None), W, 6)
    assert path_hosts(found) == [("a", "c", [["a", "b", "c"]], False)]
    found = analysis.attack_paths(g, at(a=None, b=None, d=None), W, 6)
    assert path_hosts(found) == [("a", "b", [["a", "b"]], False), ("a", "d", [["a", "b", "d"]], False),
                                 ("b", "d", [["b", "d"]], False)]
    up, down = analysis.threat_line(g, "a", "b", 5 * DAY, 5 * DAY, W, 6)
    assert set(down.via) == {"c"}
    assert set(analysis.threat_line(g, "a", "b", 5 * DAY, 5 * DAY, W, 6, marks=at(b=None))[1].via) == {"c", "d"}
    assert set(analysis.threat_line(g, "b", "d", 9 * DAY, 9 * DAY, W, 6)[0].via) == set()
    assert set(analysis.threat_line(g, "b", "d", 9 * DAY, 9 * DAY, W, 6, marks=at(b=None))[0].via) == {"a"}


def test_hosts_marked_at_the_times_they_were_taken_over_are_joined():
    # a on day 0, b and c on day 3: the attacker waited on a (fix plan, item 23).
    g = build_graph([f("a", "b", 3 * DAY), f("b", "c", 3 * DAY + H)])
    assert path_hosts(analysis.attack_paths(g, at(a=0, b=3 * DAY, c=3 * DAY + H), W, 6)) == [
        ("a", "b", [["a", "b"]], False), ("a", "c", [["a", "b", "c"]], False), ("b", "c", [["b", "c"]], False)]


def test_in_by_says_nothing_of_earlier_moves():
    # An alert on a at 14:00; the attacker had moved on at 11:00. Only "active from" rules that out.
    g, b = build_graph([f("a", "b", 11 * H)]), Mark(15 * H, 15 * H)
    assert path_hosts(analysis.attack_paths(g, {"a": Mark(14 * H), "b": b}, W, 6)) == [("a", "b", [["a", "b"]], False)]
    assert analysis.attack_paths(g, {"a": Mark(14 * H, 12 * H), "b": b}, W, 6) == []


def test_a_session_can_be_used_while_it_is_open():
    # A remote desktop session opened at 9, its source taken over at 10, the next hop at 11.
    g = build_graph([f("x", "ws", 10 * H), f("ws", "srv", 9 * H, 17 * H), f("srv", "db", 11 * H)])
    found = analysis.attack_paths(g, at(x=None, ws=10 * H, db=11 * H), W, 6)
    assert path_hosts(found) == [("ws", "db", [["ws", "srv", "db"]], False), ("x", "db", [["x", "ws", "srv", "db"]], False),
                                 ("x", "ws", [["x", "ws"]], False)]
    assert [h.time for h in found[0][2][0]] == [11 * H, 11 * H]           # used last at 11, for the hop then
    # Closed at 9:30, it was of no use.
    g = build_graph([f("x", "ws", 10 * H), f("ws", "srv", 9 * H, 9.5 * H), f("srv", "db", 11 * H)])
    assert path_hosts(analysis.attack_paths(g, at(x=None, ws=10 * H, db=11 * H), W, 6)) == [("x", "ws", [["x", "ws"]], False)]


def test_calls_back_to_a_marked_host():
    # c2, marked, was called by v at 5; v went on to s at 6.
    g = build_graph([f("v", "c2", 5), f("v", "s", 6)])
    found = analysis.attack_paths(g, {"c2": Mark(), "s": Mark()}, W, 6)
    assert [(a, b) for a, b, _, _ in found] == [("c2", "s")]
    assert found[0][2] == [[Hop("c2", "v", 5, True), Hop("v", "s", 6)]]
    assert analysis.attack_paths(g, {"c2": Mark(None, 5.5), "s": Mark()}, W, 6) == []       # called before they were on c2
    assert analysis.attack_paths(g, {"c2": Mark(), "s": Mark()}, W, 6, blocked={"v"}) == []
    # One step, and only the first: nobody marked v, so s calling it leads nowhere.
    g = build_graph([f("v", "c2", 5), f("s", "v", 7)])
    assert analysis.attack_paths(g, {"c2": Mark(), "s": Mark(None, 8)}, W, 6) == []
    # Asked for by the caller: without `calls`, a host's callers don't count.
    assert paths_between(build_graph([f("b", "a", 5)]), "a", "b", None, None, W, 6) == ([], False)


def test_a_connection_between_two_marked_hosts_is_read_one_way():
    # v called c2 at 5, and the session stayed open to 9.
    g = build_graph([f("v", "c2", 5, 9)])
    pairs = lambda v, c2, **kw: path_hosts(analysis.attack_paths(g, {"v": v, "c2": c2}, W, 6, **kw))  # noqa: E731
    forward, back = [("v", "c2", [["v", "c2"]], False)], [("c2", "v", [["c2", "v"]], False)]
    assert pairs(Mark(), Mark()) == forward                 # it may be how they got to c2 ...
    assert pairs(Mark(5, 5), Mark(5, 5)) == forward         # ... also when it stayed open after that
    assert pairs(Mark(), Mark(4)) == back                   # they were on c2 already
    assert pairs(Mark(10, 10), Mark()) == back              # they weren't on v yet
    assert pairs(Mark(10, 10), Mark(), slack=1.0) == forward
    assert pairs(Mark(), Mark(6), bounds=(7, INF)) == back  # the way in lies outside the time range
    # Two connections, one each way.
    g = build_graph([f("v", "c2", 5), f("v", "c2", 8)])
    assert pairs(Mark(), Mark(6)) == back + forward


@pytest.mark.parametrize("compromised", [{}, {"nowhere": Mark()}])
def test_attack_paths_empty(compromised):
    assert analysis.attack_paths(G, compromised, W, 6) == []


def test_attack_paths_skip_unusable_hosts():
    assert analysis.attack_paths(G, at(ws=0), W, 6) == []                       # one host
    assert analysis.attack_paths(G, at(ws=0, nowhere=None), W, 6) == []
    assert analysis.attack_paths(G, at(ws=0, dc=None), W, 6, blocked={"dc"}) == []
    assert paths_between(G, "ws", "dc", 0, None, W, 6, blocked={"ws"}) == ([], False)


def test_attack_paths_skip_an_unusable_host_and_carry_on():
    # "aaa" sorts first and is not in the graph; the pair after it must still be found.
    found = analysis.attack_paths(G, at(aaa=None, ws=1.5 * H, dc=5 * H), W, 6)
    assert path_hosts(found) == [("ws", "dc", [["ws", "fs", "dc"]], False)]


def test_attack_paths_list_pairs_by_source_then_target():
    g = build_graph([f("b", "a", 1), f("a", "c", 2)])
    found = analysis.attack_paths(g, at(a=None, b=None, c=None), W, 6)
    assert [(a, b) for a, b, _, _ in found] == [("a", "c"), ("b", "a"), ("b", "c")]


# ---- against brute force on random graphs -------------------------------------------------

# Flows open for a while, hosts marked with either time, calls back, a time range, an excluded
# host, clocks that may differ. Every time, window and allowance is a whole number, so any move
# can be put at one: brute force tries them all.

def moments(flow, lo, hi):
    return [t for t in range(int(flow.start), int(flow.end) + 1) if lo <= t <= hi]


def stay(host, t, marks, window, slack):
    """(earliest, latest) time to leave `host`, reached at t."""
    if host not in marks:
        return t - slack, t + window + slack
    return max(t - slack, active(host, marks, slack)), INF


def active(host, marks, slack):
    return -INF if host not in marks or marks[host].since is None else marks[host].since - slack


def deadline(host, marks, slack):
    return INF if marks[host].by is None else marks[host].by + slack


def way_in(flow, marks, slack, bounds):
    """Whether the flow may be how the attacker got to its target, a marked host: open at a time
    when they may have been on its source, and by the time they were in."""
    lo, hi = max(active(flow.src, marks, slack), bounds[0]), min(deadline(flow.dst, marks, slack), bounds[1])
    return lo <= hi and flow.start <= hi and flow.end >= lo


def brute_paths(flows, a, b, given, window, max_hops, slack, bounds, blocked):
    """Every (host, whether it was reached by a call back) sequence from a to b that some choice of
    moments allows."""
    marks, out = {a: Mark(), b: Mark(), **given}, set()

    def go(x, lo, hi, seq):
        if len(seq) - 1 == max_hops:
            return
        steps = [(fl.dst, False, fl) for fl in flows if fl.src == x] + \
            [(fl.src, True, fl) for fl in flows if fl.dst == x and len(seq) == 1 and a in given
             and not (fl.src in given and way_in(fl, given, slack, bounds))]
        for y, back, fl in steps:
            if y in blocked or any(y == h for h, _ in seq):
                continue
            for t in moments(fl, max(lo, bounds[0]), min(hi, bounds[1])):
                if y != b:
                    go(y, *stay(y, t, marks, window, slack), seq + ((y, back),))
                elif t <= deadline(b, marks, slack):
                    out.add(seq + ((y, back),))

    go(a, active(a, marks, slack), INF, ((a, False),))
    return out


def brute_suspects(flows, marks, window, max_hops, slack, bounds, blocked):
    """(flows on a line into or out of a marked host, flows that called one)."""
    lines, back = set(), set()

    def go(x, lo, hi, chain, marked):
        for fl in flows:
            if fl.src != x or fl.dst == x or fl.dst in blocked:
                continue
            for t in moments(fl, max(lo, bounds[0]), min(hi, bounds[1])):
                if marked or (fl.dst in marks and t <= deadline(fl.dst, marks, slack)):
                    lines.update(chain + [fl])
                if len(chain) + 1 < max_hops:
                    go(fl.dst, *stay(fl.dst, t, marks, window, slack), chain + [fl], marked)

    for h in {h for fl in flows for h in (fl.src, fl.dst)} - blocked:
        go(h, active(h, marks, slack), INF, [], h in marks)
        for fl in flows:
            if h in marks and fl.dst == h != fl.src and fl.src not in blocked:
                if moments(fl, max(active(h, marks, slack), bounds[0]), bounds[1]) and not way_in(fl, marks, slack, bounds):
                    back.add(fl)
    return lines, back


def steps_of(path):
    return ((path[0].src, False), *((h.dst, h.back) for h in path))


def check_against_brute_force(seed):
    rng = random.Random(seed)
    names = "abcdef"[:rng.randint(3, 6)]
    flows = []
    for _ in range(rng.randint(2, 9)):
        t = float(rng.randint(0, 20))
        flows.append(f(rng.choice(names), rng.choice(names), t, t + rng.choice([0, 0, 1, 3, rng.randint(0, 12)])))
    flows = sorted(set(flows), key=lambda x: (x.src, x.dst, x.start, x.end))
    rng.shuffle(flows)                                     # the graph doesn't need them in order
    g = build_graph(flows)
    window, max_hops = float(rng.choice([1, 3, 8])), rng.randint(1, 4 if len(flows) < 8 else 3)
    slack = float(rng.choice([0, 0, 1, 2]))
    bounds = rng.choice([(-INF, INF), (-INF, INF), (4.0, 16.0)])
    blocked = frozenset(rng.sample(names, 1)) if rng.random() < 0.2 else frozenset()
    marks = {h: Mark(*(rng.choice([None, None, float(rng.randint(0, 20))]) for _ in range(2)))
             for h in rng.sample(names, rng.randint(1, 3))}
    rest = (window, max_hops, slack, bounds, blocked)
    usable = {h for h in g if h not in blocked}

    if {"a", "b"} <= usable:
        calls = analysis.called(g, marks, "a", blocked, slack, bounds) if "a" in marks else None
        found, cut = analysis.paths_between(g, "a", "b", marks, window, max_hops, blocked, slack, bounds, calls=calls)
        assert not cut and len({steps_of(p) for p in found}) == len(found)
        assert {steps_of(p) for p in found} == brute_paths(flows, "a", "b", marks, *rest)
        ends = {"a": Mark(), "b": Mark(), **marks}
        for p in found:                                    # the chain shown follows the rule, over open flows
            lo, hi = active("a", ends, slack), INF
            for h in p:
                pair = (h.dst, h.src) if h.back else (h.src, h.dst)
                assert lo <= h.time <= hi and bounds[0] <= h.time <= bounds[1]
                assert any((x.src, x.dst) == pair and x.start <= h.time <= x.end for x in flows)
                lo, hi = stay(h.dst, h.time, ends, window, slack)
            assert p[-1].time <= deadline("b", ends, slack)

    pairs = {(a, b): {steps_of(p) for p in paths} for a, b, paths, _ in
             analysis.attack_paths(g, marks, window, max_hops, blocked, slack, bounds)}
    assert all(pairs.values())
    for a, b in itertools.permutations(sorted(marks), 2):
        assert pairs.get((a, b), set()) == (brute_paths(flows, a, b, marks, *rest) if {a, b} <= usable else set())

    found = analysis.suspects(g, marks, window, max_hops, blocked, bounds, slack)
    lines, back = brute_suspects(flows, marks, *rest)
    hit = lambda kind: {x for x in flows if any(lo <= x.end and x.start <= hi for lo, hi in kind.get((x.src, x.dst), []))}  # noqa: E731
    assert hit(found.lines) == lines and back <= hit(found.back) <= back | lines


@pytest.mark.parametrize("first", range(0, 4000, 200))
def test_the_searches_match_brute_force(first):
    for seed in range(first, first + 200):
        try:
            check_against_brute_force(seed)
        except AssertionError as e:
            raise AssertionError(f"seed {seed}") from e


@pytest.mark.parametrize("first", range(0, 3000, 300))
def test_the_connections_between_marked_hosts_are_those_of_every_attack_path(first):
    # D45: joining() looks for one path over each connection; attack_paths() lists them all.
    for seed in range(first, first + 300):
        rng = random.Random(seed)
        names = "abcdefghi"[:rng.randint(3, 9)]
        flows = []
        for _ in range(rng.randint(3, rng.choice([18, 45]))):
            t = float(rng.randint(0, 30))
            flows.append(f(*rng.sample(names, 2), t, t + rng.choice([0, 0, 0, 1, 4, 12])))
        some = lambda: rng.choice([None, None, float(rng.randint(0, 30))])  # noqa: E731
        marks = {h: Mark(some(), some()) for h in rng.sample(names, rng.randint(2, min(5, len(names))))}
        blocked = frozenset(rng.sample(names, rng.choice([0, 0, 0, 1])))
        bounds, slack = rng.choice([(-INF, INF), (-INF, INF), (4.0, 25.0)]), rng.choice([0.0, 0.0, 1.0])
        window, max_hops = float(rng.choice([1, 3, 8, 40])), rng.randint(1, 6)
        g = build_graph(flows)
        every = {(h.dst, h.src) if h.back else (h.src, h.dst)
                 for _, _, paths, _ in analysis.attack_paths(g, marks, window, max_hops, blocked, slack, bounds)
                 for p in paths for h in p}
        assert analysis.joining(g, marks, window, max_hops, blocked, bounds, slack) == every, seed


@pytest.mark.parametrize("seed", [2206, 13024, 15953, 17170, 4441, 6642, 7330, 7661, 215, 400, 439, 459])
def test_connections_between_marked_hosts_where_paths_get_in_their_own_way(seed):
    # Out of 30,000 such maps, some of the few on which forgetting one of the reasons for a dead end
    # (a host the path has been at already) loses a connection.
    rng = random.Random(seed)
    names, n, window = "abcdefgh"[:rng.choice([7, 8])], rng.choice([30, 70]), rng.choice([8, 40])
    g = build_graph([f(*rng.sample(names, 2), float(t)) for t in (rng.randint(0, 40) for _ in range(n))])
    marks = {"a": Mark(), "b": Mark()}
    assert analysis.joining(g, marks, window, 6) == {
        (h.dst, h.src) if h.back else (h.src, h.dst)
        for _, _, paths, _ in analysis.attack_paths(g, marks, window, 6) for p in paths for h in p}


def test_connections_between_marked_hosts_on_a_busy_map(monkeypatch):
    # A server that calls its 300 clients and is called by them all day: any two are joined
    # through it, and no path goes to a third client and back. Listing the paths would take
    # hours on the second: 40 hosts, each connected to every other.
    day = [f("s", f"c{i:03d}", 60 * k + i / 10) for i in range(300) for k in range(10)] + \
          [f(f"c{i:03d}", "s", 60 * k + 30 + i / 10) for i in range(300) for k in range(10)]
    g, marks = build_graph(day), {"c000": Mark(), "c001": Mark()}
    looked, runs = [], analysis._found
    monkeypatch.setattr(analysis, "_found", lambda *a: looked.append(1) or runs(*a))
    assert analysis.joining(g, marks, 86400, 6) == {("c000", "s"), ("s", "c001"), ("c001", "s"), ("s", "c000")}
    assert len(looked) < 20_000                      # 5,684 connections looked at; trying each client, 540,000
    monkeypatch.undo()
    rng = random.Random(1)
    g = build_graph([f(a, b, rng.uniform(0, 86400)) for a in range(40) for b in range(40) if a != b for _ in range(3)])
    before = time.monotonic()
    found = analysis.joining(g, {0: Mark(), 1: Mark()}, 86400, 6)
    assert time.monotonic() - before < 30 and len(found) > 1200


@pytest.mark.parametrize("first", range(0, 1000, 250))
def test_marking_more_never_hides_a_connection(first):
    # Another host marked (when it was left isn't said), or the attacker known to be in on one
    # until later, or active on it from earlier: every connection that was suspect stays so.
    for seed in range(first, first + 250):
        rng = random.Random(seed)
        names = "abcdef"[:rng.randint(3, 6)]
        flows = []
        for _ in range(rng.randint(2, 12)):
            t = float(rng.randint(0, 20))
            flows.append(f(rng.choice(names), rng.choice(names), t, t + rng.choice([0, 0, 1, 3, rng.randint(0, 12)])))
        g, window, bounds = build_graph(flows), float(rng.choice([1, 3, 8])), rng.choice([(-INF, INF), (4.0, 16.0)])
        some = lambda: rng.choice([None, float(rng.randint(0, 20))])  # noqa: E731
        marks = {h: Mark(some(), some()) for h in rng.sample(names, rng.randint(1, 2))}
        more = {h: Mark(None if m.by is None else m.by + rng.randint(0, 5),
                        None if m.since is None else m.since - rng.randint(0, 5)) for h, m in marks.items()}
        more.setdefault(rng.choice(names), Mark(some()))

        def kept(marks):
            found = analysis.suspects(g, marks, window, 4, bounds=bounds)
            return {x for x in flows for kind in found
                    if any(lo <= x.end and x.start <= hi for lo, hi in kind.get((x.src, x.dst), []))}
        assert kept(marks) <= kept(more), (seed, kept(marks) - kept(more))


def orders_with_paths(times, a, b, names, window, max_hops):
    """Every order of hosts from a to b along which connections, each over at once ({(src, dst): times}), follow
    one another within the window."""
    out = set()

    def go(order, arrivals):
        for y in sorted(set(names) - set(order)):
            nxt = {t for t in times.get((order[-1], y), ()) if arrivals is None or any(s <= t <= s + window for s in arrivals)}
            if nxt and y == b:
                out.add(order + y)
            elif nxt and len(order) < max_hops:
                go(order + y, nxt)
    go(a, None)
    return out


@pytest.mark.parametrize("first", range(0, 160, 20))
def test_long_paths_among_few_hosts_match_every_order_tried(first):
    # Few hosts, many connections, up to six hops: what is in the way is mostly where a path has
    # been already (D43).
    for seed in range(first, first + 20):
        rng = random.Random(seed)
        names, window = "abcdefgh"[:rng.randint(6, 8)], float(rng.choice([5, 30, 30]))
        flows = [f(*rng.sample(names, 2), float(rng.randint(0, 40))) for _ in range(rng.randint(30, 80))]
        times = {}
        for x in flows:
            times.setdefault((x.src, x.dst), []).append(x.start)
        found = {(a, b): paths for a, b, paths, _ in analysis.attack_paths(build_graph(flows), {"a": Mark(), "b": Mark()}, window, 6)}
        for a, b in ("ab", "ba"):
            paths = ["".join(hosts(p)) for p in found.get((a, b), []) if not p[0].back]
            assert len(paths) == len(set(paths)) and set(paths) == orders_with_paths(times, a, b, names, window, 6), (seed, a, b)


def brute_reach(flows, origin, t0, window, max_hops):
    """host -> fewest hops from `origin`, reached at t0, over walks of flows."""
    best, frontier = {origin: 0}, {(origin, t0)}
    for k in range(1, max_hops + 1):
        frontier = {(x.dst, x.start) for h, t in frontier for x in flows
                    if x.src == h and x.dst != h and t <= x.start <= t + window}
        for h, _ in frontier:
            best.setdefault(h, k)
    return best


@pytest.mark.parametrize("seed", range(60))
def test_the_fewest_hops_match_brute_force(seed):
    rng = random.Random(seed)
    names = "abcdefg"[:rng.randint(4, 7)]
    flows = [f(s, d, float(rng.randint(0, 40))) for s, d in (rng.sample(names, 2) for _ in range(rng.randint(6, 30)))]
    g, window, max_hops = build_graph(flows), rng.choice([3.0, 6.0, 15.0]), rng.randint(1, 5)
    r = analysis.spread(g, {"a": [(10.0, 10.0 + window)]}, window, max_hops)
    assert {**{h: r.hops[h] for h in r.via}, "a": 0} == brute_reach(flows, "a", 10.0, window, max_hops)
    # Backward is forward with the flows reversed and time running the other way.
    r = analysis.spread(g, {"b": [(30.0 - window, 30.0)]}, window, max_hops, forward=False)
    back = [f(x.dst, x.src, -x.start) for x in flows]
    assert {**{h: r.hops[h] for h in r.via}, "b": 0} == brute_reach(back, "b", -30.0, window, max_hops)


# ---- suspect flows (D16): the lines into and out of marked hosts --------------------------

M = 60.0   # a minute


def suspect_set(flows, marks, window=W, max_hops=6, blocked=frozenset(), bounds=(-INF, INF), slack=0.0, back=False):
    """The flows on a line into or out of a mark, or with `back` those that called one, as (src, dst, start)."""
    found = analysis.suspects(build_graph(flows), marks, window, max_hops, blocked, bounds, slack)[back]
    return {(x.src, x.dst, x.start) for x in flows
            if any(lo <= x.end and x.start <= hi for lo, hi in found.get((x.src, x.dst), []))}


T0 = 10 * H
# The user story's timeline: E -> A -> X -> B, X -> C, then B -> F and A -> Y.
STORY = [f("E", "A", T0), f("A", "X", T0 + 5 * M), f("X", "B", T0 + 10 * M), f("X", "C", T0 + 15 * M),
         f("B", "F", T0 + 20 * M), f("A", "Y", T0 + 30 * M)]


def flows_named(*names):
    return {(x.src, x.dst, x.start) for x in STORY if f"{x.src}{x.dst}" in names}


def test_marks_keep_every_flow_after_the_attacker_reached_them():
    # Marks A and B: how the attacker got to each, and every flow after it reached them (option c).
    assert suspect_set(STORY, at(A=None, B=None)) == flows_named("EA", "AX", "XB", "XC", "BF", "AY")
    # Marks B and C: both lines in, and where B and C went next.
    assert suspect_set(STORY, at(B=None, C=None)) == flows_named("EA", "AX", "XB", "XC", "BF")
    # B alone, reached at 10:10: the line in, and B's flow 10 minutes later.
    assert suspect_set(STORY, at(B=T0 + 10 * M)) == flows_named("EA", "AX", "XB", "BF")


def test_a_marks_times_bound_its_lines():
    # A at 10:00: the line in must arrive by then, the line out leave at any later time.
    assert suspect_set(STORY, at(A=T0)) == flows_named("EA", "AX", "XB", "XC", "BF", "AY")
    assert suspect_set(STORY, at(A=T0 - 1)) == flows_named("AX", "XB", "XC", "BF", "AY")   # E -> A came after
    assert suspect_set(STORY, at(A=T0 - 1), back=True) == flows_named("EA")                # E called it
    assert suspect_set(STORY, at(A=T0), back=True) == set()
    # The Window holds between hops through X, not for leaving A: X -> C 10 minutes after A -> X.
    assert suspect_set(STORY, at(A=T0), window=6 * M) == flows_named("EA", "AX", "XB", "AY")
    assert suspect_set(STORY, at(C=None), window=4 * M) == flows_named("XC")
    # In by 10:05:30: what left before stays; active from then: it goes, but for clocks a little off.
    late = T0 + 5 * M + 30
    assert suspect_set(STORY, {"A": Mark(late)}) == flows_named("EA", "AX", "XB", "XC", "BF", "AY")
    assert suspect_set(STORY, at(A=late)) == flows_named("EA", "AY")
    assert suspect_set(STORY, at(A=late), slack=M) == flows_named("EA", "AX", "XB", "XC", "BF", "AY")


def test_open_sessions_are_suspect_while_they_can_be_used():
    # ws -> srv open 9 to 17; ws taken over at 10; srv -> db at 11, srv -> old at 9:30.
    flows = [f("ws", "srv", 9 * H, 17 * H), f("srv", "db", 11 * H), f("srv", "old", 9.5 * H), f("ws", "x", 8 * H, 9 * H)]
    assert suspect_set(flows, at(ws=10 * H)) == {("ws", "srv", 9 * H), ("srv", "db", 11 * H)}
    # The same back from db.
    assert suspect_set(flows, at(db=11 * H)) == {("ws", "srv", 9 * H), ("srv", "db", 11 * H)}


def test_a_call_back_is_one_step():
    # v called c2 at 5, after the attacker was in there (by 4); v went on to s, and u had reached v.
    flows = [f("u", "v", 3), f("v", "c2", 5), f("v", "s", 6)]
    assert suspect_set(flows, at(c2=4)) == set() and suspect_set(flows, at(c2=4), back=True) == {("v", "c2", 5)}
    assert suspect_set(flows, at(c2=4), back=True, blocked={"v"}) == set()
    assert suspect_set(flows, at(c2=4), back=True, bounds=(-INF, 4)) == set()
    # Marked as well, v shows its own lines.
    assert suspect_set(flows, at(c2=4, v=5)) == {("u", "v", 3), ("v", "c2", 5), ("v", "s", 6)}


def test_hop_limit_excludes_and_time_range():
    chain = [f(f"h{i}", f"h{i + 1}", T0 + i * M) for i in range(8)]
    assert suspect_set(chain, at(h8=None), max_hops=6) == {(x.src, x.dst, x.start) for x in chain[2:]}
    assert suspect_set(chain, at(h0=None), max_hops=3) == {(x.src, x.dst, x.start) for x in chain[:3]}
    # An excluded host is never reached, so nothing beyond it, nor its own flows, count.
    assert suspect_set(chain, at(h8=None), blocked={"h5"}) == {(x.src, x.dst, x.start) for x in chain[6:]}
    assert suspect_set(chain, at(h5=None), blocked={"h5"}) == set()
    assert suspect_set(chain, at(h8=None), bounds=(T0 + 4 * M, INF)) == {(x.src, x.dst, x.start) for x in chain[4:]}
    # The same on the way out of a mark.
    assert suspect_set(chain, at(h0=None), blocked={"h3"}) == {(x.src, x.dst, x.start) for x in chain[:2]}
    assert suspect_set(chain, at(h0=None), bounds=(-INF, T0 + 3 * M)) == {(x.src, x.dst, x.start) for x in chain[:4]}
    assert suspect_set(chain, at(nowhere=None)) == set()
