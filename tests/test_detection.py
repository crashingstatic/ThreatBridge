"""How well the map finds an attack, on the synthetic cases (item 13, D35): floors that CI holds.

The first chains keep to the rule the search follows, so their floors, the first measured
numbers (2026-11-24) less a margin, only show that something broke. The attackers who do as they
like are found as far as the owner's answers go (below). What it costs shows in the office nobody
attacked. The tables:
python -m evaluation.measure
"""
import random
from dataclasses import replace
from types import SimpleNamespace

import pytest

from evaluation import lanl, measure
from threatbridge import analysis
from threatbridge.analysis import Mark
from threatbridge.graph import build_graph

# First measured: suspect hops 24/24, at most 239 suspect hosts of 525 active; path hops 18/18,
# every chain listed; chain hosts on the threat line 24/30 (the C2 address is reached only by
# the victim's own outbound flow, which a threat line through the last hop doesn't follow).
FLOORS = {"suspect_hops": 0.95, "path_hops": 0.95, "chains_listed": 6, "line_hosts": 0.75}
CEILINGS = {"suspect_hosts": 290, "path_hosts": 12, "line_hosts": 20, "seconds": 2.0}


@pytest.fixture(scope="module")
def results():
    case, found = measure.synthetic()
    return [(c.name, measure.measure(case, c)) for c in found]


def total(results, method, key="found", of="of"):
    return sum(r[method][key] for _, r in results) / sum(r[method][of] for _, r in results)


def test_the_true_hops_are_found(results):
    table = measure.table(results)
    print("\n" + table)
    assert total(results, "suspects") >= FLOORS["suspect_hops"], table
    assert total(results, "paths") >= FLOORS["path_hops"], table
    assert sum(r["paths"]["chain"] for _, r in results) >= FLOORS["chains_listed"], table
    assert total(results, "line") >= FLOORS["line_hosts"], table


def test_the_analyst_is_not_pointed_at_everything(results):
    table = measure.table(results)
    assert max(r["suspects"]["hosts"] for _, r in results) <= CEILINGS["suspect_hosts"], table
    assert max(r["paths"]["hosts"] for _, r in results) <= CEILINGS["path_hosts"], table
    assert max(r["line"]["hosts"] for _, r in results) <= CEILINGS["line_hosts"], table
    assert all(r[m]["seconds"] <= CEILINGS["seconds"] for _, r in results for m in ("suspects", "paths", "line")), table


def test_few_connections_are_red_and_the_attackers_are_among_them():
    # D45, with the first and the last host marked and each host's 50 busiest connections drawn.
    case, found = measure.synthetic()
    g = case.graph
    for chain in found:
        route = [chain.entry[0], *(d for _, d, _, _ in chain.hops)]
        drawn = {(s, d) for s, d, _, _ in chain.hops}
        for h in route:
            drawn |= {(h, y) for y in sorted(g[h], key=lambda y: -len(g[h][y]["starts"]))[:50]}
            drawn |= {(x, h) for x in sorted(g.pred[h], key=lambda x: -len(g[x][h]["starts"]))[:50]}
        on_map = g.edge_subgraph(drawn).copy()
        marks = {route[0]: Mark(chain.entry[1]), route[-1]: Mark(chain.hops[-1][3])}
        red = analysis.joining(on_map, marks, 86400, 6, slack=measure.TIME_SLACK)
        lines, back = analysis.suspects(on_map, marks, 86400, 6, slack=measure.TIME_SLACK)
        assert {(s, d) for s, d, _, _ in chain.hops} <= red <= {**lines, **back}.keys()
        assert len(red) <= 10 and len({**lines, **back}) >= 60, (chain.name, len(red), len(lines))


def test_both_kinds_of_chain_and_a_busy_background(results):
    assert [name.split()[0] for name, _ in results] == ["busy"] * 3 + ["quiet"] * 3
    assert all(r["active"] > 500 for _, r in results)


# ---- attackers who do as they like ----------------------------------------------------------------

# With every host of the chain marked as in by the time it was reached, all the attacker's steps.
# With the victim alone marked, the hops too, except where the owner's answers in docs/history/FIX_PLAN.md
# stop: the Window holds at hosts nobody has marked (answer 1), and a call back is one step (5).
@pytest.fixture(scope="module")
def attacked():
    return {name: [(c.name, measure.measure(case, c)) for c in found] for name, case, found in measure.attacks()}


@pytest.mark.parametrize("attacker,looks", [
    ("waits 1 to 3 days", ["marked"]), ("uses open sessions", ["marked", "suspects", "paths"]),
    ("is called back", ["marked", "paths"]),
    ("crosses sensors 30 s apart", ["marked", "suspects", "paths"])])
def test_other_attackers_are_found(attacked, attacker, looks):
    table = measure.summary(attacked)
    for look in looks:
        found, of = measure.share(attacked[attacker], look)
        assert found >= 0.95 * of, f"{look}\n{table}"


def test_the_first_host_that_calls_back_is_found_from_the_victim_alone(attacked):
    # Its first contact and the call back: 2 of the 4 hops.
    assert all(r["suspects"]["found"] >= 2 for _, r in attacked["is called back"]), measure.summary(attacked)


def test_what_is_measured_of_a_chain_worked_out_by_hand():
    V, B, D, C2, X = "10.0.0.1", "10.0.0.2", "10.0.0.3", "198.51.100.9", "10.0.0.8"
    HOUR, t = 3600, measure.T0
    chain = measure.Chain("c", (V, t), (V, C2, 443, t), [(V, B, 445, t + HOUR), (B, D, 22, t + 2 * HOUR)])

    def seen(*flows, **kw):
        case = SimpleNamespace(graph=build_graph((a, b, start, start + 1) for a, b, start in flows))
        r = measure.measure(case, chain, **kw)
        return {k: {x: y for x, y in v.items() if x != "seconds"} if isinstance(v, dict) else v for k, v in r.items()}, r
    contact, first, second = (V, C2, t), (V, B, t + HOUR), (B, D, t + 2 * HOUR)
    elsewhere = (X, "10.0.0.7", t + 1.5 * HOUR)
    told, r = seen(contact, first, second, elsewhere)
    assert told == {"active": 6, "seen": 3, "hops": 3, "suspects": {"found": 3, "of": 3, "hosts": 4},
                    "paths": {"found": 2, "of": 2, "chain": True, "paths": 1, "truncated": False, "hosts": 3},
                    "line": {"found": 3, "of": 4, "hosts": 3, "truncated": False}, "marked": {"found": 2, "of": 2}}
    assert all(0 <= r[k]["seconds"] < 1 for k in ("suspects", "paths", "line", "marked"))
    # Its first hop left no flow: what follows it can't be told from the victim, but from the marks beside it.
    told, _ = seen(contact, second, elsewhere)
    assert told["seen"] == 2 and told["suspects"] == {"found": 1, "of": 3, "hosts": 2}
    assert told["paths"] == {"found": 0, "of": 2, "chain": False, "paths": 0, "truncated": False, "hosts": 0}
    assert (told["line"]["found"], told["marked"]) == (2, {"found": 1, "of": 2})
    # Another way there: the same steps aren't on every path, and a list of one is cut.
    around = (V, X, t + 60), (X, D, t + 90)
    told, _ = seen(contact, first, second, *around)
    assert told["paths"] == {"found": 2, "of": 2, "chain": True, "paths": 2, "truncated": False, "hosts": 4}
    told, _ = seen(contact, first, second, *around, max_paths=1)
    assert (told["paths"]["paths"], told["paths"]["truncated"]) == (1, True)
    # Logs that differ from the flows: found within the tolerance, up to it.
    late = [(a, b, start + 30) for a, b, start in (contact, first, second)]
    assert [seen(*late, tolerance=s)[0]["seen"] for s in (29.9, 30, 31)] == [0, 3, 3]
    assert [seen(*late, tolerance=s)[0]["marked"]["found"] for s in (1, 31)] == [0, 2]


def test_the_tables_say_what_was_measured():
    def r(k, cut, listed):
        return {"active": 10 * k, "seen": k, "hops": 4, "suspects": {"found": k, "of": 4, "hosts": 7 * k, "seconds": k / 1000},
                "paths": {"found": k, "of": 3, "chain": listed, "paths": 5 * k, "truncated": cut, "hosts": 6 * k, "seconds": k / 500},
                "line": {"found": k, "of": 5, "hosts": 8 * k, "truncated": cut, "seconds": k / 250}, "marked": {"found": k, "of": 3}}
    results = [("one", r(1, False, False)), ("two", r(2, True, True))]
    lines = measure.table(results).split("\n")
    assert lines[0].startswith("| Chain | Active hosts |") and lines[0].count("|") == lines[1].count("|") == 13
    assert set(lines[1]) == {"|", "-"}
    assert lines[2:] == ["| one | 10 | 1/4 | 1/4 | 7 | 1/3 | no | 5 | 6 | 1/5 | 8 | 1, 2, 4 |",
                         "| two | 20 | 2/4 | 2/4 | 14 | 2/3 | yes | 10+ | 12 | 2/5 | 16+ | 2, 4, 8 |"]
    lines = measure.summary({"someone": results, "another": results[:1]}).split("\n")
    assert lines[0].startswith("| Attacker | Suspect hops |") and lines[0].count("|") == lines[1].count("|") == 9
    assert lines[2:] == ["| someone | 3/8 | 3/6 | 1/2 | 3/6 | 14 | 10 | 16 |", "| another | 1/4 | 1/3 | 0/1 | 1/3 | 7 | 5 | 8 |"]
    assert lanl.summary(results).split("\n")[2] == "| 2 | 3/8 | 3/8 | 3/6 | 1/2 | 3/10 |"


def test_what_the_command_prints(monkeypatch, capsys):
    windows = []

    def found(case, chain, window=None):
        windows.append((case, window and window.days))
        zero = {"found": 0, "of": 1, "hosts": 0, "seconds": 0, "chain": False, "paths": 0, "truncated": False}
        return {"active": 0, "seen": 0, "hops": 1, "suspects": zero, "paths": zero, "line": zero, "marked": zero}
    chain = measure.Chain("busy 1", None, None, [])
    monkeypatch.setattr(measure, "measure", found)
    monkeypatch.setattr(measure, "synthetic", lambda: ("own", [chain]))
    monkeypatch.setattr(measure, "attacks", lambda: [("waits 1 to 3 days", "slow", [chain]), ("is called back", "back", [chain])])
    monkeypatch.setattr(measure, "no_attack", lambda managed_too, since: {"joined": managed_too, "of": 9, "most": since, "suspect_hosts": 4})
    measure.main()
    assert windows == [("own", None), ("slow", None), ("slow", 4), ("back", None)]
    first, attackers, nobody = (t.split("\n") for t in capsys.readouterr().out.strip().split("\n\n"))
    assert first[2].startswith("| busy 1 |")
    assert [line.split(" | ")[0] for line in attackers[2:]] == ["| moves every 10 to 40 minutes", "| waits 1 to 3 days",
                                                                "| waits 1 to 3 days, 4-day Window", "| is called back"]
    assert nobody[0].count("|") == nobody[1].count("|") == 6
    assert nobody[2:] == ["| office | in by | False/9 | False | 4 |", "| office | in by, and active from then | False/9 | True | 4 |",
                          "| office with a management server | in by | True/9 | False | 4 |",
                          "| office with a management server | in by, and active from then | True/9 | True | 4 |"]


def test_each_attacker_does_what_its_name_says():
    HOUR, DAY = 3600, 86400
    office = measure.office(1, n=3000)
    for chain in measure.chains(*office, 2):
        (victim, t0), rng = chain.entry, random.Random(5)
        hosts, used = [h[:3] for h in chain.hops], [h[3] for h in chain.hops]

        slow = measure.waits_for_days(chain, rng)
        times = [t0, *(h[3] for h in slow.hops)]
        assert [h[:3] for h in slow.hops] == hosts and all(1.05 * DAY <= b - a <= 3 * DAY for a, b in zip(times, times[1:]))

        opened = measure.uses_open_sessions(chain, rng)
        assert [h[:3] for h in opened.hops] == hosts and opened.reached == used
        for (*_, start), lasts, t in zip(opened.hops, opened.lasts, used):
            assert HOUR / 2 <= t0 - start <= 3 * HOUR and HOUR <= start + lasts - t <= 4 * HOUR   # open at the entry, and in use

        back = measure.is_called_back(chain, rng)
        (a, b, _, t), *rest = chain.hops
        assert back.hops[0][:3] == (b, a, 4444) and 1 <= back.hops[0][3] - t <= 20 and back.hops[1:] == rest
        assert back.route == [victim, *(h[1] for h in chain.hops)]

        script = measure.crosses_sensors(chain, rng)
        times = [t0, *(h[3] for h in script.hops)]
        assert [h[:3] for h in script.hops] == hosts and all(5 <= b - a <= 20 for a, b in zip(times, times[1:]))


def test_the_second_sensor_s_clock_is_behind_and_corrected():
    flows, ws = measure.office(1, n=3000)
    found = measure.chains(flows, ws, 2)
    flows = measure.inject(flows, found)
    middle = {c.hops[1] for c in found}

    def off(flows, **kw):
        """How far each flow's time is from its own, seconds, and those of the middle hops: the second sensor's come last."""
        true = {}
        for f in flows:
            true.setdefault((f.src, f.sport, f.dst, f.dport), []).append(f)
        got = measure.two_sensors(flows, found, random.Random(4), **kw)
        near = [min((f.start - o.start for o in true[(f.src, f.sport, f.dst, f.dport)]), key=abs) for f in got]
        ends = [min((f.end - o.end for o in true[(f.src, f.sport, f.dst, f.dport)]), key=abs) for f in got]
        assert near == pytest.approx(ends)
        at = [i for i, f in enumerate(got) if any((f.src, f.dst, f.dport) == h[:3] and abs(f.start - h[3]) < 60 for h in middle)]
        assert len(at) == len(found) and min(at) >= len(flows) - len(found)            # each recorded once, by the second
        return near, len(got) - len(flows)

    near, again = off(flows)
    assert 30 <= again <= 100 and max(map(abs, near)) < 0.5                            # 2 in 100 seen twice, and one clock
    near, again = off(flows, shared=0)                                                 # nothing tells how far it is off
    assert again == 0 and near[:-6] == [0] * (len(near) - 6) and near[-6:] == pytest.approx([-30] * 6)
    near, _ = off([f if f.source == "attack" else replace(f, proto="udp") for f in flows])
    assert min(near) == pytest.approx(-30)                                             # UDP doesn't tell either


def test_every_attacker_leaves_its_flows(attacked):
    # What isn't found is there to find: each hop has its flow, and there is a test for each.
    assert set(attacked) == set(measure.ATTACKERS) and len(attacked) == 4
    assert all(r["seen"] == r["hops"] == 4 for results in attacked.values() for _, r in results)


# Measured (docs/RESULTS.md, 2026-12-25): 80 and 168 of 300 pairs, or 37 and 51 when the marks say
# since when the attacker was active. A new ceiling goes with its number there.
@pytest.mark.parametrize("managed_too,since,joined,most", [
    (False, False, 90, 10), (False, True, 42, 10), (True, False, 185, 150), (True, True, 58, 12)])
def test_where_nobody_attacked(managed_too, since, joined, most):
    r = measure.no_attack(managed_too=managed_too, since=since)
    assert r["joined"] <= joined and r["most"] <= most, r
