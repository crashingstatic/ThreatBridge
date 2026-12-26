"""How well the map finds an attack (item 13, D35).

Attack chains go into a case with known hops, and each is looked for the way an analyst would,
from two indicators: the victim's first contact with its command-and-control address (the
victim and that time), and an alert on the chain's last hop (that connection and its time).

- Suspect connections (D16): the victim marked compromised, in by its first contact. Which true
  hops are suspect, and how many hosts the analyst is pointed at.
- Attack paths (ATK-1): between the victim at its first contact and the last hop's target at
  its time. Which true hops' host pairs lie on a listed path (a path shows the earliest flow of
  a pair that keeps the order, which may not be the attacker's), whether the chain itself is
  listed, how many paths and hosts.
- Threat line (INT-1): through the alerted connection. Which of the chain's hosts are on it,
  and how many hosts it holds.

- Every host marked (ATK-1): all the chain's hosts, each at the time the attacker reached it.
  Which of the attacker's own steps lie on a path between the two hosts they join.

Marks say only when the attacker was in by, as one made from an alert does. Each is against the
hosts active over the chain's span, with the time it took.

The first chains (chains()) move forward every 10 to 40 minutes, which is the very rule the
search follows, so they can only show that something broke. The other attackers (ATTACKERS)
don't keep to it: they wait for days, use sessions that were already open, are called back by
their victims, or are seen by two sensors whose clocks differ (corrected as a case's are). And an office with no attack at all
(no_attack()) shows what the search finds where there is nothing to find.

The synthetic cases run in CI (tests/test_detection.py); public data with ground truth runs
through lanl.py (docs/RESULTS.md).

    python -m evaluation.measure          # the synthetic cases' tables
"""
import random
import time
from collections import namedtuple
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

from threatbridge import analysis
from threatbridge.analysis import Mark
from threatbridge.backends import CaseBackend
from threatbridge.backends.spans import TIME_SLACK
from threatbridge.config import Config
from threatbridge.graph import build_graph, count_open
from threatbridge.model import Flow
from threatbridge.sources import clocks

T0 = 1_714_564_800.0                      # 2024-05-01T12:00:00Z
DC, DNS, PROXY, FILES = "10.0.0.1", "10.0.0.53", "10.0.0.80", "10.0.0.20"
MANAGEMENT = "10.0.0.30"                   # hears from every machine, and connects to every machine
APPS = [f"10.0.1.{i}" for i in range(1, 11)]
ADMINS = [f"10.2.0.{i}" for i in range(1, 6)]

# A chain: where it starts, (victim, time), the indicator an analyst would have; the victim's
# outbound contact (src, dst, dport, start), if known; and its hops inward [(src, dst, dport,
# start)], the last of them alerted on. Where the connections alone don't tell: `route`, the hosts
# in the order the attacker reached them; `reached`, when each after the first was, as recorded;
# and `lasts`, how many seconds each hop stayed open.
Chain = namedtuple("Chain", "name entry contact hops route reached lasts", defaults=(None, None, None))


def _route(chain):
    return chain.route or [chain.hops[0][0]] + [d for _, d, _, _ in chain.hops]


def _reached(chain):
    return chain.reached or [t for _, _, _, t in chain.hops]


def _flow(src, dst, dport, t, rng, proto="tcp", source="synthetic", lasts=None):
    return Flow(src, dst, rng.randrange(40000, 65000), dport, proto, t, t + (lasts or rng.uniform(0.01, 30)),
                rng.randrange(4, 400), rng.randrange(200, 400_000), source)


def office(seed=1, workstations=300, hours=24, n=30_000):
    """A day of office traffic: workstations to the domain controller, DNS, the proxy and the
    file server; the proxy to the Internet; administrators' jump hosts to servers; now and then
    one workstation to another."""
    rng = random.Random(seed)
    ws = [f"10.1.{i // 250}.{i % 250 + 1}" for i in range(workstations)]
    outside = [f"203.0.113.{i}" for i in range(1, 201)]
    flows = []
    for _ in range(n):
        t = T0 + rng.random() * hours * 3600
        r = rng.random()
        if r < 0.40:
            flows.append(_flow(rng.choice(ws), DC, rng.choice([88, 389, 445, 135]), t, rng))
        elif r < 0.55:
            flows.append(_flow(rng.choice(ws), DNS, 53, t, rng, proto="udp"))
        elif r < 0.70:
            flows.append(_flow(rng.choice(ws), PROXY, 3128, t, rng))
        elif r < 0.80:
            flows.append(_flow(PROXY, rng.choice(outside), 443, t, rng))
        elif r < 0.90:
            flows.append(_flow(rng.choice(ws), FILES, 445, t, rng))
        elif r < 0.95:
            flows.append(_flow(rng.choice(ws), rng.choice(APPS), rng.choice([443, 1433]), t, rng))
        elif r < 0.98:
            flows.append(_flow(rng.choice(ADMINS), rng.choice(APPS + [DC, FILES]), rng.choice([3389, 5985]), t, rng))
        else:
            a, b = rng.sample(ws, 2)
            flows.append(_flow(a, b, rng.choice([445, 135]), t, rng))
    return flows, ws


def managed(ws, seed=7, hours=24, n=1500):
    """The traffic of a management server (software updates, backups, a vulnerability scanner):
    machines check in with it, and it connects to them and to the servers."""
    rng = random.Random(seed)
    return [f for _ in range(n // 2) for f in (
        _flow(rng.choice(ws), MANAGEMENT, 443, T0 + rng.random() * hours * 3600, rng),
        _flow(MANAGEMENT, rng.choice(ws + APPS + [DC, FILES]), 445, T0 + rng.random() * hours * 3600, rng))]


def chains(flows, ws, seed=2, count=3):
    """Attack chains through busy hosts and through quiet ones (after Apruzzese et al.): an
    outbound contact from a workstation, then three hops inward 10 to 40 minutes apart, during
    the working day. Busy chains go through the hosts with the most flows, on the ports
    everyone uses; quiet ones through hosts with the fewest, on rarer ports."""
    rng = random.Random(seed)
    activity = {}
    for f in flows:
        for h in (f.src, f.dst):
            activity[h] = activity.get(h, 0) + 1
    by_activity = sorted(ws, key=lambda h: (activity.get(h, 0), h))
    quiet, busy = by_activity[:len(ws) // 5], by_activity[-len(ws) // 5:]
    out = []
    for kind, pool, ports, last in (("busy", busy, [445, 3389, 445], DC), ("quiet", quiet, [5985, 22, 5985], APPS[-1])):
        for i in range(count):
            victim, h1, h2 = rng.sample(pool, 3)
            t = T0 + rng.uniform(1, 6) * 3600
            contact = (victim, f"198.51.100.{10 * i + (1 if kind == 'busy' else 5)}", 443, t)
            hops = []
            for src, dst, port in ((victim, h1, ports[0]), (h1, h2, ports[1]), (h2, last, ports[2])):
                t += rng.uniform(10, 40) * 60
                hops.append((src, dst, port, t))
            out.append(Chain(f"{kind} {i + 1}", (victim, contact[3]), contact, hops))
    return out


def _moved(chain, times):
    return [(s, d, p, t) for (s, d, p, _), t in zip(chain.hops, times)]


def waits_for_days(chain, rng):
    """The same hops, one to three days apart."""
    t, times = chain.entry[1], []
    for _ in chain.hops:
        t += rng.uniform(1.05, 3) * 86400
        times.append(t)
    return chain._replace(hops=_moved(chain, times))


def uses_open_sessions(chain, rng):
    """The same moves, over sessions that were open before the victim was: each began one to
    three hours before its use, and lasts for hours after it."""
    used = _reached(chain)
    opened = [chain.entry[1] - rng.uniform(0.5, 3) * 3600 for _ in used]
    return chain._replace(hops=_moved(chain, opened), reached=used,
                          lasts=[u - o + rng.uniform(1, 4) * 3600 for u, o in zip(used, opened)])


def is_called_back(chain, rng):
    """The same moves, but the first host taken over connects back to the victim (a reverse
    shell), so its connection points the other way."""
    (a, b, _, t), *rest = chain.hops
    return chain._replace(hops=[(b, a, 4444, t + rng.uniform(1, 20)), *rest], route=_route(chain))


def crosses_sensors(chain, rng):
    """The same hops 5 to 20 seconds apart, as a script makes them, the middle one recorded by
    another sensor (two_sensors)."""
    t, times = chain.entry[1], []
    for _ in chain.hops:
        t += rng.uniform(5, 20)
        times.append(t)
    return chain._replace(hops=_moved(chain, times))


def two_sensors(flows, found_chains, rng, behind=30.0, shared=0.02):
    """`flows` as a case has them if two sensors recorded them: the second saw the middle hop of each chain
    and a `shared` part of the rest, its clock `behind` seconds behind. The clocks are measured
    and corrected as a case's are (sources/clocks.py)."""
    middle = {(s, d, t) for c in found_chains for s, d, _, t in c.hops[1:2]}
    first = [f for f in flows if (f.src, f.dst, f.start) not in middle]
    second = [replace(f, start=f.start - behind, end=f.end - behind) for f in flows
              if (f.src, f.dst, f.start) in middle or rng.random() < shared]
    sources = []
    for name, seen in (("first", first), ("second", second)):
        starts = clocks.Starts()
        for f in seen:
            if f.proto == "tcp":
                starts.add(clocks.ends_of(f), f.start)
        sources.append(clocks.Source(name, 1, starts))
    _, (_, shift) = clocks.measure(sources)
    return first + ([replace(f, start=shift.corrected(f.start), end=shift.corrected(f.end)) for f in second] if shift else second)


ATTACKERS = {"waits 1 to 3 days": (waits_for_days, 14), "uses open sessions": (uses_open_sessions, 1),
             "is called back": (is_called_back, 1), "crosses sensors 30 s apart": (crosses_sensors, 1)}


def inject(flows, found_chains, seed=3):
    """The flows of the chains' hops, added to `flows`."""
    rng = random.Random(seed)
    return flows + [_flow(s, d, p, t, rng, source="attack", lasts=lasts) for c in found_chains
                    for (s, d, p, t), lasts in ([(c.contact, None)] if c.contact else [])
                    + list(zip(c.hops, c.lasts or [None] * len(c.hops)))]


def _active(g, lo, hi):
    """The hosts with a flow open at some time in [lo, hi]."""
    return {h for a, b, edge in g.edges(data=True) if count_open(edge, lo, hi) for h in (a, b)}


def _suspects(g, marks, window, max_hops, slack):
    """analysis.suspects, both kinds in one: {(src, dst): intervals}."""
    lines, back = analysis.suspects(g, marks, window, max_hops, slack=slack)
    return {pair: lines.get(pair, []) + back.get(pair, []) for pair in {**lines, **back}}


def _within(t, end, runs, tolerance):
    """Whether a hop, open from t to end, was open during one of the runs."""
    return any(a - tolerance <= end and t <= b + tolerance for a, b in runs)


def measure(backend, chain, window=timedelta(hours=24), max_hops=6, max_hosts=300, max_paths=500,
            tolerance=TIME_SLACK, cache=None):
    """One chain looked for (module docstring): {"suspects": {...}, "paths": {...}, "line": {...},
    "marked": {...}, "active": hosts active over its span, "seen": its hops with a flow of their host pair near
    their time}. A true hop is found when the result holds its host pair at its time, within
    `tolerance` seconds (public data's logs and flows differ in time). With `cache` (a dict),
    chains from the same entry share one search for suspects; its time is counted once."""
    g, w = backend.graph, window.total_seconds()
    victim, t0 = chain.entry
    a, b, _, alerted = chain.hops[-1]
    route, t_last = _route(chain), _reached(chain)[-1]
    every = ([chain.contact] if chain.contact else []) + chain.hops
    lasts = [None] * (len(every) - len(chain.hops)) + (chain.lasts or [None] * len(chain.hops))
    hosts = {h for s, d, _, _ in every for h in (s, d)}
    seen = sum(1 for s, d, _, t in every
               if g.has_edge(s, d) and any(abs(u - t) <= max(TIME_SLACK, tolerance) for u in g[s][d]["starts"]))
    out = {"active": len(_active(g, t0 - w, t_last + w)), "seen": seen, "hops": len(every)}

    clock = time.perf_counter()
    key, slack = (victim, t0, w, max_hops, tolerance), max(TIME_SLACK, tolerance)
    if cache is not None and key in cache:
        found = cache[key]
    else:
        found = _suspects(g, {victim: Mark(t0)}, w, max_hops, slack)
        if cache is not None:
            cache[key] = found
    out["suspects"] = {
        "found": sum(1 for (s, d, _, t), last in zip(every, lasts)
                     if _within(t, t + (last or 0), found.get((s, d), []), tolerance)),
        "of": len(every), "hosts": len({h for pair in found for h in pair}), "seconds": time.perf_counter() - clock}

    clock = time.perf_counter()
    pairs = analysis.attack_paths(g, {victim: Mark(t0), b: Mark(t_last)}, w, max_hops, slack=slack, max_paths=max_paths)
    paths = [p for x, y, ps, _ in pairs if (x, y) == (victim, b) for p in ps]
    cut = any(c for x, y, _, c in pairs if (x, y) == (victim, b))
    on_paths = {(h.dst, h.src) if h.back else (h.src, h.dst) for p in paths for h in p}     # as their flows run
    steps = [{x, y} for x, y in zip(route, route[1:])]
    out["paths"] = {
        "found": sum(1 for s, d, _, _ in chain.hops if (s, d) in on_paths), "of": len(chain.hops),
        "chain": any([{h.src, h.dst} for h in p] == steps for p in paths), "paths": len(paths), "truncated": cut,
        "hosts": len({h for p in paths for hop in p for h in (hop.src, hop.dst)}), "seconds": time.perf_counter() - clock}

    clock = time.perf_counter()
    up, down = analysis.threat_line(g, a, b, alerted - tolerance, alerted + tolerance, w, max_hops, max_hosts=max_hosts,
                                    slack=slack)
    line = set(up.allowed) | set(down.allowed)
    out["line"] = {"found": len(hosts & line), "of": len(hosts), "hosts": len(line),
                   "truncated": up.truncated or down.truncated, "seconds": time.perf_counter() - clock}

    clock = time.perf_counter()
    marks = {h: Mark(t) for h, t in zip(route, [t0, *_reached(chain)])}
    pairs = analysis.attack_paths(g, marks, w, max_hops, slack=slack, max_paths=max_paths)
    joined = {(x, y): any({h.src, h.dst} == {x, y} for p in ps for h in p) for x, y, ps, _ in pairs}
    out["marked"] = {"found": sum(joined.get(step, False) for step in zip(route, route[1:])), "of": len(route) - 1,
                     "seconds": time.perf_counter() - clock}
    return out


def synthetic(seed=1):
    """The synthetic case and its chains: (CaseBackend, [Chain])."""
    flows, ws = office(seed)
    found = chains(flows, ws, seed + 1)
    return CaseBackend(Config(backend="case"), flows=inject(flows, found, seed + 2)), found


def attacks(seed=1):
    """Each attacker of ATTACKERS against the same chains, in an office like the synthetic one, for
    as many days as it takes: yields (attacker, the case as measure() takes it, [Chain])."""
    for k, (name, (as_done, days)) in enumerate(ATTACKERS.items()):
        flows, ws = office(seed, hours=24 * days, n=30_000 * days)
        rng = random.Random(seed + k)
        found = [as_done(c, rng) for c in chains(*office(seed), seed + 1)]
        flows = inject(flows, found, seed + 2)
        yield name, _case(two_sensors(flows, found, rng) if as_done is crosses_sensors else flows), found


def _case(flows):
    return SimpleNamespace(graph=build_graph((f.src, f.dst, f.start, f.end) for f in flows))


def no_attack(seed=1, pairs=300, max_hops=6, window=timedelta(hours=24), managed_too=False, since=False):
    """An office nobody attacked: a workstation and a server marked compromised half an hour to
    two hours apart, `pairs` times. How many are joined by an attack path all the same, the most
    paths a pair got, and how many hosts marking the workstation alone points at (the median).
    With `since`, the marks say that the attacker was active from that time on, too."""
    flows, ws = office(seed)
    g = _case(flows + (managed(ws) if managed_too else [])).graph
    rng, joined, most, pointed, w = random.Random(seed + 4), 0, 0, [], window.total_seconds()
    for _ in range(pairs):
        a, b, t = rng.choice(ws), rng.choice([DC, FILES, *APPS]), T0 + rng.uniform(1, 6) * 3600
        later = t + rng.uniform(0.5, 2) * 3600
        marks = {a: Mark(t, t if since else None), b: Mark(later, later if since else None)}
        found = analysis.attack_paths(g, marks, w, max_hops, slack=TIME_SLACK, max_paths=500)
        paths = [p for x, y, ps, _ in found if (x, y) == (a, b) for p in ps]
        joined, most = joined + bool(paths), max(most, len(paths))
        if len(pointed) < 20:
            pointed.append(len({h for pair in _suspects(g, {a: marks[a]}, w, max_hops, TIME_SLACK) for h in pair}))
    return {"joined": joined, "of": pairs, "most": most, "suspect_hosts": sorted(pointed)[len(pointed) // 2]}


def share(results, method):
    """(found, of) over [(chain name, measure())]."""
    return sum(r[method]["found"] for _, r in results), sum(r[method]["of"] for _, r in results)


def summary(by_attacker):
    """A Markdown table of {attacker: [(chain name, measure())]}, one row each."""
    rows = ["| Attacker | Suspect hops | Path hops | Chains listed | Steps, every host marked | Most suspect hosts | "
            "Most paths | Most line hosts |", "|---|---|---|---|---|---|---|---|"]
    for name, results in by_attacker.items():
        hops = ["{}/{}".format(*share(results, m)) for m in ("suspects", "paths", "marked")]
        rows.append(f"| {name} | {hops[0]} | {hops[1]} | {sum(r['paths']['chain'] for _, r in results)}/{len(results)} | "
                    f"{hops[2]} | {max(r['suspects']['hosts'] for _, r in results)} | "
                    f"{max(r['paths']['paths'] for _, r in results)} | {max(r['line']['hosts'] for _, r in results)} |")
    return "\n".join(rows)


def table(results):
    """A Markdown table of [(chain name, measure())]."""
    rows = ["| Chain | Active hosts | Hops seen in flows | Suspect hops | Suspect hosts | Path hops | Chain listed | "
            "Paths | Path hosts | Chain hosts on the line | Line hosts | Milliseconds (suspects, paths, line) |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, r in results:
        s, p, line = r["suspects"], r["paths"], r["line"]
        rows.append(f"| {name} | {r['active']} | {r['seen']}/{r['hops']} | {s['found']}/{s['of']} | {s['hosts']} | "
                    f"{p['found']}/{p['of']} | "
                    f"{'yes' if p['chain'] else 'no'} | {p['paths']}{'+' if p['truncated'] else ''} | {p['hosts']} | "
                    f"{line['found']}/{line['of']} | {line['hosts']}{'+' if line['truncated'] else ''} | "
                    f"{1000 * s['seconds']:.0f}, {1000 * p['seconds']:.0f}, {1000 * line['seconds']:.0f} |")
    return "\n".join(rows)


def main():
    case, found = synthetic()
    results = [(c.name, measure(case, c)) for c in found]
    print(table(results) + "\n")
    rows = {"moves every 10 to 40 minutes": results}
    for name, case, found in attacks():
        rows[name] = [(c.name, measure(case, c)) for c in found]
        if name.startswith("waits"):
            rows[name + ", 4-day Window"] = [(c.name, measure(case, c, window=timedelta(days=4))) for c in found]
    print(summary(rows) + "\n")
    print("| No attack | Marks say | Pairs joined by a path | Most paths | Suspect hosts, one workstation marked |\n"
          "|---|---|---|---|---|")
    for name, managed_too in (("office", False), ("office with a management server", True)):
        for says, since in (("in by", False), ("in by, and active from then", True)):
            r = no_attack(managed_too=managed_too, since=since)
            print(f"| {name} | {says} | {r['joined']}/{r['of']} | {r['most']} | {r['suspect_hosts']} |")


if __name__ == "__main__":
    main()
