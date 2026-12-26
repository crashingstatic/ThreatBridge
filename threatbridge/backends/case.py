"""A case's flows: what the map, the paths and the exports ask of them."""
import functools
import hashlib
import inspect
import ipaddress
import json
import logging
import time
from collections import Counter
from datetime import datetime, timedelta

from .. import analysis, filters
from ..communityid import community_id
from ..compromised import flow_key, reached
from ..graph import build_graph, count_open
from ..model import STATES
from ..query import ValidationError, by_volume, fmt_time
from ..sources import dhcp
from .case_files import CaseFiles
from .common import Networks, Scope, host_rows, top_ports, with_ordinary
from .spans import as_told, between, clipped, epoch_of, epochs, iso, open_span, since_epoch, slacked, to_ms, unslacked

log = logging.getLogger(__name__)


def _flow_row(f, status):
    """A case flow (model.Flow) as an export row."""
    return {"start": iso(f.start), "end": iso(f.end), "src": f.src,
            "sport": f.sport, "dst": f.dst, "dport": f.dport, "proto": f.proto,
            "protocols": f.protocols, "packets": f.packets, "bytes": f.bytes, "bytes_sent": f.bytes_sent,
            "bytes_received": f.bytes_received,
            "community_id": community_id(f.src, f.dst, f.proto, f.sport, f.dport), "accounts": [], "status": status}


def _line_nodes(a, b, start, end, up, down):
    """A threat line's hosts: the conversation's own ("selected", at its own first and last moment,
    not the rounding slack around them), then those up and down the line; one on both is "both"."""
    nodes = {a: {"id": a, "role": "selected", "time": iso(end), "hops": 0},
             b: {"id": b, "role": "selected", "time": iso(start), "hops": 0}}
    for reach, role in ((up, "up"), (down, "down")):
        for ip, hop in reach.via.items():
            node = nodes.setdefault(ip, {"id": ip, "role": role, "time": iso(hop.time),
                                         "hops": reach.hops[ip]})
            if node["role"] not in ("selected", role):
                node["role"] = "both"
    return list(nodes.values())


def _in_contact(g, targets, excluded, inside, lo, hi):
    """The `inside` hosts that exchanged flows with any of `targets`, themselves left out: ({host: its flows
    each way ("out": to them), first and last seen, and which it talked to}, [(host, target, "out" or "in")])."""
    named, hosts, pairs = set(targets), {}, []
    for t in targets:
        for direction, adjacency in (("out", g.pred[t]), ("in", g.succ[t])):
            for host in adjacency:
                if host in named or host in excluded or host not in inside:
                    continue
                n, first, last = between(g, *((host, t) if direction == "out" else (t, host)), lo, hi)
                if not n:
                    continue
                h = hosts.setdefault(host, {"ip": host, "flows": 0, "out": 0, "in": 0, "first": first,
                                            "last": last, "peers": set()})
                h["flows"] += n
                h[direction] += n
                h["first"], h["last"] = min(h["first"], first), max(h["last"], last)
                h["peers"].add(t)
                pairs.append((host, t, direction))
    return hosts, pairs


def _once(search):
    """The same search asked for twice, also while it is being made, is made once (D43)."""
    @functools.wraps(search)
    def shared(self, *args, **kwargs):
        asked = inspect.signature(search).bind(self, *args, **kwargs)
        asked.apply_defaults()
        key = repr((search.__name__, [_named(v) for v in asked.args[1:]]))
        return self._searches.get(hashlib.blake2b(key.encode()).digest(), lambda: search(self, *args, **kwargs))
    return shared


def _named(value):
    """What a search was asked with, so that it reads the same when it is the same."""
    if isinstance(value, Scope):
        return value.filter.text, _named(value.marked), _named(value.flags)
    if isinstance(value, dict):
        return sorted((str(k), _named(v)) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return [_named(v) for v in value]
    if value is None or isinstance(value, (str, int, float, datetime, timedelta)):
        return value
    raise TypeError(f"a search asked with {type(value).__name__}")


class CaseBackend(CaseFiles):
    """What is asked of a case."""

    # ---- filters (D17): what a query may use ------------------------------------------------

    def _marked(self, marked):
        """{(src, dst): [(row id, start, end), ...]} of the marked flows found in the case."""
        out = {}
        for m in marked:
            found = self.store.find(m["src"], m["dst"], epoch_of(m["start"]), m["sport"], m["dport"], m["proto"])
            if found:
                out.setdefault((m["src"], m["dst"]), []).extend(found)
        return out

    def _where(self, scope, moving=False):
        """The store's condition for `scope` (store._where): the flows that pass the filter,
        or are marked, and that weren't stopped (model.STATES) unless the filter names what
        stopped them. With `moving`, for paths and suspects, never those: nobody moved over a
        connection that didn't get through. None (every flow not stopped) without a scope."""
        if scope is None:
            return None
        sql, params = filters.to_sql(scope.filter.core, "f.", self.flags)
        rows = sorted({r for found in self._marked(scope.marked).values() for r, _, _ in found})
        if rows:
            sql, params = f"({sql}) OR f.rowid IN (SELECT value FROM json_each(?))", [*params, json.dumps(rows)]  # nosec B608
        shown = set() if moving else filters.shows(scope.filter.core)
        hidden = [state for state in STATES if state not in shown]
        if hidden:
            sql, params = f"({sql}) AND f.state NOT IN ({', '.join('?' * len(hidden))})", [*params, *hidden]
        return sql, params

    def _view(self, scope, moving=False):
        """(graph, store condition) for a query: the whole case, or a graph of only the flows
        `scope` lets through, built once and kept for the next queries with the same filters
        and marked flows. `moving`: see _where."""
        if scope is None:
            return self.graph, None
        where = self._where(scope, moving)

        def build():
            t = time.monotonic()
            g = build_graph(self.store.pairs(where), self.graph)
            log.info("graph for the filter %s: %d host pairs in %.1fs", scope.filter.text,
                     g.number_of_edges(), time.monotonic() - t)
            return g
        return self._graphs.get(json.dumps(where), build), where

    def searching(self):
        """How many searches are being made."""
        return self._searches.running()

    def waiting(self):
        """How many requests wait for one."""
        return self._searches.waiting()

    # ---- queries ------------------------------------------------------------------------

    @staticmethod
    def _peers(g, ip, direction, lo, hi, excluded=()):
        """{peer: how many flows were open in [lo, hi]} of a host in the graph `g`."""
        adjacency = {} if ip not in g else (g.pred[ip] if direction == "in" else g.succ[ip])
        counts = {peer: count_open(edge, lo, hi) for peer, edge in adjacency.items() if peer != ip and peer not in excluded}
        return {peer: n for peer, n in counts.items() if n}

    def neighbors(self, ip, direction, start, end, limit, order, exclude, scope=None):
        lo, hi = epochs((start, end))
        g, where = self._view(scope)
        # Counts and spans come from the graph's times per pair; only the first and last start and the
        # ports of the peers shown need the flows themselves.
        peers = self._peers(g, ip, direction, lo, hi, Networks(exclude))
        if order == "bytes":
            volumes = self.store.volumes(ip, direction, peers, lo, hi, where)
            ranked = sorted(peers.items(), key=lambda kv: by_volume(*kv, volumes[kv[0]]))[:limit]
        else:
            sign = -1 if order == "top" else 1
            ranked = sorted(peers.items(), key=lambda kv: (sign * kv[1], kv[0]))[:limit]
        details = self.store.details(ip, direction, [peer for peer, _ in ranked], lo, hi, where)
        shown, used = [], {}
        for peer, n in ranked:
            first, last, volume, ports, found = details[peer]
            used[peer] = [*ports, *found]
            _, open_from, open_to = between(g, *((peer, ip) if direction == "in" else (ip, peer)), lo, hi)
            shown.append({"peer": peer, "count": n, "first_seen": iso(first), "last_seen": iso(last),
                          "open_from": iso(open_from), "open_to": iso(open_to),
                          "bytes": volume, "ports": top_ports(ports), "protocols": found})
        accounts = self.store.with_accounts(ip, used, lo, hi, where) if direction == "in" and order == "top" else ()
        return {
            "peers": with_ordinary(shown, used, direction, order, accounts),
            "distinct_peers": len(peers),
            "truncated": False,
            **({"unknown_bytes": sum(v is None for v in volumes.values())} if order == "bytes" else {}),
        }

    def nothing(self, ip, direction, start, end, exclude, scope=None):
        """Why neighbors() found nobody (D48): "seen", when the host's flows were open, those that never
        got through too (None: it isn't in the evidence), "this_way", when it had peers this way, and how
        many peers it has in [start, end] without the filters and the exclude list ("hidden"), whose
        connections never got through ("stopped"), and the other way ("other_way")."""
        lo, hi = epochs((start, end))
        g, _ = self._view(scope)
        excluded = Networks(exclude)

        def active(g, *ways, excluded=()):
            """When the host's flows with each peer were open: [(first moment, last moment)]."""
            return [(e["starts"][0], e["ends"][-1]) for way in ways
                    for peer in self._peers(g, ip, way, -analysis.INF, analysis.INF, excluded)
                    for e in [g.edges[(peer, ip) if way == "in" else (ip, peer)]]]

        def span(times):
            return {"first": iso(min(t[0] for t in times)), "last": iso(max(t[1] for t in times))} if times else None
        stopped = [s for s in [self.store.stopped_span(ip)] if s[0] is not None]
        return {"seen": span(active(self.graph, "in", "out") + stopped), "this_way": span(active(g, direction, excluded=excluded)),
                "hidden": len(self._peers(self.graph, ip, direction, lo, hi)),
                "stopped": self.store.stopped_peers(ip, direction, lo, hi),
                "other_way": len(self._peers(g, ip, "out" if direction == "in" else "in", lo, hi, excluded))}

    def absent(self, hosts):
        """Those of `hosts` that no flow in the evidence names, sorted."""
        return sorted(ip for ip in hosts if ip not in self.graph and self.store.stopped_span(ip)[0] is None)

    def machines(self, hosts, start, end):
        """For each (ip, time or None) of `hosts`: the holding (D27) covering that time, and how
        many machines held the address in [start, end] (None: open)."""
        out = []
        for ip, when in hosts:
            held = self.leases.get(ip, [])
            called = self.names.of(ip, when.timestamp() if when else None)
            here = dhcp.at(held, when.timestamp()) if when else None
            inside = {h[1] for h in _overlapping(held, start, end)}
            out.append({"ip": ip, "time": fmt_time(when) if when else None,
                        "machine": _holding(here) if here else None, "machines": len(inside),
                        "names": [{"name": name, "source": source} for name, source in called]})
        return out

    def holders(self, ip, start, end):
        """Every holding of `ip` (D27) overlapping [start, end] (None: open), oldest first."""
        return [_holding(h) for h in _overlapping(self.leases.get(ip, []), start, end)]

    def flagged(self, start, end, inside, exclude, limit, scope=None):
        """Beacons (beacons.py; active in [start, end], None: open) and host pairs with long flows
        (open in it, passing the filters), leaving out excluded hosts; those to addresses not
        `inside` first; each at most `limit`, with how many there are (D44).
        Beacon scores are of all the case's flows: filters don't change them."""
        lo, hi = epochs((start, end))
        excluded, inside, f = Networks(exclude), Networks(inside), self.flags

        def kept(rows):
            return sorted((r for r in rows if r[0] not in excluded and r[1] not in excluded), key=lambda r: r[1] in inside)
        found = kept(self.store.beacons(lo, hi, f["beacon_min"], f["beacon_score"]))
        beacons = [{"src": src, "dst": dst, "outside": dst not in inside, "dport": dport, "proto": proto, "flows": n,
                    "first_seen": iso(first), "last_seen": iso(last),
                    "interval": round(interval, 3), "jitter": round(jitter, 4), "size_jitter": round(size_jitter, 4),
                    "score": score}
                   for src, dst, dport, proto, n, first, last, interval, jitter, size_jitter, score in found[:limit]]
        pairs = kept(self.store.long_connections(f["long"], lo, hi, self._where(scope)))
        long_ = [{"src": src, "dst": dst, "outside": dst not in inside, "flows": n, "longest": round(longest, 3),
                  "first_seen": iso(first), "last_seen": iso(last)}
                 for src, dst, n, longest, first, last in pairs[:limit]]
        return {"beacons": beacons, "beacons_total": len(found), "long": long_, "long_total": len(pairs),
                "truncated": len(found) > limit or len(pairs) > limit}

    def contacts(self, addresses, network, start, end, inside, exclude, limit, cap, most, scope=None):
        """The inside hosts that exchanged flows with any of `addresses`, or with any host in
        `network`, in either direction, between start and end (None: open). Each host with its
        flows each way, first and last seen, and the addresses it talked to, earliest first,
        at most `cap`; for the first `limit`, the connections as the map draws them, at most `most` in all:
        a host whose connections would be more is only listed."""
        g, where = self._view(scope)
        lo, hi = epochs((start, end))
        if network:
            net = ipaddress.ip_network(network)
            targets = sorted((n for n in g if ipaddress.ip_address(n) in net), key=_ip_order)
        else:
            targets = [a for a in addresses if a in g]
        hosts, pairs = _in_contact(g, targets, Networks(exclude), Networks(inside), lo, hi)
        ranked = sorted(hosts.values(), key=lambda h: (h["first"], _ip_order(h["ip"])))
        each, drawn, left = Counter(host for host, _, _ in pairs), set(), most
        for h in ranked[:limit]:
            if each[h["ip"]] <= left:
                drawn.add(h["ip"])
                left -= each[h["ip"]]
        connections = [self._edge(host, t, [(lo, hi)], where) if direction == "out"
                       else self._edge(t, host, [(lo, hi)], where)
                       for host, t, direction in sorted(pairs, key=lambda p: (_ip_order(p[0]), _ip_order(p[1]), p[2]))
                       if host in drawn]
        return {
            "addresses": sorted({t for h in hosts.values() for t in h["peers"]}, key=_ip_order),
            "hosts": [{"ip": h["ip"], "flows": h["flows"], "out": h["out"], "in": h["in"],
                       "first_seen": iso(h["first"]), "last_seen": iso(h["last"]),
                       "peers": sorted(h["peers"], key=_ip_order)} for h in ranked[:cap]],
            "distinct_hosts": len(ranked),
            "truncated": len(ranked) > cap,
            "connections": connections,
        }

    def _told(self, intervals, bounds):
        """The intervals as answers tell them, to the millisecond and within the time range `bounds`, widened by
        TIME_SLACK as those of a request are: what is counted in them is what is listed by them."""
        first, last = (t.timestamp() for t in self.span)
        lo, hi = (t.timestamp() if t else end for t, end in zip(bounds, (-analysis.INF, analysis.INF)))
        told = (tuple(min(max(to_ms(min(max(t, first), last)), lo), hi) for t in interval) for interval in intervals)
        return analysis.merge(slacked(told))

    def _edge(self, src, dst, intervals, where=None):
        """The flows src -> dst that were open in the intervals (widened by TIME_SLACK), as the map draws them: how
        many, the first and last to start, the first and last moment in the intervals one was open, ..."""
        n, first, last, end, volume, ports, found = self.store.edge(src, dst, intervals, where)
        open_from, open_to = unslacked(*open_span(first, end, intervals), intervals[0][0], intervals[-1][1]) if n else (None, None)
        return {"source": src, "target": dst, "count": n, "first_seen": iso(first), "last_seen": iso(last),
                "open_from": iso(open_from), "open_to": iso(open_to), "bytes": volume, "ports": top_ports(ports), "protocols": found}

    def edge(self, src, dst, start, end, scope=None):
        lo, hi = epochs((start, end))
        return self._edge(src, dst, [(lo, hi)], self._where(scope))

    def activity(self, edges, origin, width, count, scope=None):
        """For each connection (src, dst, first, last, within): {i: how many of its flows in [first, last], and in the
        intervals `within` unless None (as flows() takes them), were open at some time in the i-th `width` seconds
        from `origin`}. There are `count` of them."""
        where, out = self._where(scope), []
        for src, dst, first, last, within in edges:
            (lo, hi), = slacked([(first, last)])
            intervals = clipped(slacked([(first, last)] if within is None else within), lo, hi)
            out.append(self.store.activity(src, dst, first, last, intervals, origin, width, where))
        return out

    def flows(self, src, dst, start, end, offset, limit, scope=None, within=None):
        """One page of the flows src -> dst that were open in [start, end]; with `within`
        ([(lo, hi)] in epoch seconds, from suspects()), only those open in it."""
        lo, hi = epochs((start, end))
        g, where = self._view(scope)
        if within is not None:
            within = slacked(within)
            inside = clipped(within, lo, hi)
            total = self.store.count(src, dst, inside, where) if inside else 0
        else:
            total = between(g, src, dst, lo, hi)[0]
        page = self.store.flows(src, dst, lo, hi, offset, limit, where, within) if offset < total else []
        labels = self._labels(src, dst, page[0].start, page[-1].start) if page else {}
        return {"total": total, "flows": [{
            "start": iso(f.start), "duration": round(f.end - f.start, 6),
            "sport": f.sport, "dport": f.dport, "proto": f.proto, "packets": f.packets,
            "bytes": f.bytes, "bytes_sent": f.bytes_sent, "bytes_received": f.bytes_received,
            "protocols": f.protocols, "state": f.state or None,
            "accounts": labels.get((f.start, f.sport, f.dport, f.proto), [])} for f in page]}

    def _labels(self, src, dst, lo, hi):
        """{(start, sport, dport, proto): [account label, ...]} of the flows src -> dst that
        started in [lo, hi] (D28)."""
        out = {}
        for start, sport, dport, proto, account, event, logon_type, at, host, _ in self.store.logons(src, dst, lo, hi):
            out.setdefault((start, sport, dport, proto), []).append(
                {"account": account, "event": event, "logon_type": logon_type, "time": iso(at),
                 "host": host})
        return out

    def accounts(self, src, dst, start, end):
        """The accounts that made flows src -> dst that were open in [start, end] (D28): each with
        how many flows, the first and last of them, and the events that tell it, earliest first."""
        lo, hi = epochs((start, end))
        found = {}
        for flow_start, sport, dport, proto, account, event in self.store.logons_open(src, dst, lo, hi):
            a = found.setdefault(account, {"account": account, "flows": set(), "events": set()})
            a["flows"].add((flow_start, sport, dport, proto))
            a["events"].add(event)
        return sorted(({"account": a["account"], "flows": len(a["flows"]),
                        "first_seen": iso(min(f[0] for f in a["flows"])),
                        "last_seen": iso(max(f[0] for f in a["flows"])), "events": sorted(a["events"])}
                       for a in found.values()), key=lambda a: (a["first_seen"], a["account"]))

    def protocols(self, start, end, scope=None):
        """(start, end, {protocol: flows}) of the flows open in the time range (the whole
        case without one) and pass the filters."""
        return start, end, self.store.protocols(*epochs((start, end)), self._where(scope))

    @_once
    def threat_line(self, a, b, first, last, window, max_hops, exclude, max_hosts,
                    bounds=(None, None), scope=None, marks=None):
        """Hosts and hops time-consistent with the conversation a -> b (see analysis.py), using only
        what was open within the analyst's time range `bounds`. marks: the marked hosts
        (compromised.reached). No hops at all if it is on the map but never got through: nobody
        moved over it."""
        first, last = epochs((first, last))
        window = window.total_seconds()
        g, where = self._view(scope, moving=True)
        n, start, end = between(g, a, b, first, last)
        if not n:
            n, start, end = between(self._view(scope)[0], a, b, first, last)
            if n:
                none = analysis.Reach(True, {})
                return {"nodes": _line_nodes(a, b, start, end, none, none), "edges": [], "truncated": False}
            raise ValidationError(f"no flows from {a} to {b} in that time range")
        up, down = analysis.threat_line(g, a, b, first, last, window, max_hops,
                                        Networks(exclude), max_hosts, epochs(bounds), marks, self.slack)
        found = [(a, b, [(first, last)], "selected")]
        for reach, role in ((up, "up"), (down, "down")):
            found += [(s, d, self._told(iv, bounds), role) for s, d, iv in analysis.tree_edges(reach)]
        labelled = self.store.logon_count() > 0       # accounts on each connection (D28)
        edges = []
        for s, d, iv, role in found:
            e = dict(self._edge(s, d, iv, where), role=role, within=as_told(iv))
            if labelled:
                e["accounts"] = self.store.edge_accounts(s, d, iv, where)
            edges.append(e)
        return {"nodes": _line_nodes(a, b, start, end, up, down), "edges": edges,
                "truncated": up.truncated or down.truncated}

    @_once
    def attack_paths(self, marks, window, max_hops, exclude, bounds=(None, None),
                     max_paths=None, scope=None):
        """Time-respecting paths between each pair of marked hosts (compromised.reached; see
        analysis.attack_paths), using only what was open within the time range `bounds`: up to
        max_paths per pair, shortest first."""
        g, where = self._view(scope, moving=True)
        found = analysis.attack_paths(
            g, marks, window.total_seconds(), max_hops, Networks(exclude), self.slack, epochs(bounds), max_paths)
        flows = {}
        return {"pairs": [{"from": a, "to": b, "paths": self._paths(paths, flows, marks, where), "truncated": cut}
                          for a, b, paths, cut in found]}

    @_once
    def paths_between(self, a, b, ta, tb, window, max_hops, exclude, bounds=(None, None),
                      max_paths=None, scope=None, marks=None):
        """Every time-respecting path from a to b (see analysis.paths_between): it leaves a at `ta` or
        later and reaches b by `tb` (datetimes, or None: any time). marks: the marked hosts
        (compromised.reached), for those on the way, and whether a's callers count (if it is one)."""
        g, where = self._view(scope, moving=True)
        blocked, calls = Networks(exclude), None
        if marks and a in marks and a in g:
            calls = analysis.called(g, marks, a, blocked, self.slack, epochs(bounds))
        marks = {**(marks or {}), a: analysis.Mark(since=since_epoch(ta)), b: analysis.Mark(by=since_epoch(tb))}
        found, truncated = analysis.paths_between(
            g, a, b, marks, window.total_seconds(), max_hops, blocked, self.slack, epochs(bounds), max_paths, calls=calls)
        return {"paths": self._paths(found, {}, marks, where), "truncated": truncated}

    # ---- marks: suspect flows (D16) and exports ------------------------------------------

    @_once
    def suspects(self, edges, hosts, flows, window, max_hops, exclude, bounds=(None, None),
                 scope=None):
        """What the marks keep of the drawn connections `edges` ([(src, dst, lo, hi)], each with
        the span drawn, epoch seconds): one entry per connection, with "status" "kept" (and,
        counting only its marked and suspect flows, "count", "first_seen", "last_seen",
        "ports", "protocols", "marked", "suspect", "within", the intervals to list them by, and
        "called_back", whether it is there only because its source called a marked host the attacker
        was on), "hidden", or "unaffected" (no marked host in its part of the map)."""
        where = self._where(scope, moving=True)
        g, marks, marked = self._drawn(edges, hosts, flows, where, bounds)
        found = analysis.suspects(g, marks, window.total_seconds(), max_hops, Networks(exclude), epochs(bounds), self.slack)
        pairs = {(src, dst) for src, dst, _, _ in edges}
        part = _parts({h for pair in pairs for h in pair}, pairs)
        affected = {part[h] for h in marks}
        return {"edges": [self._kept(src, dst, found, marked.get((src, dst), []), where, bounds)
                          if part[src] in affected else {"source": src, "target": dst, "status": "unaffected"}
                          for src, dst, _, _ in edges]}

    @_once
    def joining(self, edges, hosts, flows, window, max_hops, exclude, bounds=(None, None), scope=None):
        """The drawn connections `edges` (as suspects() takes them) that are on an attack path between
        two of the marked hosts, over drawn connections only (D45)."""
        g, marks, _ = self._drawn(edges, hosts, flows, self._where(scope, moving=True), bounds)
        found = analysis.joining(g, marks, window.total_seconds(), max_hops, Networks(exclude), epochs(bounds), self.slack)
        return {"connections": [{"source": src, "target": dst} for src, dst in sorted(found)]}

    def _drawn(self, edges, hosts, flows, where, bounds):
        """(A graph of the flows on the drawn connections: open within each one's span and the time
        range, and the marked ones on them; {marked host on the map: Mark}; {(src, dst): its marked
        flows' spans})."""
        lo_b, hi_b = epochs(bounds)
        spans = set()
        for src, dst, first, last in edges:
            (lo, hi), = slacked([(first, last)])
            spans.update((src, dst, *span) for span in self.store.spans(src, dst, max(lo, lo_b), min(hi, hi_b), where))
        drawn = {(src, dst) for src, dst, _, _ in edges}
        marked = {pair: [(start, end) for _, start, end in found]
                  for pair, found in self._marked(flows).items() if pair in drawn}
        spans.update((src, dst, start, end) for (src, dst), found in marked.items() for start, end in found)
        on_map = {h for pair in drawn for h in pair}
        return build_graph(spans), {h: t for h, t in reached(hosts, flows).items() if h in on_map}, marked

    def _kept(self, src, dst, suspects, locked, where, bounds):
        """A drawn connection in a part of the map with a marked host: "kept", counting its suspect
        flows (analysis.Suspects) and marked ones (`locked`), or "hidden" if none."""
        lines, back = (kind.get((src, dst), []) for kind in suspects)
        intervals = self._told(analysis.merge(lines + back), bounds) + self._told([(start, start) for start, _ in locked], (None, None))
        intervals = analysis.merge(intervals)
        e = self._edge(src, dst, intervals, where) if intervals else {"count": 0}
        if not e["count"]:
            return {"source": src, "target": dst, "status": "hidden"}
        return dict(e, status="kept", marked=len(locked), suspect=e["count"] - len(locked), called_back=bool(back and not lines),
                    within=as_told(intervals))

    def export(self, edges, hosts, flows, limit, window=None, max_hops=None, exclude=(),
               bounds=(None, None), scope=None):
        """The marked hosts, and every marked or suspect flow on the drawn connections, up to
        `limit` flows."""
        kept = self.suspects(edges, hosts, flows, window, max_hops, exclude, bounds, scope)["edges"]
        keys = {flow_key(m) for m in flows}
        where, rows, truncated = self._where(scope, moving=True), [], False
        for e in kept:
            if e["status"] != "kept":
                continue
            intervals = slacked((epoch_of(a), epoch_of(b)) for a, b in e["within"])
            for f in self.store.edge_flows(e["source"], e["target"], intervals, where, limit - len(rows) + 1):
                if len(rows) == limit:
                    truncated = True
                    break
                row = _flow_row(f, "suspect")
                row["accounts"] = self._flow_accounts(f)
                if (f.src, f.dst, row["start"], f.sport, f.dport, f.proto) in keys:
                    row["status"] = "marked"
                rows.append(row)
        return {"hosts": host_rows(hosts, flows), "flows": rows, "truncated": truncated}

    def _paths(self, found, flows, marks, where=None):
        """[[Hop, ...], ...] -> JSON, each hop with its flow's details (`flows` caches them)."""
        for h in {h for hops in found for h in hops} - flows.keys():
            flows[h] = self.store.flow_at(*((h.dst, h.src) if h.back else (h.src, h.dst)), h.time, where)
        return [{"hops": self._hops(hops, [flows[h] for h in hops], marks)} for hops in found]

    def _hops(self, hops, flows, marks):
        """One path's hops with their flows. "time": the first moment the hop could be made at over
        that flow, given the ones before; later than the flow's start if it was open already."""
        out, t = [], -analysis.INF
        for h, f in zip(hops, flows):
            since = marks[h.src].since if h.src in marks else None
            t = min(h.time, max(t, f.start, -analysis.INF if since is None else since))
            out.append({"source": h.src, "target": h.dst, "time": iso(t), "start": iso(f.start),
                        "called_back": h.back, "sport": f.sport, "dport": f.dport, "proto": f.proto,
                        "packets": f.packets, "bytes": f.bytes, "bytes_sent": f.bytes_sent,
                        "bytes_received": f.bytes_received, "protocols": f.protocols, "accounts": self._flow_accounts(f)})
        return out

    def _flow_accounts(self, f):
        """The accounts that made one flow (D28), sorted."""
        return sorted({a["account"] for a in self._labels(f.src, f.dst, f.start, f.start).get(
            (f.start, f.sport, f.dport, f.proto), [])})


def _overlapping(held, start, end):
    """Those of an address's holdings that overlap [start, end] (datetimes, None: open)."""
    lo, hi = start.timestamp() if start else -analysis.INF, end.timestamp() if end else analysis.INF
    return [h for h in held if h[3] <= hi and (h[4] is None or h[4] >= lo)]


def _holding(h):
    _, mac, name, start, until, found_in = h
    return {"mac": mac, "name": name, "from": iso(start),
            "until": iso(until), "sources": found_in}


def _ip_order(ip):
    addr = ipaddress.ip_address(ip)
    return addr.version, int(addr)


def _parts(hosts, pairs):
    """{host: its part of the map}: hosts joined by connections, either way, share a part."""
    parent = {h: h for h in hosts}

    def root(h):
        while parent[h] != h:
            parent[h] = parent[parent[h]]
            h = parent[h]
        return h

    for a, b in pairs:
        parent[root(a)] = root(b)
    return {h: root(h) for h in hosts}
