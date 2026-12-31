"""Made-up connections, the same every time, to try the map without evidence."""
import hashlib
import random
from collections import Counter
from datetime import timedelta

from .. import filters, protocols
from ..query import by_volume, fmt_time, parse_time, soc_pcap_url
from .common import Networks, tag_of, top_ports, with_ordinary
from .elastic import ElasticBackend
from .spans import epoch_of, utc


class DemoBackend:
    """Deterministic fake data so the UI can be exercised without Security Onion."""

    PORTS = [22, 53, 80, 443, 445, 3389, 5985, 8080]

    def __init__(self, cfg):
        self.cfg = cfg

    def evidence_tag(self):
        return tag_of("demo")

    @staticmethod
    def _rng(key):
        return random.Random(int(hashlib.sha256(key.encode()).hexdigest()[:12], 16))

    def _pair(self, src, dst):
        """A random generator for the host pair, and how many flows the pair has."""
        rng = self._rng(f"{src}>{dst}")
        return rng, rng.choice([1, 2, 3, rng.randint(4, 500)])

    def neighbors(self, ip, direction, start, end, limit, order, exclude, scope=None):
        """Made-up peers, 3 to 12 for each host and direction, the same every time."""
        rng = self._rng(f"{ip}|{direction}")
        span = (end - start).total_seconds()
        seen = {}
        for _ in range(rng.randint(3, 12)):
            peer = f"10.{rng.randint(0, 3)}.{rng.randint(0, 9)}.{rng.randint(2, 30)}"
            if peer != ip and peer not in seen:
                seen[peer] = self._made_up(rng, ip, peer, direction, start, span)
        excluded = Networks(exclude)
        peers = [p for p in seen.values() if p["peer"] not in excluded]
        if scope is not None:     # count only the flows that pass, as the other backends do
            peers = [p for p in (self._scoped(ip, p, direction, scope) for p in peers) if p]
        if order == "bytes":
            peers.sort(key=lambda p: by_volume(p["peer"], p["count"], p["bytes"]))
        else:
            peers.sort(key=lambda p: (-p["count"] if order == "top" else p["count"], p["peer"]))
        used = {p["peer"]: [*p["ports"], *p["protocols"]] for p in peers[:limit]}
        return {"peers": with_ordinary(peers[:limit], used, direction, order), "distinct_peers": len(peers), "truncated": False,
                **({"unknown_bytes": 0} if order == "bytes" else {})}

    def nothing(self, ip, direction, start, end, exclude, scope=None):
        """Why neighbors() found nobody (D48): every made-up address has peers, so the filters or the
        exclude list hide them."""
        def peers(way, exclude, scope):
            return self.neighbors(ip, way, start, end, 0, "top", exclude, scope)["distinct_peers"]
        return {"seen": {"first": fmt_time(start), "last": fmt_time(end)}, "this_way": None, "stopped": 0,
                "hidden": peers(direction, [], None), "other_way": peers("out" if direction == "in" else "in", exclude, scope)}

    def _made_up(self, rng, ip, peer, direction, start, span):
        """A peer as neighbors() reports it, with as many flows as _pair says."""
        _, count = self._pair(*((peer, ip) if direction == "in" else (ip, peer)))
        a = start + timedelta(seconds=rng.uniform(0, span))
        b = a if count == 1 else start + timedelta(seconds=rng.uniform(0, span))
        ports = sorted(rng.sample(self.PORTS, rng.randint(1, 3)))
        rows = self._rows(*((peer, ip) if direction == "in" else (ip, peer)), min(a, b), max(a, b))
        return {"peer": peer, "count": count, "bytes": sum(r["bytes"] for r in rows), "first_seen": fmt_time(min(a, b)), "last_seen": fmt_time(max(a, b)),
                "ports": ports, "protocols": sorted({protocols.name("tcp", 0, p, 0) for p in ports})}

    def _scoped(self, ip, peer, direction, scope):
        """A peer as neighbors() reports it, counting only the flows that pass `scope`."""
        src, dst = (peer["peer"], ip) if direction == "in" else (ip, peer["peer"])
        rows = self._passing(src, dst, parse_time(peer["first_seen"]), parse_time(peer["last_seen"]), scope)
        return dict(peer, **_summary(rows)) if rows else None

    def _passing(self, src, dst, start, end, scope):
        rows = self._rows(src, dst, start, end)
        if scope is None:
            return rows
        return [r for r in rows if scope.passes(dict(r, src=src, dst=dst, start=epoch_of(r["start"])), src, dst)]

    def flows(self, src, dst, start, end, offset, limit, scope=None, within=None):
        rows = self._passing(src, dst, start, end, scope)
        return {"total": len(rows), "flows": rows[offset:offset + limit]}

    def edge(self, src, dst, start, end, scope=None):
        return {"source": src, "target": dst, **_summary(self._passing(src, dst, start, end, scope))}

    def activity(self, edges, origin, width, count, scope=None):
        out = []
        for src, dst, first, last, _ in edges:
            found = Counter()
            for row in self._passing(src, dst, utc(first), utc(last), scope):
                t = epoch_of(row["start"])
                a, b = (min(max(0, int((x - origin) // width)), count - 1) for x in (t, min(t + row["duration"], last)))
                found.update(range(a, b + 1))
            out.append(found)
        return out

    export = ElasticBackend.export      # the same: marks only, no suspect flows

    def protocols(self, start, end, scope=None):
        """(start, end, {protocol: flows}): a made-up count for each port's protocol, of those
        that pass the filters."""
        rng = self._rng(f"protocols|{start}|{end}")
        counts = {}
        for port in self.PORTS:
            name = protocols.name("tcp", 0, port, 0)
            flow = {"protocols": [name], "dport": port, "proto": "tcp"}
            if scope is None or filters.matches(scope.filter.core, flow, scope.flags):
                counts[name] = counts.get(name, 0) + rng.randint(1, 500)
        return start, end, counts

    def _rows(self, src, dst, start, end):
        # As many flows as neighbors() reports for the pair, the first and last at the ends
        # of [start, end] (the connection's first and last seen).
        rng, count = self._pair(src, dst)
        span = (end - start).total_seconds()
        starts = sorted([start, end][:count] +
                        [start + timedelta(seconds=rng.uniform(0, span)) for _ in range(count - 2)])
        rows = [{"start": fmt_time(t), "duration": round(rng.expovariate(0.2), 3),
                 "sport": rng.randint(1024, 65535), "dport": rng.choice(self.PORTS), "proto": "tcp",
                 "packets": rng.randint(2, 400), "bytes": rng.randint(120, 500000)} for t in starts]
        for row in rows:
            row.update(bytes_sent=row["bytes"] // 4, bytes_received=row["bytes"] - row["bytes"] // 4, state=None)
        for i, row in enumerate(rows):   # links as Security Onion's flows have them
            row["protocols"] = [protocols.name("tcp", 0, row["dport"], 0)]
            row["id"] = f"demo{hashlib.sha256(f'{src}>{dst}>{i}'.encode()).hexdigest()[:16]}"
            row["soc_pcap"] = soc_pcap_url(self.cfg, row["id"], row["start"])
        return rows


def _summary(rows):
    """The count, first and last start, ports and protocols of a connection's flow rows."""
    return {"count": len(rows), "first_seen": rows[0]["start"] if rows else None,
            "last_seen": rows[-1]["start"] if rows else None,
            "bytes": sum(r["bytes"] for r in rows) if rows else None,
            "ports": top_ports(Counter(r["dport"] for r in rows)),
            "protocols": sorted({p for r in rows for p in r["protocols"]})}
