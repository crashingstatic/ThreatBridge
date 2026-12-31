"""What the backends share: what a query may use, the exclude list as networks, and pieces of their answers."""
import hashlib
import ipaddress
import json

from .. import filters
from ..compromised import flow_key, marked_hosts
from ..query import PORTS_SHOWN, ordinary
from .spans import iso


class BackendError(RuntimeError):
    pass


class NotAll(BackendError):
    """Only part could be searched. `found`: what that part has."""
    def __init__(self, message, found):
        super().__init__(message)
        self.found = found


class Scope:
    """What a query may use when the analyst applied filters (D17): the flows that pass
    `filter` (a filters.Filter), plus the marked flows (compromised.parse_flow), which always
    do."""

    def __init__(self, filter, marked=(), flags=None):
        self.filter = filter
        self.marked = list(marked)
        self.flags = flags          # filters.flag_limits(), for "long" and "beacon"

    def passes(self, flow, src, dst):
        """Whether a flow (as matches() reads it, start in epoch seconds) between src and dst
        passes: it matches the filter, or it is marked."""
        if filters.matches(self.filter.core, flow, self.flags):
            return True
        key = (src, dst, iso(flow["start"]), flow.get("sport"), flow.get("dport"),
               str(flow.get("proto")))
        return any(flow_key(m) == key for m in self.marked)


def host_rows(hosts, flows):
    """The marked hosts for an export: ip, in by, active from, note, how marked, mark count."""
    return [{"ip": h["ip"], "time": h["time"], "since": h["since"], "note": h["note"], "count": h["count"],
             "marked": "both" if h["direct"] and h["count"] > 1 else "direct" if h["direct"] else "flows"}
            for h in marked_hosts(hosts, flows)]


def tag_of(what):
    """A short tag of `what`, for a map to keep of the evidence it was made from (D50)."""
    return hashlib.sha256(json.dumps(what).encode()).hexdigest()[:16]


class Networks:
    """Membership test against a list of IPs/CIDRs (the exclude list, the inside networks),
    cached per host."""

    def __init__(self, exclude):
        self.nets = [ipaddress.ip_network(e) for e in exclude]
        self.cache = {}

    def __contains__(self, ip):
        hit = self.cache.get(ip)
        if hit is None:
            addr = ipaddress.ip_address(ip)
            hit = self.cache[ip] = any(addr in n for n in self.nets)
        return hit


def with_ordinary(peers, used, direction, order, accounts=()):
    """The peers (as neighbors() reports them), each with "ordinary" (D53): of a host's clients with most
    connections, whether it does what the others do (query.ordinary) and none of `accounts`, the peers whose
    connections carry an account; else None. `used`: {peer: its connections' ports and protocols}."""
    if (direction, order) != ("in", "top"):
        return [dict(p, ordinary=None) for p in peers]
    alike = ordinary({p["peer"]: (p["count"], p["bytes"], used[p["peer"]]) for p in peers}) - set(accounts)
    return [dict(p, ordinary=p["peer"] in alike) for p in peers]


def top_ports(counts, n=PORTS_SHOWN):
    """The n most used ports from {port: count}."""
    return [port for port, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]
