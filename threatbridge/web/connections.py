"""Connections: their flows, when they were active, and who made them."""
import math
from datetime import datetime, timezone

from flask import Blueprint, jsonify

from ..communityid import community_id
from ..query import LAST, ValidationError, clip, fmt_time
from . import limits
from .asked import asked, within
from .service import found_so_far, service

NO_FLOWS = {"count": 0, "first_seen": None, "last_seen": None, "bytes": None, "ports": [], "protocols": []}
DAY = 86400
BIN_WIDTHS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, DAY)      # seconds

routes = Blueprint("connections", __name__)


@routes.route("/api/flows", methods=["GET", "POST"])
def flows():
    """One page of the flows src -> dst that started within [from, to], oldest first."""
    src, dst = asked.ends()
    start, end = asked.flow_times()
    offset, limit = max(0, asked.integer("offset", 0)), asked.at_most("limit", 50, limits.MAX_FLOW_PAGE)
    found = {"total": 0, "flows": []}
    if start <= end:
        found = service.backend.flows(src, dst, start, end, offset, limit, asked.scope(), asked.within())
    for f in found["flows"]:     # Security Onion's flows may carry the one Zeek recorded
        f.setdefault("community_id", community_id(src, dst, f.get("proto"), f.get("sport"), f.get("dport")))
    return found_so_far(src=src, dst=dst, start=fmt_time(start), end=fmt_time(end), offset=offset, **found)


@routes.route("/api/edge", methods=["GET", "POST"])
def edge():
    """One connection: the count, times, ports and protocols of the flows src -> dst that
    started within [from, to]."""
    src, dst = asked.ends()
    return found_so_far(**_edge(src, dst, *asked.flow_times()))


@routes.post("/api/edges")
def edges():
    """The same of several connections, each over its own time."""
    found = []
    for src, dst, first, last in asked.edges():
        lo, hi = _utc(first), _utc(last)
        found.append({**_edge(src, dst, *clip(lo, hi, asked.time_range())), "from": fmt_time(lo), "to": fmt_time(hi)})
    return found_so_far(edges=found)


def _edge(src, dst, start, end):
    if start > end:
        return {**NO_FLOWS, "source": src, "target": dst}
    return {**service.backend.edge(src, dst, start, end, asked.scope()), "source": src, "target": dst}


@routes.post("/api/activity")
def activity():
    """When each drawn connection was active: how many of its flows were open in each stretch of time (D47)."""
    drawn, most = asked.edges(), asked.at_most("bins", 120, limits.MAX_BINS, least=2)
    if not drawn:
        return found_so_far(start=None, end=None, seconds=None, connections=[])
    withins = [within(e) for e in asked.body["edges"]]
    if sum(len(w or ()) for w in withins) > limits.MAX_WITHIN:
        raise ValidationError(f"within is at most {limits.MAX_WITHIN} times in all")
    origin, width, count = _bins(min(e[2] for e in drawn), max(e[3] for e in drawn), most)
    found = service.backend.activity([(*e, w) for e, w in zip(drawn, withins)], origin, width, count, asked.scope())
    until = min(origin + count * width, int(LAST.timestamp()))
    return found_so_far(start=fmt_time(_utc(origin)), end=fmt_time(_utc(until)), seconds=width, connections=[
        {"source": e[0], "target": e[1], "active": [[i, n] for i, n in sorted(active.items())]}
        for e, active in zip(drawn, found)])


def _bins(lo, hi, most):
    """(start, seconds each, how many) of the stretches that [lo, hi] is divided into, at most `most`."""
    width = next((w for w in BIN_WIDTHS if hi // w - lo // w < most), None)
    if width is None:                         # whole days, as many as it takes
        width = DAY * math.ceil((hi - lo) / DAY / (most - 1))
    origin = lo // width * width
    return origin, width, int((hi - origin) // width) + 1


@routes.route("/api/accounts", methods=["GET", "POST"])
def accounts():
    """The accounts that made a connection's flows, from Windows Security events (D28)."""
    service.require("accounts")
    src, dst = asked.ends()
    start, end = asked.flow_times()
    found = service.backend.accounts(src, dst, start, end) if start <= end else []
    return jsonify(src=src, dst=dst, start=fmt_time(start), end=fmt_time(end), accounts=found)


def _utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc)
