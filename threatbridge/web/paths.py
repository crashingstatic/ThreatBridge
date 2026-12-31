"""How the attacker may have moved: the threat line, attack paths, and what the marks keep."""
from flask import Blueprint, jsonify

from .. import work
from ..query import ValidationError
from . import limits
from .asked import asked
from .service import service

routes = Blueprint("paths", __name__)


@routes.route("/api/threatline", methods=["GET", "POST"])
def threat_line():
    service.require("threat_line")
    a, b = asked.ip("a"), asked.ip("b")
    first, last = asked.flow_times("start of the conversation")
    if last < first:
        raise ValidationError("the conversation is outside the time range")
    found = service.backend.threat_line(a, b, first, last, asked.window(), asked.hops(), service.exclusions(),
                                        service.cfg.threat_max_hosts, asked.time_range(), scope=asked.scope(),
                                        marks=asked.reached())
    return jsonify(a=a, b=b, **found, made_with=asked.made_with())


@routes.route("/api/paths", methods=["GET", "POST"])
def attack_paths():
    """Every time-respecting path from src to dst (each optionally with the time it was
    compromised), up to cfg.max_paths; or, without them, the first PATHS_PER_PAIR between
    each pair of compromised hosts."""
    service.require("attack_paths")
    how = asked.window(), asked.hops(), service.exclusions(), asked.time_range()
    scope, marks = asked.scope(), asked.reached()
    work.current().patient = asked.flag("go_on")
    if not (asked.get("src") or asked.get("dst")):
        found = service.backend.attack_paths(marks, *how, limits.PATHS_PER_PAIR, scope=scope)
        return jsonify(**found, absent=service.backend.absent(marks), made_with=asked.made_with())
    src, dst = asked.ends()
    if src == dst:
        raise ValidationError("src and dst are the same host")
    found = service.backend.paths_between(src, dst, asked.time("src_time"), asked.time("dst_time"), *how,
                                          service.cfg.max_paths, scope=scope, marks=marks)
    return jsonify(src=src, dst=dst, **found, absent=service.backend.absent([src, dst]), made_with=asked.made_with())


def _drawn():
    """The drawn connections, the marks, and how far a search from them goes."""
    edges, (hosts, flows) = asked.edges(), asked.marks
    return {"edges": edges, "hosts": hosts, "flows": flows, "window": asked.window(), "max_hops": asked.hops(),
            "exclude": service.exclusions(), "bounds": asked.time_range(), "scope": asked.scope()}


@routes.post("/api/suspect")
def suspects():
    """What the marks keep of the drawn connections (D16), connection by connection."""
    service.require("suspects")
    return jsonify(**service.backend.suspects(**_drawn()), made_with=asked.made_with())


@routes.post("/api/joining")
def joining():
    """The drawn connections on an attack path between two marked hosts (D45)."""
    service.require("suspects")
    return jsonify(**service.backend.joining(**_drawn()), made_with=asked.made_with())


@routes.post("/api/export")
def export():
    """The marked hosts, and the marked and suspect flows on the drawn connections."""
    return jsonify(**service.backend.export(**_drawn(), limit=limits.MAX_EXPORT), made_with=asked.made_with())
