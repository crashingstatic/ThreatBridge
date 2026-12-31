"""Hosts: whom one exchanged connections with, and what is known of them."""
from flask import Blueprint, jsonify

from ..query import (ValidationError, clip, default_time, fmt_time, is_domain, parse_direction, parse_exclude, parse_ip,
                     parse_order, parse_time, parse_time_side, time_range)
from ..backends import Networks
from . import limits
from .asked import asked
from .service import found_so_far, service

routes = Blueprint("hosts", __name__)


@routes.get("/api/resolve")
def resolve():
    ip, ts = asked.ip("ip"), asked.text("ts")
    side = default_time(parse_direction(asked.get("direction", "in")))
    return jsonify(ip=ip, anchor=fmt_time(parse_time(ts) if ts else asked.open_end(side)))


@routes.route("/api/neighbors", methods=["GET", "POST"])
def neighbors():
    ip = asked.ip("ip")
    direction = parse_direction(asked.get("direction", "in"))
    side = parse_time_side(asked.get("time"), direction)
    anchor = asked.time("ts") or asked.open_end(side)
    window, limit = asked.window(), asked.at_most("limit", service.cfg.default_limit, service.cfg.max_limit)
    order = parse_order(asked.get("order"))
    start, end = time_range(anchor, direction, window, side, asked.time("ts_last"))
    if side == "after" and ip in asked.reached():      # a marked host stays compromised (D41)
        end = max(end, service.span()[1] or parse_time(None))
    start, end = clip(start, end, asked.time_range())
    found, why = {"peers": [], "distinct_peers": 0, "truncated": False}, None
    if start <= end:
        found = service.backend.neighbors(ip, direction, start, end, limit, order, service.exclusions(), asked.scope())
        if not found["peers"]:
            why = service.backend.nothing(ip, direction, start, end, service.exclusions(), asked.scope())
    inside = service.inside()
    peers = [dict(p, outside=p["peer"] not in inside) for p in found["peers"]]
    return found_so_far(ip=ip, direction=direction, time=side, order=order, anchor=fmt_time(anchor), start=fmt_time(start),
                        end=fmt_time(end), **{"unknown_bytes": None, **found, "peers": peers}, nothing=why)


@routes.route("/api/contacts", methods=["GET", "POST"])
def contacts():
    """The inside hosts that talked to an address, a network or a domain name (ATK-11)."""
    service.require("contacts")
    target = parse_exclude(asked.get("target"))
    kind, addresses, network = "address", [target], None
    if is_domain(target):
        kind, addresses = "domain", service.resolver.captured(target)
    elif "/" in target:
        kind, addresses, network = "network", None, target
    limit = asked.at_most("limit", service.cfg.default_limit, service.cfg.max_limit)
    start, end = asked.time_range()
    found = service.backend.contacts(addresses, network, start, end, service.internal_nets, service.exclusions(), limit,
                                     limits.MAX_CONTACTS, limits.MAX_CONTACT_CONNECTIONS, asked.scope())
    return jsonify(target=target, kind=kind, start=fmt_time(start), end=fmt_time(end), **found)


@routes.route("/api/flagged", methods=["GET", "POST"])
def flagged():
    """Beacons and long connections in the time range (ATK-12)."""
    service.require("flagged")
    start, end = asked.time_range()
    limit, flags = asked.at_most("limit", 100, limits.MAX_FLAGGED), service.flags
    found = service.backend.flagged(start, end, service.internal_nets, service.exclusions(), limit, asked.scope())
    return jsonify(start=fmt_time(start), end=fmt_time(end), beacon_score=flags["beacon_score"],
                   beacon_min=flags["beacon_min"], long_connection=flags["long"], **found)


@routes.get("/api/machines")
def held_by():
    """Every machine that held an address in the time range (D27)."""
    service.require("machines")
    ip = asked.ip("ip")
    return jsonify(ip=ip, held_by=service.backend.holders(ip, *asked.time_range()))


@routes.post("/api/machines")
def machines():
    """For each host: whether it is an outside address (TB_INTERNAL_NETS), and whether the exclude list covers
    it; its names at its time (D47); the machine behind its address then, and how many held the address in the
    time range (D27)."""
    hosts = asked.body.get("hosts")
    if not isinstance(hosts, list) or len(hosts) > limits.MAX_MACHINES:
        raise ValidationError(f"hosts must be a list of at most {limits.MAX_MACHINES}")
    if not all(isinstance(h, dict) for h in hosts):
        raise ValidationError("each host is an object with ip and time")
    at = [(parse_ip(h.get("ip")), parse_time(h["time"]) if h.get("time") else None) for h in hosts]
    start, end = asked.time_range()
    if hasattr(service.backend, "machines"):
        found = service.backend.machines(at, start, end)
    else:
        found = [{"ip": ip, "time": fmt_time(t), "machine": None, "machines": 0, "names": []} for ip, t in at]
    inside, off = service.inside(), Networks(service.exclusions())
    return jsonify(hosts=[dict(h, outside=h["ip"] not in inside, excluded=h["ip"] in off) for h in found])
