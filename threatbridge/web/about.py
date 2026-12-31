"""The page, and what the service and its evidence are."""
import os

from flask import Blueprint, jsonify, request, send_from_directory

from .. import __version__, filters, protocols
from ..query import DIRECTIONS, ORDERS, fmt_time
from . import limits
from .asked import asked
from .service import found_so_far, service

API_VERSION = 2      # D20: goes up only when something is removed or changes meaning
PACKAGE = os.path.dirname(os.path.dirname(__file__))
STATIC = os.path.join(PACKAGE, "static")
OPENAPI = os.path.join(PACKAGE, "openapi.json")   # D21
MARKS_POLL = 5       # seconds between the map's checks for other analysts' marks (D15)

routes = Blueprint("about", __name__)


@routes.get("/")
def index():
    return send_from_directory(STATIC, "index.html")


@routes.get("/healthz")
def healthz():
    return jsonify(status="ok", backend=service.cfg.backend, api_version=API_VERSION)


@routes.get("/api/config")
def config():
    cfg, backend, flags = service.cfg, service.backend, service.flags
    return jsonify(
        api_version=API_VERSION, version=__version__, limits=limits.told(cfg), filter=filters.vocabulary(),
        default_window=cfg.default_window, max_window=cfg.max_window, default_limit=cfg.default_limit,
        max_limit=cfg.max_limit, max_filters=filters.MAX_FILTERS, directions=DIRECTIONS, orders=ORDERS,
        backend=cfg.backend, rare_scan_cap=cfg.rare_scan_cap, soc_pivots=cfg.backend != "case",
        analysis=hasattr(backend, "threat_line"), threat_hops=cfg.threat_hops,
        suspects=hasattr(backend, "suspects"), marks_poll=MARKS_POLL, protocol_names=protocols.DISPLAY,
        live_dns=cfg.live_dns, pcap_download=service.soc is not None, internal_nets=service.internal_nets,
        contacts=hasattr(backend, "contacts"), flagged=hasattr(backend, "flagged"),
        beacon_score=flags["beacon_score"], beacon_min=flags["beacon_min"], long_connection=flags["long"],
        evidence=backend.evidence_tag(), case=backend.summary() if hasattr(backend, "summary") else None)


@routes.get("/api/openapi.json")
def openapi():
    return send_from_directory(PACKAGE, os.path.basename(OPENAPI), mimetype="application/json")


@routes.get("/api/filter")
def check_filter():
    """Check one filter expression (D17): its canonical text, or 400 saying what's wrong."""
    return jsonify(filter=filters.parse(request.args.get("filter", "")).text)


@routes.route("/api/protocols", methods=["GET", "POST"])
def in_protocols():
    """How many flows carry each protocol in the time range, of those that pass the filters
    (D20); most first."""
    start, end, counts = service.backend.protocols(*asked.time_range(), asked.scope())
    return found_so_far(start=fmt_time(start), end=fmt_time(end), protocols=[
        {"protocol": p, "name": protocols.display_name(p), "flows": n}
        for p, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))])


@routes.get("/api/evidence/estimate")
def evidence_estimate():
    """How long hashing the evidence files would take (D37)."""
    service.require("evidence_estimate")
    return jsonify(service.backend.evidence_estimate())


@routes.get("/api/evidence")
def evidence():
    """The case's evidence files with their SHA-256, for the report (D31)."""
    service.require("evidence")
    return jsonify(service.backend.evidence())
