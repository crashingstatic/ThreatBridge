"""ThreatBridge web service: temporal connection map for Security Onion IOCs."""
import argparse
import json
import logging
import math
import os
import secrets
import sqlite3
import sys
from datetime import datetime, timezone

from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from . import __version__
from . import compromised as compromised_mod
from . import filters, history, kept, protocols, sessions as sessions_mod, work
from .backends import ES_MAX_RESULTS, MAX_CLOCKS, MAX_UNREAD, BackendError, CaseBackend, Networks, Scope, Stopped, make_backend
from .communityid import community_id
from .compromised import CompromisedStore, parse_marks, reached
from .config import Config
from .domains import DomainResolver
from .excludes import MAX_EXCLUDES, ExcludeStore
from .jsonstore import StoreError
from .local import MIN_TOKEN, LocalAccess, install as install_local
from .model import SourceError
from .progress import ask_to_skip, ask_to_wait
from .query import (DIRECTIONS, LAST, ORDERS, ValidationError, clip, default_time, fmt_time, is_domain, parse_direction,
                    parse_es_id, parse_exclude, parse_ip, parse_network, parse_order, parse_time, parse_time_side,
                    parse_window, soc_host_query, soc_pivot_query, soc_url, time_range)
from .sessions import Conflict, NotFound, SessionStore
from .soc import Busy, Slots, SocClient

log = logging.getLogger("threatbridge")
API_VERSION = 2   # D20: goes up only when something is removed or changes meaning
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
OPENAPI = os.path.join(os.path.dirname(__file__), "openapi.json")   # D21
MAX_HOPS = 20
MAX_FLOW_PAGE = 500
PATHS_PER_PAIR = 10  # attack paths between compromised hosts: a preview per pair
NO_FLOWS = {"count": 0, "first_seen": None, "last_seen": None, "bytes": None, "ports": [], "protocols": []}   # a connection without any
MAX_BODY = 16 * 2**20  # bytes of a request: 10,000 marked hosts and 10,000 flows with a full note each are 12.5
MAX_EDGES = 20_000   # connections a map may send (suspect connections, exports)
MAX_WITHIN = 100_000  # intervals a flow list may be limited to (a kept connection's "within")
MAX_EXPORT = 200_000  # flows in an export
MARKS_POLL = 5       # seconds between the map's checks for other analysts' marks (D15)
MAX_BINS = 500       # stretches of time /api/activity divides the connections' time into, and how long, in seconds
BIN_WIDTHS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400)
MAX_CONTACTS = 1000  # inside hosts listed as having talked to an address (ATK-11)
MAX_CONTACT_CONNECTIONS = 500  # of theirs drawn at once: a /8 is thousands
MAX_FLAGGED = 10_000   # beacons, and pairs with long flows, listed at once (ATK-12)
MAX_MACHINES = 5000  # hosts asked about at once (ING-9)
MAX_PCAPS = 2        # packet downloads at once: each holds a thread for as long as the sensor takes (D58)


class _Body:
    """A POST request's JSON object, read like a query string: values as text."""

    def __init__(self, body):
        self.body = body

    def get(self, name, default=None):
        value = self.body.get(name)
        if value is None:
            return default
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ValidationError(f"{name} must be text or a number")
        return str(value)

    def __getitem__(self, name):
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value


class NotSupported(Exception):
    pass


def create_app(cfg=None, backend=None, excludes=None, compromised=None, resolver=None, soc=None,
               sessions=None, local=None):
    # Authentication is mutual TLS, enforced by gunicorn (see gunicorn.conf.py); in local mode
    # (python -m threatbridge, plain HTTP), `local` (a LocalAccess) checks the Host and the
    # login token instead (D23).
    cfg = cfg or Config.from_env()
    backend = backend or make_backend(cfg)
    if not (excludes and compromised and sessions):
        places = kept.places(cfg, lambda: backend.evidence_tag())
        excludes = excludes or ExcludeStore(places.exclude_file)
        compromised = compromised or CompromisedStore(places.compromised_file)
        sessions = sessions or SessionStore(places.sessions_dir)
    changes = history.History(history.beside(compromised.store.path))
    for store in (excludes, compromised, sessions):
        store.history = changes
    resolver = resolver or DomainResolver(getattr(backend, "dns", None), live=cfg.live_dns,
                                          ttl=cfg.dns_ttl, timeout=cfg.dns_timeout,
                                          answers=getattr(backend, "dns_answers", None))
    if soc is None and cfg.backend == "elastic" and cfg.soc_client_id and cfg.soc_client_secret:
        soc = SocClient(cfg)
    downloads = Slots(os.path.dirname(os.path.abspath(compromised.store.path)), MAX_PCAPS)       # all workers use that folder

    max_window = parse_window(cfg.max_window)
    flags = filters.flag_limits(cfg)       # also checks TB_LONG_CONNECTION
    internal_nets = []
    for net in cfg.internal_nets:
        try:
            internal_nets.append(parse_network(net))
        except ValidationError:
            raise ValidationError(f"TB_INTERNAL_NETS: not an IP network: {net!r}")

    def exclusions():
        """The exclude list as IPs/CIDRs: domain names replaced by their addresses."""
        return resolver.expand(excludes.list())

    def excludes_body(**extra):
        added = excludes.view()
        return jsonify(entries=list(added), added=added, resolved=resolver.describe(list(added)), **extra)

    def found_so_far(**fields):
        """An answer about flows, with what it lacks if Security Onion could search only part of them (D58)."""
        return jsonify(**fields, incomplete=work.current().missing)

    def analyst():
        return history.analyst(request.environ)

    def window_arg(value):
        window = parse_window(value or cfg.default_window)
        if window > max_window:
            raise ValidationError(f"window exceeds maximum of {cfg.max_window}")
        return window

    def json_body():
        """The request's JSON object, whatever content type it names. One that can't be read is an
        error, never an empty one: that would have wiped what it was to replace."""
        if "body" not in g:
            def no_number(name):
                raise ValueError(f"{name} isn't JSON")
            data = request.get_data()
            if request.content_length is None and len(data) >= MAX_BODY:       # sent in chunks, and cut off there
                raise RequestEntityTooLarge
            try:
                g.body = json.loads(data, parse_constant=no_number)
            except (ValueError, RecursionError):          # nested too deep to read
                raise ValidationError("the request body isn't valid JSON")
        if not isinstance(g.body, dict):
            raise ValidationError("the request body must be a JSON object")
        return g.body

    def args():
        """The request's parameters: its query string, or (POST) its JSON object."""
        if "args" not in g:
            g.args = request.args if request.method == "GET" else _Body(json_body())
        return g.args

    def int_arg(name, default):
        value = args().get(name)
        try:
            return int(value) if value not in (None, "") else default
        except ValueError:
            raise ValidationError(f"{name} must be an integer")

    def flag_arg(name):
        """An optional true or false; false when absent."""
        value = args().get(name) or "false"
        if value not in ("true", "false"):
            raise ValidationError(f"{name} must be true or false")
        return value == "true"

    def time_arg(name):
        """An optional time parameter: a datetime, or None when absent or blank."""
        value = (args().get(name) or "").strip()
        return parse_time(value) if value else None

    def marks_arg():
        """(hosts marked themselves, marked flows): those a POST sends ("marks", an opened
        map's: D19), else the shared ones, read once: they may change while the request runs."""
        if "marks" not in g:
            own = request.method == "POST" and "marks" in json_body()
            g.marks, g.marks_version = (parse_marks(json_body()["marks"]), None) if own else compromised.marks()
        return g.marks

    def scope_arg():
        """The analyst's filters (D17), "filter" parameters or a POST's "filters" list, with
        the marked flows they never hide: a Scope, or None without filters."""
        if request.method == "POST":
            found = filters.combine(json_body().get("filters"))
        else:
            found = filters.combine(request.args.getlist("filter"))
        return Scope(found, marks_arg()[1], flags) if found else None

    def within_arg(fields):
        """"within": [[from, to], ...], the intervals a kept connection's flows are in (from
        /api/suspect), as epoch seconds; None if not sent."""
        within = fields.get("within")
        if within is None:
            return None
        if not isinstance(within, list) or len(within) > MAX_WITHIN or not all(
                isinstance(w, list) and len(w) == 2 and all(isinstance(t, str) and t for t in w) for w in within):
            raise ValidationError("within is a list of [from, to] times")
        return [(parse_time(a).timestamp(), parse_time(b).timestamp()) for a, b in within]

    def edges_arg():
        """The drawn connections a POST sends: [(src, dst, first, last)], epoch seconds."""
        edges = json_body().get("edges")
        if not isinstance(edges, list) or len(edges) > MAX_EDGES:
            raise ValidationError(f"edges is a list of at most {MAX_EDGES} connections")
        out = []
        for e in edges:
            if not isinstance(e, dict) or not isinstance(e.get("from"), str) or not e["from"].strip():
                raise ValidationError("each connection is {source, target, from, to}")
            first = parse_time(e["from"])
            last = parse_time(e["to"]) if isinstance(e.get("to"), str) and e["to"].strip() else first
            if last < first:
                raise ValidationError("a connection's to is before its from")
            out.append((parse_ip(e.get("source")), parse_ip(e.get("target")), first.timestamp(),
                        last.timestamp()))
        return out

    def range_arg():
        """The analyst's time range (range_from, range_to): datetimes, None for an open end.
        Every query is limited to it."""
        lo, hi = time_arg("range_from"), time_arg("range_to")
        if lo and hi and hi < lo:
            raise ValidationError("range_to is before range_from")
        return lo, hi

    def open_end(side):
        """Where a query with no time starts looking: "before" the end of what can be shown, or "after"
        its start. That is the analyst's time range and the evidence's span (files), else now."""
        lo, hi = range_arg()
        first, last = getattr(backend, "span", None) or (None, None)
        if side == "before":
            return min((t for t in (hi, last) if t), default=None) or parse_time(None)
        return max((t for t in (lo, first) if t), default=None) or parse_time(None)

    def from_to_args(what):
        """The required `from` and optional `to` (default: `from`) of a connection's flows."""
        if not args().get("from"):
            raise ValidationError(f"from ({what}) is required")
        first = parse_time(args()["from"])
        last = parse_time(args().get("to") or args()["from"])
        if last < first:
            raise ValidationError("to is before from")
        return first, last

    def hops_arg():
        hops = int_arg("hops", cfg.threat_hops)
        if not 1 <= hops <= MAX_HOPS:
            raise ValidationError(f"hops must be between 1 and {MAX_HOPS}")
        return hops

    def made_with():
        """The settings an answer was worked out with, for whoever keeps it (D31)."""
        lo, hi = range_arg()
        texts = json_body().get("filters") if request.method == "POST" else request.args.getlist("filter")
        marks_arg()
        return {"window": (args().get("window") or "").strip() or cfg.default_window, "hops": hops_arg(),
                "range_from": fmt_time(lo) if lo else None, "range_to": fmt_time(hi) if hi else None,
                "filters": texts or [], "excludes": excludes.list(), "marks": g.marks_version}

    def require(method):
        if not hasattr(backend, method):
            raise NotSupported(f"not available with the {cfg.backend} backend; "
                               "load evidence files with --case")

    sys.setswitchinterval(work.TURN)
    app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    if local is not None:
        install_local(app, local)     # first: before any other check

    @app.before_request
    def _csrf():
        # Browsers send the client cert on cross-site requests too. Require a custom
        # header on writes: cross-origin pages cannot set it without a CORS preflight,
        # which this app never approves.
        if request.method not in ("GET", "HEAD", "OPTIONS") and \
                request.headers.get("X-ThreatBridge") != "1":
            return jsonify(error="missing X-ThreatBridge header"), 403
        return None

    @app.before_request
    def _begin():
        # Both servers tell which connection a request came over: its end is how Cancel arrives (D43).
        connection = request.environ.get("gunicorn.socket") or request.environ.get("werkzeug.socket")
        g.doing = work.doing(work.Work(connection))
        g.doing.__enter__()

    @app.teardown_request
    def _end(_):
        if "doing" in g:
            g.pop("doing").__exit__(None, None, None)

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.errorhandler(HTTPException)
    def _http_error(e):
        """Everything else that ends a request, a fault of the server's own (logged) too: as JSON, like the rest."""
        text = f"the request is larger than {MAX_BODY // 2**20} MB" if e.code == 413 else \
            "the server failed; its log says how" if e.code == 500 else e.description
        return jsonify(error=text), e.code

    @app.errorhandler(Conflict)
    def _conflict(e):
        return jsonify(error=str(e), there=e.there), 409

    for error, status in ((ValidationError, 400), (NotFound, 404), (NotSupported, 501), (Busy, 503)):
        app.register_error_handler(error, lambda e, status=status: (jsonify(error=str(e)), status))

    @app.errorhandler(work.Unwanted)
    @app.errorhandler(sqlite3.OperationalError)
    def _unwanted(e):
        if not work.unwanted(e):
            raise e
        log.info("%s %s stopped: nobody waits for the answer", request.method, request.path)
        return "", 499             # as nginx logs it; there is nobody to read it

    @app.errorhandler(work.TooLong)
    def _too_long(e):
        return jsonify(error=str(e), seconds=round(e.seconds)), 409

    @app.errorhandler(compromised_mod.Outdated)
    def _outdated(e):
        return jsonify(error=str(e)), 409

    @app.errorhandler(StoreError)
    def _store_error(e):
        log.error("%s", e)
        return jsonify(error=str(e)), 500

    @app.errorhandler(BackendError)
    def _backend_error(e):
        log.warning("backend error: %s", e)
        return jsonify(error=str(e)), 502

    @app.get("/")
    def index():
        return send_from_directory(STATIC_DIR, "index.html")

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok", backend=cfg.backend, api_version=API_VERSION)

    # Every bound a request is held to, besides max_window, max_limit and max_filters (D20).
    limits = {"hops": MAX_HOPS, "threat_line_hosts": cfg.threat_max_hosts, "paths": cfg.max_paths,
              "paths_per_pair": PATHS_PER_PAIR, "flow_page": MAX_FLOW_PAGE,
              "connection_flows": ES_MAX_RESULTS if cfg.backend == "elastic" else None,
              "filter_length": filters.MAX_LENGTH, "filter_depth": filters.MAX_DEPTH, "edges": MAX_EDGES,
              "within": MAX_WITHIN, "export_flows": MAX_EXPORT, "marks": compromised_mod.MAX_MARKS,
              "note": compromised_mod.MAX_NOTE, "saved_maps": sessions_mod.MAX_SESSIONS,
              "map_bytes": sessions_mod.MAX_BYTES, "map_name": sessions_mod.MAX_NAME, "contacts": MAX_CONTACTS,
              "contact_connections": MAX_CONTACT_CONNECTIONS,
              "excludes": MAX_EXCLUDES, "changes": history.MAX_CHANGES, "body": MAX_BODY, "flagged": MAX_FLAGGED, "machines": MAX_MACHINES, "unread": MAX_UNREAD, "clocks": MAX_CLOCKS,
              "pcaps": MAX_PCAPS}

    @app.get("/api/config")
    def api_config():
        summary = getattr(backend, "summary", None)
        return jsonify(api_version=API_VERSION, version=__version__, limits=limits, filter=filters.vocabulary(),
                       default_window=cfg.default_window, max_window=cfg.max_window,
                       default_limit=cfg.default_limit, max_limit=cfg.max_limit,
                       directions=DIRECTIONS, orders=ORDERS, backend=cfg.backend,
                       rare_scan_cap=cfg.rare_scan_cap,
                       soc_pivots=cfg.backend != "case",
                       analysis=hasattr(backend, "threat_line"), threat_hops=cfg.threat_hops,
                       suspects=hasattr(backend, "suspects"), marks_poll=MARKS_POLL,
                       protocol_names=protocols.DISPLAY, max_filters=filters.MAX_FILTERS,
                       live_dns=cfg.live_dns, pcap_download=soc is not None, internal_nets=internal_nets,
                       contacts=hasattr(backend, "contacts"), flagged=hasattr(backend, "flagged"),
                       beacon_score=flags["beacon_score"], beacon_min=flags["beacon_min"],
                       long_connection=flags["long"], evidence=backend.evidence_tag(),
                       case=summary() if summary else None)

    @app.get("/api/openapi.json")
    def api_openapi():
        return send_from_directory(os.path.dirname(OPENAPI), os.path.basename(OPENAPI), mimetype="application/json")

    @app.route("/api/protocols", methods=["GET", "POST"])
    def api_protocols():
        """How many flows carry each protocol in the time range, of those that pass the filters
        (D20); most first."""
        start, end, counts = backend.protocols(*range_arg(), scope_arg())
        return found_so_far(start=start and fmt_time(start), end=end and fmt_time(end), protocols=[
            {"protocol": p, "name": protocols.display_name(p), "flows": n}
            for p, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))])

    @app.get("/api/resolve")
    def api_resolve():
        ip = parse_ip(request.args.get("ip"))
        ts = (request.args.get("ts") or "").strip()
        side = default_time(parse_direction(request.args.get("direction", "in")))
        return jsonify(ip=ip, anchor=fmt_time(parse_time(ts) if ts else open_end(side)))

    @app.route("/api/neighbors", methods=["GET", "POST"])
    def api_neighbors():
        a = args()
        ip = parse_ip(a.get("ip"))
        direction = parse_direction(a.get("direction", "in"))
        side = parse_time_side(a.get("time"), direction)
        ts = (a.get("ts") or "").strip()
        anchor = parse_time(ts) if ts else open_end(side)
        window = window_arg(a.get("window"))
        limit = max(1, min(int_arg("limit", cfg.default_limit), cfg.max_limit))
        order = parse_order(a.get("order"))

        last = (a.get("ts_last") or "").strip()
        start, end = time_range(anchor, direction, window, side, parse_time(last) if last else None)
        if side == "after" and ip in reached(*marks_arg()):      # a marked host stays compromised (D41)
            end = max(end, (getattr(backend, "span", None) or (None, None))[1] or parse_time(None))
        start, end = clip(start, end, range_arg())
        res = (backend.neighbors(ip, direction, start, end, limit, order, exclusions(), scope_arg())
               if start <= end else {"peers": [], "distinct_peers": 0, "truncated": False})
        why = (backend.nothing(ip, direction, start, end, exclusions(), scope_arg())
               if start <= end and not res["peers"] else None)
        inside = Networks(internal_nets)
        peers = [dict(p, outside=p["peer"] not in inside) for p in res["peers"]]
        return found_so_far(ip=ip, direction=direction, time=side, order=order, anchor=fmt_time(anchor),
                       start=fmt_time(start), end=fmt_time(end), **{"unknown_bytes": None, **res, "peers": peers}, nothing=why)

    @app.route("/api/contacts", methods=["GET", "POST"])
    def api_contacts():
        """The inside hosts that talked to an address, a network or a domain name (ATK-11)."""
        require("contacts")
        a = args()
        target = parse_exclude(a.get("target"))
        if is_domain(target):
            kind, addresses, network = "domain", resolver.captured(target), None
        elif "/" in target:
            kind, addresses, network = "network", None, target
        else:
            kind, addresses, network = "address", [target], None
        limit = max(1, min(int_arg("limit", cfg.default_limit), cfg.max_limit))
        start, end = range_arg()
        res = backend.contacts(addresses, network, start, end, internal_nets, exclusions(), limit, MAX_CONTACTS,
                               MAX_CONTACT_CONNECTIONS, scope_arg())
        return jsonify(target=target, kind=kind, start=fmt_time(start) if start else None,
                       end=fmt_time(end) if end else None, **res)

    @app.route("/api/accounts", methods=["GET", "POST"])
    def api_accounts():
        """The accounts that made a connection's flows, from Windows Security events (D28)."""
        require("accounts")
        a = args()
        src, dst = parse_ip(a.get("src")), parse_ip(a.get("dst"))
        start, end = clip(*from_to_args("start of the first flow"), range_arg())
        found = backend.accounts(src, dst, start, end) if start <= end else []
        return jsonify(src=src, dst=dst, start=fmt_time(start), end=fmt_time(end), accounts=found)

    @app.get("/api/evidence/estimate")
    def api_evidence_estimate():
        """How long hashing the evidence files would take (D37)."""
        require("evidence_estimate")
        return jsonify(backend.evidence_estimate())

    @app.get("/api/evidence")
    def api_evidence():
        """The case's evidence files with their SHA-256, for the report (D31)."""
        require("evidence")
        return jsonify(backend.evidence())

    @app.get("/api/machines")
    def api_machines_of():
        """Every machine that held an address in the time range (D27)."""
        require("machines")
        ip = parse_ip(args().get("ip"))
        start, end = range_arg()
        return jsonify(ip=ip, held_by=backend.holders(ip, start, end))

    @app.post("/api/machines")
    def api_machines():
        """For each host: whether it is an outside address (TB_INTERNAL_NETS), and whether the exclude list covers
        it; its names at its time (D47); the machine behind its address then, and how many held the address in the
        time range (D27)."""
        body = json_body()
        hosts = body.get("hosts")
        if not isinstance(hosts, list) or len(hosts) > MAX_MACHINES:
            raise ValidationError(f"hosts must be a list of at most {MAX_MACHINES}")
        asked = []
        for h in hosts:
            if not isinstance(h, dict):
                raise ValidationError("each host is an object with ip and time")
            t = h.get("time")
            asked.append((parse_ip(h.get("ip")), parse_time(t) if t else None))
        start, end = range_arg()
        found = (backend.machines(asked, start, end) if hasattr(backend, "machines") else
                 [{"ip": ip, "time": fmt_time(t) if t else None, "machine": None, "machines": 0, "names": []} for ip, t in asked])
        inside, off = Networks(internal_nets), Networks(exclusions())
        return jsonify(hosts=[dict(h, outside=h["ip"] not in inside, excluded=h["ip"] in off) for h in found])

    @app.route("/api/flagged", methods=["GET", "POST"])
    def api_flagged():
        """Beacons and long connections in the time range (ATK-12)."""
        require("flagged")
        start, end = range_arg()
        limit = max(1, min(int_arg("limit", 100), MAX_FLAGGED))
        res = backend.flagged(start, end, internal_nets, exclusions(), limit, scope_arg())
        return jsonify(start=fmt_time(start) if start else None, end=fmt_time(end) if end else None,
                       beacon_score=flags["beacon_score"], beacon_min=flags["beacon_min"],
                       long_connection=flags["long"], **res)

    @app.route("/api/flows", methods=["GET", "POST"])
    def api_flows():
        """One page of the flows src -> dst that started within [from, to], oldest first."""
        a = args()
        src, dst = parse_ip(a.get("src")), parse_ip(a.get("dst"))
        start, end = clip(*from_to_args("start of the first flow"), range_arg())
        offset = max(0, int_arg("offset", 0))
        limit = max(1, min(int_arg("limit", 50), MAX_FLOW_PAGE))
        res = (backend.flows(src, dst, start, end, offset, limit, scope_arg(), within_arg(json_body() if request.method == "POST" else {}))
               if start <= end else {"total": 0, "flows": []})
        for f in res["flows"]:     # Security Onion's flows may carry the one Zeek recorded
            f.setdefault("community_id", community_id(src, dst, f.get("proto"), f.get("sport"), f.get("dport")))
        return found_so_far(src=src, dst=dst, start=fmt_time(start), end=fmt_time(end), offset=offset, **res)

    @app.route("/api/edge", methods=["GET", "POST"])
    def api_edge():
        """One connection: the count, times, ports and protocols of the flows src -> dst that
        started within [from, to]."""
        a = args()
        src, dst = parse_ip(a.get("src")), parse_ip(a.get("dst"))
        start, end = clip(*from_to_args("start of the first flow"), range_arg())
        if start > end:
            return found_so_far(source=src, target=dst, **NO_FLOWS)
        return found_so_far(**backend.edge(src, dst, start, end, scope_arg()))

    @app.post("/api/edges")
    def api_edges():
        """The same of several connections, each over its own time."""
        found = []
        for src, dst, first, last in edges_arg():
            lo, hi = (datetime.fromtimestamp(t, timezone.utc) for t in (first, last))
            start, end = clip(lo, hi, range_arg())
            one = backend.edge(src, dst, start, end, scope_arg()) if start <= end else NO_FLOWS
            found.append({**one, "source": src, "target": dst, "from": fmt_time(lo), "to": fmt_time(hi)})
        return found_so_far(edges=found)

    @app.post("/api/activity")
    def api_activity():
        """When each drawn connection was active: how many of its flows were open in each stretch of time (D47)."""
        edges, most = edges_arg(), max(2, min(int_arg("bins", 120), MAX_BINS))
        if not edges:
            return found_so_far(start=None, end=None, seconds=None, connections=[])
        withins = [within_arg(e) for e in json_body()["edges"]]
        if sum(len(w or ()) for w in withins) > MAX_WITHIN:
            raise ValidationError(f"within is at most {MAX_WITHIN} times in all")
        edges = [(*e, w) for e, w in zip(edges, withins)]
        lo, hi = min(e[2] for e in edges), max(e[3] for e in edges)
        width = next((w for w in BIN_WIDTHS if hi // w - lo // w < most), None)
        if width is None:                         # whole days, as many as it takes
            width = 86400 * math.ceil((hi - lo) / 86400 / (most - 1))
        origin = lo // width * width
        count = int((hi - origin) // width) + 1
        found = backend.activity(edges, origin, width, count, scope_arg())
        return found_so_far(start=fmt_time(datetime.fromtimestamp(origin, timezone.utc)),
                            end=fmt_time(datetime.fromtimestamp(min(origin + count * width, int(LAST.timestamp())), timezone.utc)), seconds=width,
                            connections=[{"source": e[0], "target": e[1], "active": [[i, n] for i, n in sorted(active.items())]}
                                         for e, active in zip(edges, found)])

    @app.get("/api/filter")
    def api_filter():
        """Check one filter expression (D17): its canonical text, or 400 saying what's wrong."""
        return jsonify(filter=filters.parse(request.args.get("filter", "")).text)

    @app.get("/api/excludes")
    def api_excludes():
        return excludes_body()

    @app.post("/api/excludes")
    def api_excludes_add():
        body = json_body()
        entry = parse_exclude(body.get("entry"))
        excludes.add(entry, by=analyst())
        return excludes_body(entry=entry)

    @app.delete("/api/excludes")
    def api_excludes_remove():
        excludes.remove(json_body().get("entry"), by=analyst())
        return excludes_body()

    @app.get("/api/compromised")
    def api_compromised():
        return jsonify(**compromised.list())

    @app.post("/api/compromised")
    def api_compromised_mark():
        body = json_body()
        return jsonify(**compromised.mark(body.get("ip"), body.get("time"), body.get("note"), body.get("since"), by=analyst()))

    @app.delete("/api/compromised")
    def api_compromised_unmark():
        return jsonify(**compromised.unmark(json_body().get("ip"), by=analyst()))

    @app.put("/api/compromised")
    def api_compromised_replace():
        body = json_body()
        return jsonify(**compromised.replace(body, body.get("version"), by=analyst()))

    @app.post("/api/compromised/flows")
    def api_compromised_mark_flow():
        return jsonify(**compromised.mark_flow(json_body(), by=analyst()))

    @app.delete("/api/compromised/flows")
    def api_compromised_unmark_flow():
        return jsonify(**compromised.unmark_flow(json_body(), by=analyst()))

    @app.get("/api/sessions")
    def api_sessions():
        """The saved maps, or with ?name= the one saved under that name."""
        if "name" in request.args:
            return jsonify(**sessions.get(request.args["name"]))
        return jsonify(sessions=sessions.list())

    @app.post("/api/sessions")
    def api_sessions_save():
        body = json_body()
        saved = sessions.save(body.get("name"), body.get("map"), replaces=body.get("replaces"), by=analyst())
        return jsonify(**saved, sessions=sessions.list())

    @app.delete("/api/sessions")
    def api_sessions_delete():
        body = json_body()
        sessions.delete(body.get("name"), saved=body.get("saved"), by=analyst())
        return jsonify(sessions=sessions.list())

    @app.get("/api/changes")
    def api_changes():
        """What analysts changed of what they share, the latest first, and who did (D56)."""
        latest, total = changes.last(history.MAX_CHANGES)
        return jsonify(changes=latest, total=total)

    @app.route("/api/threatline", methods=["GET", "POST"])
    def api_threatline():
        require("threat_line")
        a, b = parse_ip(args().get("a")), parse_ip(args().get("b"))
        bounds = range_arg()
        first, last = clip(*from_to_args("start of the conversation"), bounds)
        if last < first:
            raise ValidationError("the conversation is outside the time range")
        res = backend.threat_line(a, b, first, last, window_arg(args().get("window")),
                                  hops_arg(), exclusions(), cfg.threat_max_hosts, bounds,
                                  scope=scope_arg(), marks=reached(*marks_arg()))
        return jsonify(a=a, b=b, **res, made_with=made_with())

    @app.route("/api/paths", methods=["GET", "POST"])
    def api_paths():
        """Every time-respecting path from src to dst (each optionally with the time it was
        compromised), up to cfg.max_paths; or, without them, the first PATHS_PER_PAIR between
        each pair of compromised hosts."""
        require("attack_paths")
        a = args()
        window, hops, bounds = window_arg(a.get("window")), hops_arg(), range_arg()
        scope = scope_arg()
        work.current().patient = flag_arg("go_on")
        if not (a.get("src") or a.get("dst")):
            marks = reached(*marks_arg())
            return jsonify(**backend.attack_paths(marks, window, hops, exclusions(), bounds, PATHS_PER_PAIR, scope=scope),
                           absent=backend.absent(marks), made_with=made_with())
        src, dst = parse_ip(a.get("src")), parse_ip(a.get("dst"))
        if src == dst:
            raise ValidationError("src and dst are the same host")
        res = backend.paths_between(src, dst, time_arg("src_time"), time_arg("dst_time"), window, hops,
                                    exclusions(), bounds, cfg.max_paths, scope=scope, marks=reached(*marks_arg()))
        return jsonify(src=src, dst=dst, **res, absent=backend.absent([src, dst]), made_with=made_with())

    @app.post("/api/suspect")
    def api_suspect():
        """What the marks keep of the drawn connections (D16), connection by connection."""
        require("suspects")
        hosts, flows = marks_arg()
        return jsonify(**backend.suspects(edges_arg(), hosts, flows, window_arg(args().get("window")),
                                          hops_arg(), exclusions(), range_arg(), scope=scope_arg()),
                       made_with=made_with())

    @app.post("/api/joining")
    def api_joining():
        """The drawn connections on an attack path between two marked hosts (D45)."""
        require("suspects")
        hosts, flows = marks_arg()
        return jsonify(**backend.joining(edges_arg(), hosts, flows, window_arg(args().get("window")),
                                         hops_arg(), exclusions(), range_arg(), scope=scope_arg()),
                       made_with=made_with())

    @app.post("/api/export")
    def api_export():
        """The marked hosts, and the marked and suspect flows on the drawn connections."""
        hosts, flows = marks_arg()
        return jsonify(**backend.export(edges_arg(), hosts, flows, MAX_EXPORT,
                                        window=window_arg(args().get("window")), max_hops=hops_arg(),
                                        exclude=exclusions(), bounds=range_arg(), scope=scope_arg()),
                       made_with=made_with())

    @app.post("/api/pcap")
    def api_pcap():
        """The PCAP of one Security Onion flow ({"id", "time"} from the flow list), extracted by
        its sensor through SOC's Connect API."""
        if soc is None:
            raise NotSupported("downloading PCAP needs Security Onion and a SOC API client: set "
                               "TB_SOC_CLIENT_ID and TB_SOC_CLIENT_SECRET (Security Onion Pro)")
        body = json_body()
        doc_id = parse_es_id(body.get("id"))
        if not (isinstance(body.get("time"), str) and body["time"].strip()):
            raise ValidationError("time (the flow's start) is required")
        when = fmt_time(parse_time(body["time"]))
        slot = downloads.take()
        try:
            chunks = soc.pcap(doc_id, when)
            changes.add(analyst(), "pcap", f"{doc_id}, a flow of {when}")
        except BaseException:
            slot.close()
            raise
        resp = Response(chunks, mimetype="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": f'attachment; filename="threatbridge-{doc_id}.pcap"'})
        resp.call_on_close(slot.close)
        return resp

    @app.get("/api/pivot")
    def api_pivot():
        a = parse_ip(request.args.get("a"))
        b = request.args.get("b")
        lo, hi = range_arg()
        if b:
            b = parse_ip(b)
            until = min((t for t in (time_arg("until"), hi) if t), default=None)
            q = soc_pivot_query(cfg, a, b, until, lo)
        else:
            q = soc_host_query(cfg, a, lo, hi)
        return jsonify(query=q, url=soc_url(cfg, q))

    return app


def main():
    p = argparse.ArgumentParser(description="ThreatBridge temporal connection map")
    p.add_argument("--host", default=os.environ.get("TB_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("TB_PORT", "5055")))
    p.add_argument("--demo", action="store_true", help="use the fake demo backend")
    p.add_argument("--case", nargs="+", metavar="PATH",
                   help="post-mortem mode: evidence files or directories (pcap, pcapng, nfcapd, Zeek, DHCP and Windows event logs)")
    p.add_argument("--db", metavar="FILE",
                   help="keep the case's flows in this SQLite file and reuse it next time "
                        "while the evidence is unchanged (default: temporary); marks, excludes and "
                        "saved maps are kept beside it, in FILE.work")
    p.add_argument("--yes", action="store_true",
                   help="build the case without asking, even when it will take more than 5 minutes")
    p.add_argument("--skip-unreadable", action="store_true",
                   help="go on without evidence files and folders that can't be read, without asking")
    p.add_argument("--no-login", action="store_true",
                   help="serve without the login token (anyone who can reach the port can read "
                        "and change the shared lists)")
    a = p.parse_args()
    logging.basicConfig(level=logging.INFO)
    cfg = Config.from_env()
    if a.demo:
        cfg.backend = "demo"
    if a.case:
        cfg.backend, cfg.case_paths = "case", a.case
    if a.db:
        cfg.case_db = a.db
    if a.skip_unreadable:
        cfg.skip_unreadable = True
    token = None
    if not a.no_login:
        if cfg.token and len(cfg.token) < MIN_TOKEN:
            p.exit(2, f"error: TB_TOKEN must be at least {MIN_TOKEN} characters\n")
        token = cfg.token or secrets.token_urlsafe(32)
    local = LocalAccess.serving(a.host, a.port, cfg.allowed_hosts, token)
    try:
        backend = CaseBackend(cfg, confirm=None if a.yes else ask_to_wait,
                              go_on=ask_to_skip if sys.stdin.isatty() else None) if cfg.backend == "case" else None
        app = create_app(cfg, backend, local=local)
    except Stopped:
        p.exit(0, "Stopped.\n")
    except (SourceError, ValidationError) as e:
        p.exit(2, f"error: {e}\n")
    if a.host.strip() not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        log.warning("listening on %s over plain HTTP: other machines can reach it. The names they use must "
                    "be in TB_ALLOWED_HOSTS.", a.host)
    if token is None:
        log.warning("login is off (--no-login): anyone who can reach port %d can read and change the "
                    "shared lists", a.port)
    print(f"\nThreatBridge is ready. Open {local.url(a.host, a.port)}\n", file=sys.stderr, flush=True)
    app.run(host=a.host, port=a.port)
