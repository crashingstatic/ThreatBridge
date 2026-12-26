"""What a request asks for: its parameters, read and checked."""
import json
from functools import cached_property

from flask import g, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.local import LocalProxy

from .. import filters
from ..backends import Scope
from ..compromised import parse_marks, reached
from ..query import ValidationError, clip, fmt_time, parse_ip, parse_time, parse_window
from . import limits
from .service import service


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


class Asked:
    """The request's own. What is read once (the body, the marks) stays the same while it runs."""

    @cached_property
    def body(self):
        """The request's JSON object, whatever content type it names. One that can't be read is an
        error, never an empty one: that would have wiped what it was to replace."""
        def no_number(name):
            raise ValueError(f"{name} isn't JSON")
        data = request.get_data()
        if request.content_length is None and len(data) >= limits.MAX_BODY:       # sent in chunks, and cut off there
            raise RequestEntityTooLarge
        try:
            body = json.loads(data, parse_constant=no_number)
        except (ValueError, RecursionError):          # nested too deep to read
            raise ValidationError("the request body isn't valid JSON")
        if not isinstance(body, dict):
            raise ValidationError("the request body must be a JSON object")
        return body

    @cached_property
    def fields(self):
        """The request's parameters: its query string, or (POST) its JSON object."""
        return request.args if request.method == "GET" else _Body(self.body)

    def get(self, name, default=None):
        return self.fields.get(name, default)

    def text(self, name):
        """A parameter without the spaces around it; "" when absent."""
        return (self.get(name) or "").strip()

    def ip(self, name):
        return parse_ip(self.get(name))

    def integer(self, name, default):
        value = self.get(name)
        try:
            return int(value) if value not in (None, "") else default
        except ValueError:
            raise ValidationError(f"{name} must be an integer")

    def at_most(self, name, default, most, least=1):
        """A number brought between `least` and `most`: how many of something to answer with."""
        return max(least, min(self.integer(name, default), most))

    def flag(self, name):
        """An optional true or false; false when absent."""
        value = self.get(name) or "false"
        if value not in ("true", "false"):
            raise ValidationError(f"{name} must be true or false")
        return value == "true"

    def time(self, name):
        """An optional time: a datetime, or None when absent or blank."""
        value = self.text(name)
        return parse_time(value) if value else None

    # ---- the analyst's settings ----------------------------------------------------------

    def window(self):
        window = parse_window(self.get("window") or service.cfg.default_window)
        if window > service.max_window:
            raise ValidationError(f"window exceeds maximum of {service.cfg.max_window}")
        return window

    def hops(self):
        hops = self.integer("hops", service.cfg.threat_hops)
        if not 1 <= hops <= limits.MAX_HOPS:
            raise ValidationError(f"hops must be between 1 and {limits.MAX_HOPS}")
        return hops

    def time_range(self):
        """The analyst's time range (range_from, range_to): datetimes, None for an open end.
        Every query is limited to it."""
        lo, hi = self.time("range_from"), self.time("range_to")
        if lo and hi and hi < lo:
            raise ValidationError("range_to is before range_from")
        return lo, hi

    def open_end(self, side):
        """Where a query with no time starts looking: "before" the end of what can be shown, or "after"
        its start. That is the analyst's time range and the evidence's span (files), else now."""
        lo, hi = self.time_range()
        first, last = service.span()
        if side == "before":
            return min((t for t in (hi, last) if t), default=None) or parse_time(None)
        return max((t for t in (lo, first) if t), default=None) or parse_time(None)

    def _filters(self):
        """The filter expressions as sent: "filter" parameters, or a POST's "filters"."""
        return self.body.get("filters") if request.method == "POST" else request.args.getlist("filter")

    def scope(self):
        """The analyst's filters (D17), with the marked flows they never hide: a Scope, or None
        without filters."""
        found = filters.combine(self._filters())
        return Scope(found, self.marks[1], service.flags) if found else None

    @cached_property
    def _marks(self):
        """((hosts, flows), the shared marks' version or None): those a POST sends ("marks", an opened
        map's: D19), else the shared ones, read once: they may change while the request runs."""
        own = request.method == "POST" and "marks" in self.body
        return (parse_marks(self.body["marks"]), None) if own else service.compromised.marks()

    @property
    def marks(self):
        """(hosts marked themselves, marked flows)."""
        return self._marks[0]

    def reached(self):
        """When the attacker was on each marked host (compromised.reached)."""
        return reached(*self.marks)

    def made_with(self):
        """The settings an answer was worked out with, for whoever keeps it (D31)."""
        lo, hi = self.time_range()
        return {"window": self.text("window") or service.cfg.default_window, "hops": self.hops(),
                "range_from": fmt_time(lo), "range_to": fmt_time(hi), "filters": self._filters() or [],
                "excludes": service.excludes.list(), "marks": self._marks[1]}

    # ---- connections ---------------------------------------------------------------------

    def ends(self):
        """The two hosts of a connection, src and dst."""
        return self.ip("src"), self.ip("dst")

    def flow_times(self, what="start of the first flow"):
        """The required `from` and optional `to` (default: `from`) of a connection's flows, within the
        time range: none of it is, when the first is after the second."""
        if not self.get("from"):
            raise ValidationError(f"from ({what}) is required")
        first = parse_time(self.get("from"))
        last = parse_time(self.get("to") or self.get("from"))
        if last < first:
            raise ValidationError("to is before from")
        return clip(first, last, self.time_range())

    def edges(self):
        """The drawn connections a POST sends: [(src, dst, first, last)], epoch seconds."""
        edges = self.body.get("edges")
        if not isinstance(edges, list) or len(edges) > limits.MAX_EDGES:
            raise ValidationError(f"edges is a list of at most {limits.MAX_EDGES} connections")
        return [_edge(e) for e in edges]

    def within(self):
        """The intervals a POST limits a connection's flows to (see within()); None without any."""
        return within(self.body) if request.method == "POST" else None


def _edge(e):
    if not isinstance(e, dict) or not isinstance(e.get("from"), str) or not e["from"].strip():
        raise ValidationError("each connection is {source, target, from, to}")
    first = parse_time(e["from"])
    last = parse_time(e["to"]) if isinstance(e.get("to"), str) and e["to"].strip() else first
    if last < first:
        raise ValidationError("a connection's to is before its from")
    return parse_ip(e.get("source")), parse_ip(e.get("target")), first.timestamp(), last.timestamp()


def within(fields):
    """"within": [[from, to], ...], the intervals a kept connection's flows are in (from
    /api/suspect), as epoch seconds; None if not sent."""
    found = fields.get("within")
    if found is None:
        return None
    if not isinstance(found, list) or len(found) > limits.MAX_WITHIN or not all(
            isinstance(w, list) and len(w) == 2 and all(isinstance(t, str) and t for t in w) for w in found):
        raise ValidationError("within is a list of [from, to] times")
    return [(parse_time(a).timestamp(), parse_time(b).timestamp()) for a, b in found]


def _of_request():
    if "asked" not in g:
        g.asked = Asked()
    return g.asked


# The request being answered.
asked = LocalProxy(_of_request)
