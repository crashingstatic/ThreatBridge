"""Shared, file-backed marks (D15): hosts the analysts marked as compromised, and single flows.

The file holds {"hosts": [...], "flows": [...]}: the hosts marked themselves, each
{"ip", "time", "since", "note"}, and the flows marked, each {"src", "dst", "start", "sport",
"dport", "proto", "note"}; both with "by" and "at", who made the mark and when (D56). `time` is
when the attacker was in by, `since` when they were active on the host from (ISO-8601 UTC, or None if
unknown). A flow marks its two hosts too: marked_hosts() works out every marked host, with its mark
count and its times.
"""
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone

from .analysis import Mark
from .history import now, signed
from .jsonstore import JsonStore
from .query import ValidationError, fmt_time, parse_ip, parse_time

log = logging.getLogger(__name__)


class Outdated(Exception):
    """The marks have changed since the version a request was made with."""


MAX_NOTE = 500
MAX_MARKS = 10_000    # per list
LAST_MARK = datetime(2101, 1, 1, tzinfo=timezone.utc) - timedelta(milliseconds=1)


def _time(value):
    """ISO-8601 UTC, or None for unknown (blank). Numbers are epoch seconds or milliseconds."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValidationError(f"invalid time: {value!r}")
    time = parse_time(value)
    if time > LAST_MARK:
        raise ValidationError(f"a mark's times are from 1970 to 2100, not {value!r}")
    return fmt_time(time)


def _note(note):
    if note is not None and not isinstance(note, str):
        raise ValidationError("note must be text")
    note = (note or "").strip()
    if len(note) > MAX_NOTE:
        raise ValidationError(f"note longer than {MAX_NOTE} characters")
    return note


def _port(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise ValidationError(f"{name} must be a port number (0-65535)")
    return value


def parse_flow(body):
    """A marked flow from {"src", "dst", "start", "sport", "dport", "proto"[, "note"]}, in
    canonical form: the start to the millisecond, as flow lists show it."""
    if not isinstance(body, dict):
        raise ValidationError("a flow is an object with src, dst, start, sport, dport and proto")
    start = _time(body.get("start"))
    if start is None:
        raise ValidationError("start (the flow's start time) is required")
    proto = body.get("proto")
    if not isinstance(proto, str) or not proto.strip() or len(proto) > 16:
        raise ValidationError("proto must be tcp, udp, icmp or an IP protocol number")
    return {"src": parse_ip(body.get("src")), "dst": parse_ip(body.get("dst")),
            "start": start, "sport": _port(body.get("sport"), "sport"),
            "dport": _port(body.get("dport"), "dport"), "proto": proto.strip().lower(),
            "note": _note(body.get("note"))}


def parse_host(body):
    """A host marked itself, from {"ip", "time"[, "since", "note"]}."""
    if not isinstance(body, dict):
        raise ValidationError("a host is an object with ip, time, since and note")
    return {"ip": parse_ip(body.get("ip")), "time": _time(body.get("time")), "since": _time(body.get("since")),
            "note": _note(body.get("note"))}


def flow_key(f):
    """What tells marked flows apart: all but the note."""
    return (f["src"], f["dst"], f["start"], f["sport"], f["dport"], f["proto"])


def parse_marks(body):
    """Marks sent with a request ({"hosts": [...], "flows": [...]}, e.g. an opened map's), in
    canonical form; ValidationError if any is invalid."""
    if not isinstance(body, dict):
        raise ValidationError('marks are an object: {"hosts": [...], "flows": [...]}')
    hosts, flows = body.get("hosts", []), body.get("flows", [])
    if not isinstance(hosts, list) or not isinstance(flows, list):
        raise ValidationError('marks are an object: {"hosts": [...], "flows": [...]}')
    if len(hosts) > MAX_MARKS or len(flows) > MAX_MARKS:
        raise ValidationError(f"at most {MAX_MARKS} marked hosts and {MAX_MARKS} marked flows")
    return (list({h["ip"]: h for h in map(parse_host, hosts)}.values()),
            list({flow_key(f): f for f in map(parse_flow, flows)}.values()))


def marked_hosts(hosts, flows):
    """Every marked host: {"ip", "time", "since", "note", "direct", "count"}, by time then IP.
    `count` is its own mark (`direct`) plus the marked flows it is an end of. `time`, when the
    attacker was in by: the earliest known of its own mark's time and those flows' starts (None if
    none is known). `since`, when they were active on it from: what its own mark says, or the
    start of an earlier marked flow (None if its own mark doesn't say)."""
    out = {h["ip"]: {"ip": h["ip"], "time": h["time"], "since": h.get("since"), "note": h["note"], "direct": True,
                     "count": 1} for h in hosts}
    for f in flows:
        for ip in dict.fromkeys((f["src"], f["dst"])):
            row = out.setdefault(ip, {"ip": ip, "time": None, "since": None, "note": "", "direct": False, "count": 0})
            row["count"] += 1
            if row["time"] is None or f["start"] < row["time"]:
                row["time"] = f["start"]
            if row["since"] is not None and f["start"] < row["since"]:
                row["since"] = f["start"]
    return sorted(out.values(), key=lambda h: (h["time"] or "", h["ip"]))


def reached(hosts, flows):
    """{ip: analysis.Mark} of every marked host, for the searches. They keep each mark's time: one
    more mark, if it is right, must never hide how the attacker got there. So a host may be
    reached up to the latest of them, and at any time if its own mark's time is unknown."""
    epoch = lambda t: parse_time(t).timestamp() if t else None   # noqa: E731
    by = {h["ip"]: [epoch(h["time"])] for h in hosts}
    for f in flows:
        for ip in (f["src"], f["dst"]):
            by.setdefault(ip, []).append(epoch(f["start"]))
    return {h["ip"]: Mark(None if None in by[h["ip"]] else max(by[h["ip"]]), epoch(h["since"]))
            for h in marked_hosts(hosts, flows)}


def told(entry):
    """What a mark says, apart from who made it."""
    return {k: v for k, v in entry.items() if k not in ("by", "at")}


def _what(entry):
    """A mark as the log of changes names it."""
    if "ip" not in entry:
        return f"the flow {entry['src']} → {entry['dst']} at {entry['start']}"
    times = [f"{word} {t}" for word, t in (("in by", entry["time"]), ("active from", entry["since"])) if t]
    return entry["ip"] + "".join(f", {t}" for t in times)


def _version(hosts, flows):
    marks = [sorted(map(told, hosts), key=lambda h: h["ip"]), sorted(map(told, flows), key=flow_key)]
    return hashlib.sha256(json.dumps(marks, sort_keys=True).encode()).hexdigest()[:16]


class CompromisedStore:
    def __init__(self, path):
        self.store = JsonStore(path, "hosts", "flows")
        self.history = None             # where changes are logged (history.History), if anywhere

    def _log(self, *change):
        if self.history:
            self.history.add(*change)

    def _valid(self, items, parse):
        """Entries in canonical form. Invalid ones (a hand edit) are skipped with a warning:
        one bad line must not break every attack-path query."""
        out = []
        for item in items:
            try:
                out.append({**parse(item), **signed(item)})
            except (ValidationError, AttributeError):
                log.warning("%s: ignoring invalid entry %r", self.store.path, item)
        return out

    def _view(self, lists):
        hosts = sorted(self._valid(lists["hosts"], parse_host), key=lambda h: (h["time"] or "", h["ip"]))
        flows = sorted(self._valid(lists["flows"], parse_flow), key=lambda f: (f["start"], flow_key(f)))
        return {"hosts": marked_hosts(hosts, flows), "marked": hosts, "flows": flows, "version": _version(hosts, flows)}

    def list(self):
        """{"hosts": every marked host (marked_hosts), "marked": the hosts marked themselves,
        "flows": the marked flows, "version": a tag that changes when any of them does}."""
        return self._view(self.store.read_all())

    def _put(self, kind, entry, same, keep, by):
        """Add `entry` to the list `kind` ("hosts" or "flows"), in place of the one it is the
        `same` as. The fields in `keep` stay as they were in the one it replaces: a note another
        analyst wrote meanwhile isn't lost (D37). A mark that says nothing new stays its maker's."""
        was, new = [], []
        with self.store.locked_all([lambda: self._log(by, "mark", _what(new[0]), was)]) as lists:
            replaced = self._valid([e for e in lists[kind] if same(e)], parse_host if kind == "hosts" else parse_flow)
            kept = [e for e in lists[kind] if not same(e)]
            if len(kept) >= MAX_MARKS:
                raise ValidationError(f"at most {MAX_MARKS} marked {kind}")
            if replaced:
                entry = dict(entry, **{k: replaced[-1][k] for k in keep})
                if told(replaced[-1]) == entry:
                    return self._view(lists)
            new.append(entry)
            was += replaced
            lists[kind][:] = kept + [dict(entry, by=by, at=now())]
            return self._view(lists)

    def mark(self, ip, time=None, note=None, since=None, by=None):
        """Mark a host compromised by `time`, with the attacker active on it from `since`. A host
        marked already keeps its note if none (None) is given, and its `since` the same way."""
        entry = parse_host({"ip": ip, "time": time, "note": note, "since": since})
        return self._put("hosts", entry, lambda h: self._is(h, entry["ip"]),
                         [k for k, v in (("note", note), ("since", since)) if v is None], by)

    def unmark(self, ip, by=None):
        """Remove the host's own mark and every marked flow it is an end of (D15)."""
        ip, was = parse_ip(ip), []

        def tell():
            flows = sum("src" in m for m in was)
            self._log(by, "unmark", ip + (f", with {flows} marked flow(s)" if flows else ""), was)
        with self.store.locked_all([tell]) as lists:
            was += [h for h in lists["hosts"] if self._is(h, ip)] + [f for f in lists["flows"] if self._touches(f, ip)]
            lists["hosts"][:] = [h for h in lists["hosts"] if not self._is(h, ip)]
            lists["flows"][:] = [f for f in lists["flows"] if not self._touches(f, ip)]
            return self._view(lists)

    def mark_flow(self, body, by=None):
        """Mark a flow; with no note in `body`, a flow marked already keeps its note."""
        entry = parse_flow(body)
        return self._put("flows", entry, lambda f: self._key(f) == flow_key(entry),
                         ["note"] if body.get("note") is None else [], by)

    def unmark_flow(self, body, by=None):
        flow, was = parse_flow(body), []
        key = flow_key(flow)
        with self.store.locked_all([lambda: self._log(by, "unmark", _what(flow), was)]) as lists:
            was += [f for f in lists["flows"] if self._key(f) == key]
            lists["flows"][:] = [f for f in lists["flows"] if self._key(f) != key]
            return self._view(lists)

    def replace(self, body, version, by=None):
        """Replace every mark with `body` ({"hosts", "flows"}, both there, as parse_marks reads it).
        `version` is that of the marks it is to replace: Outdated if they are others by now. A mark that is
        there already as it is stays its maker's."""
        if not {"hosts", "flows"} <= set(body):
            raise ValidationError("replacing the marks needs both lists: hosts and flows")
        if not isinstance(version, str):
            raise ValidationError("replacing the marks needs the version of those it replaces")
        hosts, flows = parse_marks(body)
        was = []
        with self.store.locked_all([lambda: self._log(by, "share", f"with {len(hosts)} host(s) and {len(flows)} flow(s)", was)]) as lists:
            view = self._view(lists)
            if view["version"] != version:
                raise Outdated("the shared marks have changed since that version")
            made, at = {json.dumps(told(m), sort_keys=True): m for m in view["marked"] + view["flows"]}, now()
            if version == _version(hosts, flows):
                return view
            was += lists["hosts"] + lists["flows"]
            for kind, marks in (("hosts", hosts), ("flows", flows)):
                lists[kind][:] = [made.get(json.dumps(m, sort_keys=True)) or dict(m, by=by, at=at) for m in marks]
            return self._view(lists)

    def marks(self):
        """(hosts marked themselves, marked flows), as parse_marks gives them, and their version."""
        view = self.list()
        return (view["marked"], view["flows"]), view["version"]

    @staticmethod
    def _is(entry, ip):
        try:
            return parse_ip(entry.get("ip")) == ip
        except (ValidationError, AttributeError):
            return False

    @staticmethod
    def _key(entry):
        try:
            return flow_key(parse_flow(entry))
        except (ValidationError, AttributeError):
            return None

    @classmethod
    def _touches(cls, entry, ip):
        key = cls._key(entry)
        return key is not None and ip in key[:2]
