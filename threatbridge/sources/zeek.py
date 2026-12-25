"""Zeek logs as evidence (D36): conn.log -> flows, dns.log -> DNS answers.

Either of Zeek's formats: tab-separated with its header (#separator, #fields, ...), the default,
or JSON lines (LogAscii::use_json), keys dotted ("id.orig_h") or nested ({"id": {"orig_h"}}),
times as epoch seconds or ISO 8601. Plain or gzip-compressed, as Zeek archives its logs
(conn.12:00:00-13:00:00.log.gz). dhcp.log is read by dhcp.py; other Zeek logs (http, ssl,
files, ...) are recognised and left out.

conn.log: each record is a flow, oriented as Zeek oriented it (originator -> responder). It
starts at ts and ends duration later; its packets are orig_pkts + resp_pkts and its bytes
orig_ip_bytes + resp_ip_bytes (the IP layer, as captures count them). Its protocols are the
services Zeek named (the first that isn't an authentication helper, ntlm or gssapi, before the
rest), else that of a well-known port, as for NetFlow. Refused connections are conn_state REJ; ICMP flows have no ports, as from captures.

dns.log: a NOERROR answer maps its query and each name among its answers (the CNAME chain) to
each address among them, at its time, as a capture's DNS answers do.
"""
import logging
import re
from dataclasses import replace

from ..model import Flow
from .. import protocols
from .clocks import NEGLIGIBLE, Starts, ends_of
from .dnsmessage import too_many
from .files import lines, text as as_text
from .unread import Failed, Unread, attempt, size_of
from .values import LAST_TIME, address, count, epoch, from_json, number, port, shown, total

log = logging.getLogger(__name__)

HELPERS = {"ntlm", "gssapi"}          # authentication inside another protocol's connection
REFUSED = {"REJ"}


def _json_path(text):
    """Which log a JSON-lines head is ("conn", "dns", "other"), or None if it isn't Zeek's."""
    first = text.lstrip().split("\n", 1)[0]
    try:
        rec = from_json(first)
    except (ValueError, RecursionError):
        rec = None
    if isinstance(rec, dict):
        keys = set(rec) | {f"id.{k}" for k in (rec.get("id") or {})} if isinstance(rec.get("id"), dict) else set(rec)
        if rec.get("_path") in ("conn", "dns"):
            return rec["_path"]
        if "id.orig_h" not in keys:
            return None
        if "conn_state" in keys or {"orig_pkts", "resp_pkts", "orig_ip_bytes"} & keys:
            return "conn"
        if "query" in keys or "answers" in keys:
            return "dns"
        return "other"
    # A first line longer than the head: tell by the keys it shows.
    if '"id.orig_h"' not in text:
        return None
    if '"conn_state"' in text or '"orig_pkts"' in text:
        return "conn"
    if '"query"' in text:
        return "dns"
    return "other"


def kind(start):
    """"conn", "dns" or "other" (another Zeek log) for a file's first bytes (decompressed),
    else None."""
    text = as_text(start)
    m = re.search(r"^#path\t(\S+)", text, re.M)
    if m and text.startswith("#separator"):
        return m.group(1) if m.group(1) in ("conn", "dns") else "other"
    if text.lstrip().startswith("{"):
        return _json_path(text)
    return None


def _unescape(value):
    """A header value as Zeek escapes it: "\\x09" is a tab."""
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)


UNREADABLE = "line(s) that can't be read"


def records(path, left):
    """The records of a Zeek log (see parsed)."""
    return parsed(lines(path, left), left)


def parsed(log_lines, left):
    """The records in a Zeek log's lines, as dicts, fields that are unset left out; a set or vector
    field (e.g. answers) as a list. What can't be read is counted in `left` ({reason: count})."""
    sep, set_sep, unset, empty, fields, types = "\t", ",", "-", "(empty)", None, {}
    for line in log_lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        if line.startswith("{"):
            try:
                rec = from_json(line)
            except (ValueError, RecursionError):
                left[UNREADABLE] = left.get(UNREADABLE, 0) + 1
                continue
            if isinstance(rec.get("id"), dict):              # nested: {"id": {"orig_h": ...}}
                rec.update({f"id.{k}": v for k, v in rec.pop("id").items()})
            yield rec
            continue
        if line.startswith("#"):
            if line.startswith("#separator "):
                sep = _unescape(line.split(" ", 1)[1]) or sep
                continue
            name, _, value = line[1:].partition(sep)
            if name == "set_separator":
                set_sep = _unescape(value) or set_sep
            elif name == "unset_field":
                unset = value
            elif name == "empty_field":
                empty = value
            elif name == "fields":
                fields = value.split(sep)
            elif name == "types":
                types = dict(zip(fields or [], value.split(sep)))
            continue
        if not fields:
            left[UNREADABLE] = left.get(UNREADABLE, 0) + 1
            continue
        rec = {}
        for name, value in zip(fields, line.split(sep)):
            if value == unset:
                continue
            if types.get(name, "").startswith(("set[", "vector[")):
                rec[name] = [] if value == empty else value.split(set_sep)
            else:
                rec[name] = "" if value == empty else value
        yield rec


def service(named, proto, dport, sport):
    """A flow's protocols from Zeek's service field (module docstring), by commas."""
    names = dict.fromkeys(protocols.split(", ".join(named) if isinstance(named, list) else named))
    return ",".join(sorted(names, key=HELPERS.__contains__)) or protocols.name(proto, 0, dport, sport)


INCOMPLETE = "record(s) without addresses, a time, a protocol or its ports"


def conn_flows(path, starts=None):
    """(flows, how many of them refused, what was left out: {reason: count}) from one conn.log. `starts`
    (clocks.Starts), if given, gets the TCP connections it saw start: those with a SYN in Zeek's
    history, if it is there."""
    out, refused, left = [], 0, {}
    for rec in records(path, left):
        try:
            flow = _flow(rec, path)
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
            flow = None
        if flow is None:
            left[INCOMPLETE] = left.get(INCOMPLETE, 0) + 1
            continue
        refused += bool(flow.state)
        if starts is not None and flow.proto == "tcp" and "S" in str(rec.get("history") or "S").upper():
            starts.add(ends_of(flow), flow.start)
        out.append(flow)
    return out, refused, left


def _flow(rec, path):
    src, dst, ts = address(rec.get("id.orig_h")), address(rec.get("id.resp_h")), epoch(rec.get("ts"))
    proto = str(rec.get("proto") or "").lower()
    if not src or not dst or ts is None or not proto:
        return None
    if proto in ("tcp", "udp"):
        sport, dport = port(rec.get("id.orig_p")), port(rec.get("id.resp_p"))
        if sport is None or dport is None:
            return None
    else:
        sport = dport = 0
    end = ts + max(0.0, number(rec.get("duration")) or 0.0)
    return Flow(src, dst, sport, dport, proto, ts, end if end < LAST_TIME else ts,
                total(rec.get("orig_pkts"), rec.get("resp_pkts")),
                total(rec.get("orig_ip_bytes"), rec.get("resp_ip_bytes")),
                path, service(rec.get("service") or "", proto, dport, sport),
                "refused" if rec.get("conn_state") in REFUSED else "",
                count(rec.get("orig_ip_bytes")), count(rec.get("resp_ip_bytes")))


def once(flows, sensor):
    """The flows of several sensors' logs, a connection that more than one recorded being one flow: as the sensor
    that saw the most packets has it, over the time any did. sensor(flow): whose log it is in.

    Flows are of one connection if they have the same ends, the same way round, and different sensors saw them
    open at the same time. Where a sensor split it, or two came one right after the other, the flows of the
    sensor that saw the most stay as they are."""
    alike, out = {}, []
    for f in flows:
        alike.setdefault((f.proto, f.src, f.sport, f.dst, f.dport), []).append(f)
    for found in alike.values():
        found.sort(key=lambda f: f.start)
        together, until = {}, {}                       # by sensor: its flows, and when the last one ended
        for f in found:
            by = sensor(f)
            if together and not any(end >= f.start - NEGLIGIBLE for other, end in until.items() if other != by):
                out.extend(_best(together))
                together, until = {}, {}
            together.setdefault(by, []).append(f)
            until[by] = max(f.end, until.get(by, f.end))
        out.extend(_best(together))
    return out


def _best(together):
    """Of what several sensors recorded of the same ({sensor: [flow]}, by start), what one of them did (see once)."""
    if len(together) == 1:
        return next(iter(together.values()))
    best = max(together.values(), key=lambda flows: (sum(f.packets for f in flows), sum(f.bytes for f in flows)))
    everything = [f for flows in together.values() for f in flows]
    best[0] = replace(best[0], start=min(f.start for f in everything))
    best[-1] = replace(best[-1], end=max(f.end for f in everything))
    return best


def _name(value):
    return str(value).rstrip(".").lower()


def dns_answers(path, dns, left, shift=None):
    """Add one dns.log's answers to `dns` ({name: {ip: [first, last]}}), their times corrected by `shift`
    (clocks.Shift). What is left out is told in `left` ({reason: count or None}). Returns nothing
    to add elsewhere: ()."""
    for rec in records(path, left):
        rcode = rec.get("rcode_name", rec.get("rcode"))
        answers, query, ts = rec.get("answers"), rec.get("query"), epoch(rec.get("ts"))
        if str(rcode) not in ("NOERROR", "0") or not answers or not query:
            continue
        if isinstance(answers, str):
            answers = answers.split(",")
        if ts is None or not isinstance(answers, list):
            left["DNS record(s) without a time or answers"] = left.get("DNS record(s) without a time or answers", 0) + 1
            continue
        ts = shift.corrected(ts) if shift else ts
        ips = {a for a in map(address, answers) if a}
        names = {_name(query)} | {_name(a) for a in answers if not address(a) and a}
        names.discard("")
        if too_many(names, ips):
            reason = "DNS answer(s) with too many names and addresses"
            left[reason] = left.get(reason, 0) + 1
            continue
        for name in names:
            known = dns.setdefault(name, {})
            for ip in ips:
                if ip in known:
                    known[ip][0], known[ip][1] = min(known[ip][0], ts), max(known[ip][1], ts)
                else:
                    known[ip] = [ts, ts]
    return ()


def _read_conn(path):
    starts = Starts()
    return attempt(conn_flows, path, starts), starts


def read_conn(paths, workers, stage, in_order, unread=None, seen=None):
    """Flows from conn.log files, up to `workers` read at once (in_order from workers.py). `unread`
    gets what isn't read (unread.py); `seen`, if a dict, {path: clocks.Starts}."""
    unread = Unread(strict=True) if unread is None else unread
    flows, refused = [], 0
    files = sorted(paths)
    for i, (path, (result, starts)) in enumerate(in_order(_read_conn, files, workers), 1):
        if isinstance(result, Failed):
            unread.failed(path, result)
        else:
            found, n, left = result
            flows.extend(found)
            refused += n
            log.info("%s: %d connections", shown(path), len(found))
            unread.parts(path, left)
            if seen is not None:
                seen[path] = starts
        stage(size_of(path), f"Zeek log {i} of {len(files)}, {len(flows):,} connections")
    if refused:
        log.info("%d refused connection(s) kept off the map", refused)
    return flows
