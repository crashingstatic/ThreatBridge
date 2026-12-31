"""DHCP leases: which machine (MAC address, host name) held which address when (D27).

Read from, as evidence files found among the others:
- Windows DHCP server audit logs (DhcpSrvLog-*.log): times are the server's local time, read in
  TB_DHCP_TIMEZONE (an IANA zone name, default UTC); the log records no lease length.
- ISC dhcpd leases files (dhcpd.leases): each lease's start, end, MAC address and host name; and
  dhcpd6.leases, for clients whose identifier holds their MAC address.
- Zeek's dhcp.log, tab-separated or JSON lines.
And from the DHCP messages in packet captures (pcap.py passes them in as observations).

Each source gives observations: (address, MAC, host name or None, time, held until or None,
kind), kind "assign" or "release" (whose MAC may be None: unknown). holdings() turns them into who held each address when.
"""
import ipaddress
import re
from bisect import bisect_right
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..model import SourceError
from . import zeek
from .files import head, read_text, text as as_text
from .unread import Unreadable
from .values import address as _address, epoch, number

ASSIGN, RELEASE = "assign", "release"
SNIFF = 4096        # bytes read to tell what a file is

# Windows DHCP audit log event IDs: a lease given or renewed; a lease that ended.
_WIN_ASSIGN = {"10", "11", "20", "21"}
_WIN_END = {"12", "16", "17", "18"}
_WIN_MAC = re.compile("[0-9A-Fa-f]{12,}")
_ISC_TIME = re.compile(r"(?:\d\s+)?(\d{4})/(\d{2})/(\d{2})\s+(\d{2}):(\d{2}):(\d{2})")


def kind(text):
    """"windows", "isc" or "zeek" for the start of a DHCP log, as text, else None."""
    if "Microsoft DHCP Service Activity Log" in text[:600]:
        return "windows"
    if "#path\tdhcp" in text or (text.lstrip().startswith("{") and (
            '"assigned_addr"' in text or re.search(r'"_path"\s*:\s*"dhcp"', text))):
        return "zeek"
    if "dhcpd.leases" in text[:600] or re.search(r'^(lease\s+[0-9a-fA-F.:]+|ia-[ant]{2}\s+".*")\s*\{', text, re.M):
        return "isc"
    return None


def _mac(value):
    """A MAC address as aa:bb:cc:dd:ee:ff, from any of the usual spellings; None if it isn't one."""
    digits = re.sub(r"[^0-9a-fA-F]", "", value or "").lower()
    if len(digits) < 12:
        return None
    digits = digits[:12]               # Windows may append padding for longer hardware addresses
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def _name(value):
    value = str(value or "").strip().strip('"')
    return value or None


def _count(left, reason):
    if left is not None:
        left[reason] = left.get(reason, 0) + 1


UNREADABLE = "line(s) that can't be read"


AMBIGUOUS = "line(s) with too many commas to tell the client's name from its MAC address"


def _windows_time(date, clock):
    """A Windows DHCP log's "05/01/24" and "07:00:00", the server's local time."""
    month, day, year = map(int, date.split("/"))
    return datetime(year + 2000 if year < 100 else year, month, day, *map(int, clock.split(":")))


def _in_order(local, tz, last):
    """When a log line was written: `local` in the zone `tz`. The hour that comes twice as the clocks
    go back is told apart by the line before it, written at `last`: time goes on."""
    t = local.replace(tzinfo=tz).timestamp()
    if last is not None and t < last - 60:
        again = local.replace(tzinfo=tz, fold=1).timestamp()
        if again >= last - 60:
            return again
    return t


def _windows_client(row, columns):
    """The client's (name, MAC address) in a line of a Windows DHCP log, split at its commas, that
    should have `columns`. The client chooses its name: one with commas in it moves what follows,
    so the MAC address is looked for. None if it could be more than one."""
    extra = max(0, len(row) - columns)
    found = [k for k in range(6, min(7 + extra, len(row))) if _WIN_MAC.fullmatch(row[k].strip())]
    if len(found) > 1 or (extra and not found and any(row[columns:])):
        return None
    at = found[0] if found else 6
    return ",".join(row[5:at]).strip() or None, _mac(row[at]) if found else None


def read_windows(text, tz, left=None):
    """Observations from a Windows DHCP server audit log, its times in zone `tz`."""
    lines = text.split("\n")                       # only there: a client's name may hold other line breaks
    start = next((i for i, line in enumerate(lines) if line.startswith("ID,Date,Time")), None)
    if start is None:
        return []
    out, last, columns = [], None, lines[start].count(",") + 1
    for line in lines[start + 1:]:
        row = line.rstrip("\r").split(",")
        what = row[0].strip()
        try:
            t = last = _in_order(_windows_time(row[1], row[2]), tz, last)
            ip = _address(row[4])
        except (IndexError, ValueError, TypeError, OverflowError):
            ip = None
        if what not in _WIN_ASSIGN | _WIN_END:
            continue
        if not ip or len(row) < 7:
            _count(left, UNREADABLE)
            continue
        client = _windows_client(row, columns)
        if client is None:
            _count(left, AMBIGUOUS)
        name, mac = client or (None, None)
        if what in _WIN_END or client is None:     # whose lease it was, or now is, may be unknown
            out.append((ip, mac, name, t, None, RELEASE))
        elif mac:
            out.append((ip, mac, name, t, None, ASSIGN))
        else:
            _count(left, "lease(s) without a MAC address")
    return out


def _isc_time(value):
    """An ISC lease time: "W YYYY/MM/DD HH:MM:SS" (UTC) or "epoch N"; None if it is "never", or no
    time."""
    value = value.strip()
    if value.startswith("epoch"):
        return epoch(value[5:])
    m = _ISC_TIME.match(value)
    try:
        return datetime(*map(int, m.groups()), tzinfo=timezone.utc).timestamp() if m else None
    except (ValueError, OverflowError):
        return None


_ISC_STATEMENT = re.compile(r'^[ \t]*(starts|ends|cltt|hardware ethernet|client-hostname|binding state)[ \t]+'
                            r'("(?:[^"\\\n]|\\.)*"|[^;\n]*)', re.M)


def _isc_text(text):
    """The bytes of a quoted ISC string, as it writes them: \\ooo in octal, or \\ and the character."""
    return re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m[1], 8) & 255]) if len(m[1]) == 3 else m[1],
                  text.encode("latin-1", "replace"), flags=re.S)


def _isc_fields(body):
    """{key: value} of the statements in a lease, the first of each."""
    fields = {}
    for key, value in _ISC_STATEMENT.findall(body):
        if value.startswith('"'):
            value = _isc_text(value[1:-1]).decode("utf-8", "replace")
        fields.setdefault(key, value.strip())
    return fields


def _isc_blocks(text, opening, left, closing=r"^\}"):
    """(what `opening` captures, body) of each block. One that another opens in before it is closed, or that is
    never closed, is cut short. In one pass, however many those are."""
    block = None
    for m in re.finditer(rf"{opening}\s*\{{|{closing}", text, re.M):
        if m[1] is not None:
            if block:
                _count(left, INCOMPLETE)
            block = m
        elif block:
            yield block[1], text[block.end():m.start()]
            block = None
    if block:
        _count(left, INCOMPLETE)


INCOMPLETE = "lease(s) without an address, a start or an end that can be read"
UNKNOWN_CLIENT = "IPv6 lease(s) whose client identifier holds no MAC address"


def read_isc(text, left=None):
    """Observations from an ISC dhcpd leases file, for IPv4 or IPv6: each lease from its start to its
    end. The file grows as leases change, and what it says last of a lease is what counts."""
    blocks, out = {}, []                           # (address, MAC, start) -> (name, end, whether it is over)
    for lease, body in _isc_blocks(text, r"^lease\s+(\S+)", left):
        ip, fields = _address(lease), _isc_fields(body)
        mac, state = _mac(fields.get("hardware ethernet")), fields.get("binding state", "active")
        start, until = _isc_time(fields.get("starts", "")), _isc_time(fields.get("ends", "never"))
        if state == "abandoned":                   # taken out of use at its start
            mac, until = None, start
        over = state != "active"
        if not mac and not over:
            continue
        if not ip or (start is None and not over) or (until is None and fields.get("ends", "never") != "never"):
            _count(left, INCOMPLETE)
            continue
        blocks.pop((ip, mac, start), None)         # what is said last comes last
        blocks[ip, mac, start] = _name(fields.get("client-hostname")), until, over
    for (ip, mac, start), (name, until, over) in blocks.items():
        if mac and start is not None:
            out.append((ip, mac, name, start, until, ASSIGN))
        if over and until is not None:
            out.append((ip, mac, name, until, None, RELEASE))
    for client, body in _isc_blocks(text, r'^ia-[nt]a\s+"((?:[^"\\\n]|\\.)*)"', left):
        mac, start = _duid_mac(client), _isc_time(_isc_fields(body).get("cltt", ""))
        for lease, inner in _isc_blocks(body, r"^[ \t]*iaaddr\s+(\S+)", left, r"\}"):
            ip, fields = _address(lease), _isc_fields(inner)
            until, over = _isc_time(fields.get("ends", "never")), fields.get("binding state", "active") != "active"
            if not ip or (start is None and not over) or (until is None and fields.get("ends", "never") != "never"):
                _count(left, INCOMPLETE)
            elif not mac:
                _count(left, UNKNOWN_CLIENT)
            elif not over:
                out.append((ip, mac, None, start, until, ASSIGN))
            elif until is not None:
                out.append((ip, mac, None, until, None, RELEASE))
    return out


def _duid_mac(text):
    """The MAC address in an IPv6 client's identifier (DUID-LLT or DUID-LL, for Ethernet), which
    follows 4 bytes that number its interface; None if it is of another kind."""
    data = _isc_text(text)[4:]
    skip = {b"\0\1\0\1": 8, b"\0\3\0\1": 4}.get(data[:4])
    return _mac(data[skip:].hex()) if skip and len(data) == skip + 6 else None


def _zeek_record(rec, left=None):
    """Observations from one Zeek dhcp.log record (a dict, unset fields missing or "-")."""
    def get(key):
        value = rec.get(key)
        return None if value in (None, "-", "(empty)", "") else value
    types = get("msg_types") or []
    if isinstance(types, str):
        types = types.split(",")
    t, mac = epoch(get("ts")), _mac(str(get("mac") or ""))
    if t is None or not mac or not isinstance(types, list):
        _count(left, "record(s) without a time or a MAC address")
        return []
    name = _name(get("host_name")) or _name(get("client_fqdn"))
    out = []
    assigned = _address(get("assigned_addr") or "")
    if "ACK" in types and assigned:
        lease = number(get("lease_time"))
        until = t + lease if lease is not None and lease >= 0 else None
        out.append((assigned, mac, name, t, until, ASSIGN))
    released = _address(get("client_addr") or "")
    if "RELEASE" in types and released:
        out.append((released, mac, name, t, None, RELEASE))
    return out


def read_zeek(text, left=None):
    """Observations from Zeek's dhcp.log, tab-separated or JSON lines (zeek.parsed)."""
    left = {} if left is None else left
    return [obs for rec in zeek.parsed(text.split("\n"), left) for obs in _zeek_record(rec, left)]


NAME = "name"     # an observation kind: a client's host name, from its own DHCP messages


def record_message(payload, ts, out, source=""):
    """Add what one DHCP message (a UDP payload) tells to `out`: an acknowledgement assigns its
    address for its lease time, a release ends one, and a client's request names it."""
    import dpkt   # here: dhcp.py otherwise needs no packet library
    try:
        msg = dpkt.dhcp.DHCP(payload)
        opts = dict(msg.opts)
    except (dpkt.Error, ValueError, TypeError, IndexError):
        return
    kind_ = opts.get(dpkt.dhcp.DHCP_OPT_MSGTYPE, b"")[:1]
    mac = _mac(msg.chaddr[:min(msg.hln, 16)].hex()) if msg.hln >= 6 else None
    if not kind_ or not mac:
        return
    kind_ = kind_[0]
    name = opts.get(dpkt.dhcp.DHCP_OPT_HOSTNAME)
    name = _name(name.decode("ascii", "replace")) if name else None
    if kind_ == dpkt.dhcp.DHCPACK and msg.yiaddr:
        lease = opts.get(dpkt.dhcp.DHCP_OPT_LEASE_SEC, b"")
        until = ts + int.from_bytes(lease[:4], "big") if len(lease) >= 4 else None
        out.append((str(ipaddress.IPv4Address(msg.yiaddr)), mac, name, ts, until, ASSIGN, source))
    elif kind_ == dpkt.dhcp.DHCPRELEASE and msg.ciaddr:
        out.append((str(ipaddress.IPv4Address(msg.ciaddr)), mac, name, ts, None, RELEASE, source))
    elif name and kind_ in (dpkt.dhcp.DHCPREQUEST, 1):               # REQUEST, DISCOVER
        out.append((None, mac, name, ts, None, NAME, source))


def named(observations):
    """The assignments and releases of `observations`, those without a host name given the one
    their client last sent before (or, failing that, after) them."""
    names = {}
    for _, mac, name, t, _, what, *_ in observations:
        if what == NAME:
            names.setdefault(mac, []).append((t, name))
    for sent in names.values():
        sent.sort()
    out = []
    for obs in observations:
        ip, mac, name, t, until, what, *rest = obs
        if what == NAME:
            continue
        if name is None and mac in names:
            sent = names[mac]
            name = sent[max(0, bisect_right(sent, t, key=lambda s: s[0]) - 1)][1]
        out.append((ip, mac, name, t, until, what, *rest))
    return out


def timezone_named(name):
    """The zone Windows DHCP logs are read in (TB_DHCP_TIMEZONE)."""
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as e:
        raise SourceError(f"TB_DHCP_TIMEZONE: unknown time zone {name!r} ({e}); on Windows, pip install tzdata")


def in_local_time(path):
    """Whether a DHCP log gives its server's local time, without saying which that is."""
    try:
        return kind(as_text(head(path, SNIFF))) == "windows"
    except OSError:
        return False


def read_file(path, tz, left, shift=None):
    """Observations from one DHCP log file (kind() says which), each with its path. What is left out
    is told in `left` ({reason: count or None}). `shift` corrects the clock of a Zeek sensor
    (clocks.Shift)."""
    text = read_text(path, left)
    readers = {"windows": lambda: read_windows(text, tz, left), "isc": lambda: read_isc(text, left),
               "zeek": lambda: read_zeek(text, left)}
    found = kind(text[:SNIFF])
    if found not in readers:
        raise Unreadable("not a DHCP log ThreatBridge reads")
    out = [obs + (path,) for obs in readers[found]()]
    if shift and found == "zeek":
        out = [(ip, mac, name, shift.corrected(t), until and shift.corrected(until), *rest) for ip, mac, name, t, until, *rest in out]
    return out


def holdings(observations):
    """[(address, MAC, host name, from, until or None, sources)]: who held each address when.

    A machine holds an address from its first assignment and keeps it through renewals and
    re-assignments, up to the latest lease end seen; the holding ends at a release or expiry,
    or when another machine is given the address. With no lease end known (Windows logs), it
    lasts until one of those, or stays open. What happened in the same second is taken in the order
    it was written."""
    by_ip = {}
    for ip, mac, name, t, until, what, *source in observations:
        by_ip.setdefault(ip, []).append((t, what == RELEASE, mac, name, until, source[0] if source else ""))
    out = []
    for ip, events in by_ip.items():
        current = None          # [mac, name, from, until, sources]
        for t, release, mac, name, until, source in sorted(events, key=lambda e: e[0]):
            if release:
                # One that doesn't say whose it was isn't of a lease given that very moment.
                if current and (current[0] == mac if mac else current[2] < t):
                    current[3] = t if current[3] is None else min(current[3], t)
                    out.append((ip, *current[:4], sorted(current[4])))
                    current = None
                continue
            if current and (current[0] != mac or (current[3] is not None and t > current[3])):
                if current[0] != mac and (current[3] is None or current[3] > t):
                    current[3] = t                     # another machine took the address
                out.append((ip, *current[:4], sorted(current[4])))
                current = None
            if current is None:
                current = [mac, name, t, until, {source}]
            else:
                current[1] = current[1] or name
                current[3] = None if until is None and current[3] is None else max(
                    x for x in (current[3], until, t) if x is not None)
                current[4].add(source)
        if current:
            out.append((ip, *current[:4], sorted(current[4])))
    return sorted(out, key=lambda h: (h[0], h[3]))


def at(leases, t):
    """The holding of an address (from `leases`, one address's holdings) that covers time t."""
    for h in leases:
        if h[3] <= t and (h[4] is None or t <= h[4]):
            return h
    return None

