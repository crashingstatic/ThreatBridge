"""Read nfcapd files (NetFlow/IPFIX collected by nfdump) into connection flows.

Records are read with the nfdump binary. Most records are one-way, so the two halves of a
connection are merged into one flow and oriented initiator -> responder. A two-way record (an
IPFIX biflow, RFC 5103, or a NetFlow Secure Event Logging record) carries both directions'
counts, and is taken as a whole connection, oriented as the exporter saw it.
"""
import ipaddress
import logging
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from functools import lru_cache
from typing import NamedTuple

from .. import protocols
from ..model import STATES, TCP_SYN, SourceError, icmp_flags, idle_timeout, oriented, proto_name, refused, settle
from . import clocks
from .counts import Counts
from .unread import Failed, Unread, attempt, size_of
from .values import shown
from .workers import in_order

log = logging.getLogger(__name__)

# nfdump's custom output format: start|end|proto|src|sport|dst|dport|TCP flags|packets|bytes|
# reverse packets|reverse bytes|event|extended event|forwarding status, each padded with spaces.
# Times are epoch seconds, unaffected by the local time zone (unlike "csv" and "json"); -N prints plain numbers (protocol, packets,
# bytes); -6 prints IPv6 addresses in full (otherwise they are shortened, losing digits). The
# reverse ("out") counts are those of the other direction in a two-way record, 0 otherwise. The
# event is a firewall's (NetFlow Secure Event Logging). nfdump 1.7.3 names it (ADD, DELETE, DENIED,
# ...; INVALID for other records); from 1.7.5 on, -N gives its number, which can also be a NAT
# event's: then the extended event is <no-evt>. The status is a router's (RFC 7270: 128 to 191,
# dropped; 0, not said). The last is the exporter's address (0.0.0.0, not said).
# "-o pipe", read before, is not in nfdump 1.7.6.
FORMAT = "fmt:%tsr|%ter|%pr|%sa|%sp|%da|%dp|%flg|%pkt|%byt|%opkt|%obyt|%evt|%xevt|%fwd|%ra"
FIELDS = FORMAT.count("|") + 1
TESTED = "tested with nfdump 1.7.3 and 1.7.6"
FIREWALL_EVENTS = {"ADD", "CREATE", "DELETE", "DENIED", "DENY", "ALERT", "UPDATE", "1", "2", "3", "4", "5"}
DENIED_EVENTS = {"DENIED", "DENY", "3"}
DROPPED = range(128, 192)
TCP_FLAG_LETTERS = "CEUAPRSF"      # bits 7 to 0, as nfdump prints them ("." for a flag not set)


class Record(NamedTuple):
    """One NetFlow record. `packets` cover both directions of a two-way record, `back_packets` of them the
    other way's; `bytes` are the source's, `back` the other way's (None: a one-way record). `exporter`: the
    address of what recorded it, "" if not known."""
    start: float
    end: float
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    packets: int
    bytes: int
    flags: int
    back: int | None = None
    denied: bool = False
    source: str = ""
    exporter: str = ""
    back_packets: int = 0


def _tcp_flags(text):
    """TCP flags as nfdump prints them: a number (1.7.9 with -N) or TCP_FLAG_LETTERS, with "."
    for each flag not set (1.7.3 and 1.7.6; all dots for a record that isn't TCP)."""
    if text.isdigit():
        return int(text)
    if len(text) != 8 or any(c not in (letter, ".") for c, letter in zip(text, TCP_FLAG_LETTERS)):
        raise ValueError(f"TCP flags {text!r}")
    return sum(1 << (7 - i) for i, c in enumerate(text) if c != ".")


def parse_line(line):
    """One line of nfdump FORMAT output as a Record. A firewall's event is of the whole
    connection, so it is two-way even before a byte went back. An ICMP record has no ports; nfdump prints "type.code" as its destination port, and the
    type gives its flags (see model.icmp_flags)."""
    f = [field.strip() for field in line.split("|")]
    if len(f) != FIELDS:
        raise SourceError(f"unexpected nfdump output ({len(f)} fields, expected {FIELDS}); {TESTED}")
    try:
        number = int(f[2])
        proto = proto_name(number)
        if proto == "icmp":
            sport, dport, flags = 0, 0, icmp_flags(number, int(f[6].partition(".")[0]))
        else:
            sport, dport, flags = int(f[4]), int(f[6]), _tcp_flags(f[7])
        back_packets, back_bytes, event = int(f[10]), int(f[11]), f[12].upper()
        if f[13] == "<no-evt>":                    # a NAT event's number, or none
            event = ""
        two_way = back_packets or back_bytes or event in FIREWALL_EVENTS
        exporter = ipaddress.ip_address(f[15])
        return Record(float(f[0]), float(f[1]), proto, str(ipaddress.ip_address(f[3])), sport,
                      str(ipaddress.ip_address(f[5])), dport, int(f[8]) + back_packets, int(f[9]), flags,
                      back_bytes if two_way else None, event in DENIED_EVENTS or int(f[14]) in DROPPED,
                      exporter="" if exporter.is_unspecified else str(exporter), back_packets=back_packets)
    except ValueError as e:
        raise SourceError(f"unexpected nfdump output ({e}); {TESTED}")


MISSING = "nfdump not found: install nfdump (or set TB_NFDUMP) to read nfcapd files"


def now_readable(unread):
    """Whether files of a case weren't read for want of nfdump (`unread`: its unread.NotRead list),
    and it is there now."""
    return any(i.reason == MISSING for i in unread) and bool(shutil.which(os.environ.get("TB_NFDUMP", "nfdump")))


# What nfdump prints when a file holds no records.
NOTHING = "No matching flows"


def read_records(path, left=None):
    """Yield parsed records from one nfcapd file. Lines that can't be read and what nfdump complains
    of go in `left` ({reason: count or None}); without it they are errors (SourceError)."""
    cmd = [os.environ.get("TB_NFDUMP", "nfdump"), "-q", "-N", "-6", "-o", FORMAT, "-r", path]
    n = 0
    with tempfile.TemporaryFile() as err:
        try:
            # Argument list, no shell: the path is never interpreted.
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True, errors="replace")
        except FileNotFoundError:
            raise SourceError(MISSING)
        try:
            for line in proc.stdout:
                line = line.strip()
                if not line or line == NOTHING:
                    continue
                try:
                    record = parse_line(line)
                except SourceError as e:
                    if left is None:
                        raise
                    left[UNREADABLE] = left.get(UNREADABLE, 0) + 1
                    left.setdefault("first", str(e))
                    continue
                n += 1
                yield record
        except BaseException:  # parse error, or the caller stopped reading
            proc.kill()
            proc.wait()
            raise
        finally:
            proc.stdout.close()
        rc = proc.wait()
        err.seek(0)
        said = [x for x in err.read().decode(errors="replace").splitlines() if x.strip()]
    if rc != 0:
        why = f"nfdump failed: {said[-1].strip() if said else f'exit {rc}'}"
        if left is None or not n:
            raise SourceError(why)
        left[f"{why}; the {n:,} record(s) before that are read"] = None
    elif said and left is not None:                # it goes on after damage, and reports success
        left[f"nfdump says: {said[0].strip()}"] = None


UNREADABLE = "record(s) that nfdump printed can't be read"


@lru_cache(maxsize=4096)
def _folder(path):
    return clocks.undated(os.path.dirname(os.path.abspath(path)))


def _exporter(record):
    """What tells one exporter's records from another's: its address and the folder (clocks.undated). Exporters
    behind a relay have one address, and often a folder each."""
    return record.exporter, _folder(record.source)


class _Conn(Counts):
    __slots__ = ("orig", "oport", "resp", "rport", "proto", "start", "last", "source",
                 "reverse_seen", "tie", "oflags", "rflags", "denied")

    def __init__(self, record):
        super().__init__(_exporter(record))
        self.orig, self.oport, self.resp, self.rport = record.src, record.sport, record.dst, record.dport
        self.proto, self.start, self.last, self.source = record.proto, record.start, record.end, record.source
        self.reverse_seen = self.tie = False
        self.denied = True                 # until a record says it got through
        self.oflags = self.rflags = 0      # each half's TCP flags, ORed together (0: not seen)

    def see(self, record):
        """Count one of its records, from either side. A two-way record has seen both sides,
        the first being its source's."""
        there, back = (record.packets - record.back_packets, record.bytes), (record.back_packets, record.back or 0)
        if (record.src, record.sport) == (self.orig, self.oport):
            self.oflags |= record.flags
            self.reverse_seen = self.reverse_seen or record.back is not None
        else:
            self.tie = self.tie or (not self.reverse_seen and record.start == self.start)
            self.reverse_seen = True
            self.rflags |= record.flags
            there, back = back, there
        exporter = _exporter(record)
        if exporter != self.by:
            self.turn(exporter)
        self.opackets += there[0]
        self.obytes += there[1]
        self.rpackets += back[0]
        self.rbytes += back[1]
        self.denied = self.denied and record.denied
        self.last = max(self.last, record.end)

    def flows(self):
        """As flows (see model.oriented). The flags decide who started
        the connection; then time, when both halves were recorded and one started first (records
        are taken in start order, so this one); then the ports."""
        state = "denied" if self.denied else "refused" if refused(self.oflags, self.rflags) else ""
        time_flip = False if self.reverse_seen and not self.tie else None
        flip = settle(self.oflags, self.rflags, time_flip, self.oport, self.rport)
        server, client = (self.oport, self.rport) if flip else (self.rport, self.oport)
        self.settle(lambda seen: max(seen.values()))     # exporters on one way each saw all of it
        return oriented(flip, self.orig, self.oport, self.resp, self.rport, self.proto,
                        self.start, self.last, self.opackets + self.rpackets, self.obytes,
                        self.rbytes if self.reverse_seen else None, self.source,
                        protocols.name(self.proto, 0, server, client), state)   # no payload: by port


def pair_records(records):
    """Merge Records into connections. Records of the same endpoints (either way round) closer
    together than the idle timeout belong to one connection; that also rejoins long
    connections split by the exporter."""
    flows, open_, stopped = [], {}, Counter()

    def close(conn):
        out = conn.flows()
        flows.extend(out)
        stopped[out[0].state] += 1

    for rec in sorted(records, key=lambda r: r.start):
        start, _, proto, src, sport, dst, dport = rec[:7]
        key = (proto, src, sport, dst, dport) if (src, sport) <= (dst, dport) \
            else (proto, dst, dport, src, sport)
        conn = open_.get(key)
        if conn is not None and start > conn.last + idle_timeout(proto):
            close(open_.pop(key))
            conn = None
        if conn is None:
            conn = open_[key] = _Conn(rec)
        conn.see(rec)
    for c in open_.values():
        close(c)
    for state in STATES:
        if stopped[state]:
            log.info("%d %s connection(s) kept off the map", stopped[state], state)
    return flows


def _file_records(path):
    """One nfcapd file's records, each with the file it came from, and what was left out of it (run
    in a worker process); Failed if nothing could be read."""
    left = {}
    found = attempt(lambda p: [r._replace(source=p) for r in read_records(p, left)], path)
    if isinstance(found, Failed):
        return found
    first = left.pop("first", None)
    if first and not found:
        return Failed(first)
    if not found and left:
        return Failed(next(iter(left)))
    return found, left


def read_nfcapd(paths, workers=1, stage=None, unread=None):
    """Connections from nfcapd files (records_of)."""
    return pair_records(records_of(paths, workers, stage, unread))


def records_of(paths, workers=1, stage=None, unread=None):
    """The records of nfcapd files: up to `workers` files are read at once, each by its own
    nfdump. `stage` (see progress.py) is told the bytes read; `unread` gets what isn't read
    (unread.py)."""
    stage = stage or (lambda amount=0, note=None: None)
    unread = Unread(strict=True) if unread is None else unread
    files = sorted(paths)
    records = []
    for i, (path, result) in enumerate(in_order(_file_records, files, workers), 1):
        if isinstance(result, Failed):
            unread.failed(path, result)
        else:
            found, left = result
            records.extend(found)
            log.info("%s: %d records", shown(path), len(found))
            unread.parts(path, left)
        stage(size_of(path), f"file {i} of {len(files)}, {len(records):,} records")
    return records


def exporters(records):
    """The records by what has one clock: {name: [record]}, an exporter's (_exporter)."""
    out = {}
    for r in records:
        out.setdefault(_exporter(r), []).append(r)
    return {f"NetFlow{f' from {exporter}' if exporter else ''} in {folder}": found for (exporter, folder), found in out.items()}


def starts(records):
    """When they saw TCP connections start (clocks.Starts): from the halves with a SYN."""
    found = clocks.Starts()
    for r in records:
        if r.proto == "tcp" and r.flags & TCP_SYN:
            found.add(clocks.ends_of(r), r.start)
    return found
