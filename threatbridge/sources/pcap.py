"""Read packet captures (tcpdump's pcap, Wireshark's pcapng) into connection flows."""
import logging
import os
import socket
import struct
import tempfile
from bisect import bisect_right
from collections import deque
from contextlib import contextmanager
from heapq import heappop, heappush
from itertools import islice

from .. import protocols
from ..model import icmp_flags, idle_timeout, oriented, proto_name, refused, settle
from ..progress import counted
from . import dhcp as dhcp_logs
from . import dnsmessage, packets, pcapfile, pcapng
from .clocks import NEGLIGIBLE, Starts, ends
from .counts import Counts
from .files import File
from .unread import PASSED, Failed, NoRoom, Unread, Unreadable, attempt, size_of, why
from .values import LAST_TIME, shown
from .workers import in_order

log = logging.getLogger(__name__)

SWEEP_EVERY = 60.0  # capture seconds between sweeps for idle connections
RESET_DELAY = 5.0   # seconds after a RST in which packets still belong to the connection (Zeek's)
_FIN, _SYN, _RST, _ACK = 1, 2, 4, 16


class _Conn(Counts):
    """A connection being followed. `orig` is the side seen first in the capture; who started
    it is settled when it closes (flows)."""
    __slots__ = ("orig", "oport", "resp", "rport", "proto", "start", "last",
                 "source", "closing", "reset", "first_flags", "other_flags", "time_flip",
                 "oall", "rall", "code", "ftp")

    def __init__(self, orig, oport, resp, rport, proto, ts, source, flags):
        super().__init__(source)
        self.orig, self.oport, self.resp, self.rport = orig, oport, resp, rport
        self.proto, self.start, self.last, self.source = proto, ts, ts, source
        self.closing = False
        self.reset = None                  # when it was reset (a RST), if it was
        # Each side's first packet's flags (None: the other side not seen yet), and what time
        # says about who started it (None: it can't, or can't yet).
        self.first_flags, self.other_flags, self.time_flip = flags, None, None
        self.oall = self.rall = 0          # all of each side's flags, ORed together
        self.code = 0                      # the protocol the first recognized payload showed
        self.ftp = None                    # FTP control messages seen (see FlowTracker._ftp)

    def see(self, ts, side, flags, nbytes, file):
        """A packet from `side` ((address, port)) at `ts` in `file`, with its TCP `flags` and size."""
        if file != self.by:
            self.turn(file)
        if side == (self.orig, self.oport):
            self.oall |= flags
            self.opackets += 1
            self.obytes += nbytes
        else:
            self.rall |= flags
            self.rpackets += 1
            self.rbytes += nbytes
            if self.other_flags is None:
                self.answer(ts, flags)
        if ts < self.start:             # comparisons: cheaper than min() and max() per packet
            self.start = ts
        elif ts > self.last:
            self.last = ts

    def answer(self, ts, flags):
        """The other side's first packet, at `ts` with `flags`. If it came at another time than
        the first side's, time tells who started the connection: the side seen first."""
        self.other_flags = flags
        if ts != self.start:
            self.time_flip = ts < self.start

    def flows(self, span):
        """As flows (see model.oriented). The first packets' flags tell who started it, then
        time, then the ports. span(file): when it begins and ends (see most_seen)."""
        self.settle(lambda seen: most_seen((*span(file), *c) for file, c in seen.items()))
        flip = settle(self.first_flags, self.other_flags, self.time_flip, self.oport, self.rport, packets=True)
        server, client = (self.oport, self.rport) if flip else (self.rport, self.oport)
        return oriented(flip, self.orig, self.oport, self.resp, self.rport, self.proto,
                        self.start, self.last, self.opackets + self.rpackets, self.obytes, self.rbytes, self.source,
                        protocols.name(self.proto, self.code, server, client),
                        "refused" if refused(self.oall, self.rall) else "")


def most_seen(parts):
    """(packets, bytes) one side of a connection sent, from what each capture holds of it: [(the capture's
    begin and end, packets, bytes)]. Captures that overlap are of sensors that may both have seen a packet, so only one
    of them counts; those one after the other (rotated files) add up. The most that gives."""
    parts = sorted(parts, key=lambda p: (p[1], p[0]))
    ends, best = [p[1] for p in parts], [(0, 0)]                     # best: of the first 0, 1, 2 ... of them
    for i, (begin, _, n, nbytes) in enumerate(parts):
        before = best[bisect_right(ends, begin + NEGLIGIBLE, 0, i)]
        best.append(max(best[-1], (before[0] + n, before[1] + nbytes)))
    return best[-1]


def _ftp_signature(conn, state, code, side):
    """Zeek's FTP signature: one side greeted and answered a login, and the other sent USER.
    Once seen, `conn` is FTP and that side its server."""
    state.setdefault(code, side)
    server = state.get(protocols.FTP_GREETING)
    if server and state.get(protocols.FTP_LOGIN) == server and state.get(protocols.FTP_USER) not in (None, server):
        state["server"] = server
        conn.code = conn.code or protocols.FTP


def _ftp_port_side(conn):
    """The side of `conn` on an FTP port (21, 2811), if exactly one is."""
    o, r = conn.oport in protocols.FTP_PORTS, conn.rport in protocols.FTP_PORTS
    if o == r:
        return None
    return (conn.orig, conn.oport) if o else (conn.resp, conn.rport)


# Data connections FTP control connections may announce at once, as Zeek caps them
# (FTP::max_expected_data_channels).
MAX_EXPECTED = 100_000


def _over(conn, now):
    """Whether a connection has ended by `now`: reset a while ago, or idle past its timeout."""
    if conn.reset is not None and now - conn.reset > RESET_DELAY:
        return True
    return now - conn.last > idle_timeout(conn.proto)


class FlowTracker:
    """Groups packets into connections, keyed by protocol and both endpoints.

    A connection ends after its idle timeout, on a TCP RST, or when a new SYN arrives after
    a FIN. For RESET_DELAY after a RST, what isn't a new SYN still belongs to it: data that
    was on its way, and the resets that answer it. Who started it is decided by flags, then
    time, then ports (see _Conn).

    FTP data connections are named FTP as Zeek names them: an FTP control connection
    announces one (PORT/EPRT, or a 227/229 reply), and the first connection to the announced
    address and port from the expected side within FTP_DATA_WAIT is it.

    `starts`: {file: when it starts}; `seen`: {file: (when it starts, when it ends, ...)} of those
    read to the end, filled in while packets are added.
    """

    def __init__(self, starts=None, seen=None):
        self.starts, self.seen = starts or {}, {} if seen is None else seen
        self.open = {}
        self.flows = []
        self.refused = 0
        self.now = self.before = 0.0         # the time reached, and the last packet's
        self.next_sweep = 0.0
        self.expected = {}   # (host, port) -> (who connects to it, until when): FTP data

    def add(self, ts, src, dst, proto, sport, dport, nbytes, flags, source, code=0, note=None):
        """One packet: its connection (a new one after the idle timeout, or a SYN after a FIN
        or a RST) takes its protocol code (or FTP message), flags, size and time."""
        # One packet stamped far ahead, by a clock that is wrong or a damaged file, ends nothing.
        reached, self.before = min(ts, self.before), ts
        if reached > self.now:
            self.now = reached
        if self.now >= self.next_sweep:
            self._sweep()
            self.next_sweep = self.now + SWEEP_EVERY
        key = (proto, src, sport, dst, dport) if (src, sport) <= (dst, dport) \
            else (proto, dst, dport, src, sport)
        conn = self._conn(key, ts, src, sport, dst, dport, proto, flags, source)
        if code >= protocols.FTP_GREETING:
            self._ftp(conn, ts, src, sport, code, note)
        elif code and not conn.code:
            conn.code = code
        conn.see(ts, (src, sport), flags, nbytes, source)
        if proto != "tcp":
            return
        if flags & _RST and conn.reset is None:
            conn.reset = ts
        elif flags & _FIN:
            conn.closing = True

    def _conn(self, key, ts, src, sport, dst, dport, proto, flags, source):
        """The connection a packet belongs to: the open one, unless it is over (_over) or this
        is a new SYN after a FIN or a RST; then a new one, an announced FTP data
        connection if it is one."""
        conn = self.open.get(key)
        new_syn = proto == "tcp" and flags & _SYN and not flags & _ACK
        if conn is not None and (_over(conn, ts) or (new_syn and (conn.closing or conn.reset is not None))):
            self._close(key)
            conn = None
        if conn is None:
            conn = self.open[key] = _Conn(src, sport, dst, dport, proto, ts, source, flags)
            if self.expected and proto == "tcp" and self._announced(ts, src, sport, dst, dport):
                conn.code = protocols.FTP
        return conn

    def _sweep(self):
        """Close the connections that are over, and forget the FTP announcements past their time."""
        for key in [k for k, c in self.open.items() if _over(c, self.now)]:
            self._close(key)
        for spot in [k for k, (_, until) in self.expected.items() if until < self.now]:
            del self.expected[spot]

    def _ftp(self, conn, ts, src, sport, code, note):
        """An FTP control message from (src, sport) on `conn`. The control connection is one on
        an FTP port, or one where a side greeted (120/220) and answered a login (230/331) and
        the other sent USER (Zeek's signature). Its client's PORT/EPRT and its server's 227/229
        announce a data connection."""
        state = conn.ftp = conn.ftp or {}
        if code in (protocols.FTP_GREETING, protocols.FTP_LOGIN, protocols.FTP_USER):
            _ftp_signature(conn, state, code, (src, sport))
        else:
            self._ftp_announcement(conn, state, code, (src, sport), note, ts)

    def _ftp_announcement(self, conn, state, code, side, note, ts):
        """A data connection a control connection's client (PORT/EPRT: the server will connect)
        or server (227/229: the client will) announced at (host, port) `note`."""
        server = state.get("server") or _ftp_port_side(conn)
        if server is None:
            return
        client = (conn.resp, conn.rport) if server == (conn.orig, conn.oport) else (conn.orig, conn.oport)
        host, port = note
        if code == protocols.FTP_PORT and side == client:
            self._expect(host, port, server[0], ts)
        elif code == protocols.FTP_PASV and side == server:
            self._expect(host or server[0], port, client[0], ts)

    def _expect(self, host, port, by, ts):
        if (host, port) in self.expected or len(self.expected) < MAX_EXPECTED:
            self.expected[(host, port)] = (by, ts + protocols.FTP_DATA_WAIT)

    def _announced(self, ts, src, sport, dst, dport):
        """Whether a new connection is an announced FTP data connection, its first packet
        seen either way; an announcement is used once."""
        for spot, by in (((dst, dport), src), ((src, sport), dst)):
            hit = self.expected.get(spot)
            if hit and hit[0] == by and ts <= hit[1]:
                del self.expected[spot]
                return True
        return False

    def _close(self, key):
        flows = self.open.pop(key).flows(self._span)
        self.flows.extend(flows)
        self.refused += flows[0].state == "refused"

    def _span(self, file):
        """When a file begins and ends; one still being read goes on."""
        return self.seen[file][:2] if file in self.seen else (self.starts.get(file, self.now), self.now)

    def finish(self):
        for key in list(self.open):
            self._close(key)
        if self.refused:
            log.info("%d refused connection(s) kept off the map", self.refused)
        return self.flows


class _Counts:
    """What reading one capture came to. `left`: what was left out, {reason: how many, or None};
    `quiet`: the frames that carry no connection, {kind: how many}; `starts`: when it saw each TCP
    connection start (clocks.Starts); `times`: its last two packets'."""
    __slots__ = ("packets", "left", "quiet", "starts", "times")

    def __init__(self):
        self.packets, self.left, self.quiet, self.starts, self.times = 0, {}, {}, Starts(), (None, None)

    def skip(self, reason):
        self.left[reason] = self.left.get(reason, 0) + 1


def _frames(file, counts):
    """(timestamp, link type, frame) for each packet of an open pcap or pcapng file."""
    reader = pcapng if file.fh.peek(4)[:4] == pcapng.MAGIC else pcapfile
    for ts, linktype, frame in reader.read(file, counts.left):
        if 0 <= ts < LAST_TIME:
            yield ts, linktype, frame
        else:
            counts.skip("packet(s) with an impossible time")
    if file.problem:
        counts.left[file.problem] = None


def _first_timestamp(path, shift=None):
    """When a capture starts: the earlier of its first two packets, as one time can be wrong."""
    with File(path) as file:
        frames = _frames(file, _Counts())
        start = min((ts for ts, _, _ in islice(frames, 2)), default=float("inf"))
        return shift.corrected(start) if shift and start < float("inf") else start


def _follow_aliases(names, records):
    """Add to `names` every name a chain of aliases (CNAME) from them reaches, whatever order the
    records come in; no more once there are too many (dnsmessage.MOST_NAMES)."""
    aliases = {}
    for owner, what, value in records:
        if what == "alias":
            aliases.setdefault(owner, []).append(value)
    waiting = list(names)
    while waiting and not dnsmessage.too_many(names, ()):
        found = aliases.pop(waiting.pop(), ())
        names.update(found)
        waiting += found


def record_dns(payload, ts, dns):
    """Add the addresses a DNS response gives to `dns`: {name: {ip: [first, last]}}. False if part of
    it can't be read.

    Every name on the chain from the question (the question and each alias on the way) maps to
    every address the chain leads to. Records for other names are ignored, as a resolver ignores
    them. Whoever forges a response can still tie any name to any address."""
    found = dnsmessage.answers(payload)
    if found is None:
        return True
    names, records, whole = found
    _follow_aliases(names, records)
    ips = {value for owner, what, value in records if what == "address" and owner in names}
    if dnsmessage.too_many(names, ips):
        return False
    names.discard("")
    merge_dns(dns, {name: {ip: (ts, ts) for ip in ips} for name in names})
    return whole


REPORT_EVERY = 4096   # packets between progress reports


class _Dns:
    """The DNS responses of one capture, added to `dns` (record_dns). Over TCP, each message follows
    its length and may be spread over several segments; only what servers send (from port 53) is
    followed."""
    MOST = 10_000                                  # streams followed at once

    def __init__(self, dns, counts):
        self.dns, self.counts, self.streams = dns, counts, {}      # stream -> [next sequence number, bytes waiting]

    def message(self, payload, ts):
        if not record_dns(payload, ts, self.dns):
            self.counts.skip("DNS answer(s) that can't be read whole")

    def segment(self, stream, sequence, flags, payload, ts):
        if flags & _SYN:
            sequence += 1
        elif not payload:
            if flags & (_FIN | _RST):
                self.streams.pop(stream, None)
            return
        state = self.streams.get(stream)
        if state is None or flags & _SYN:
            if len(self.streams) >= self.MOST:
                self.streams.clear()
            state = self.streams[stream] = [sequence & 0xffffffff, b""]
        if sequence & 0xffffffff != state[0]:
            if (state[0] - sequence) & 0xffffffff < 1 << 31:         # sent again
                return
            state[:] = [sequence, b""]             # a segment is missing: start over from here
        state[0] = (sequence + len(payload)) & 0xffffffff
        waiting = state[1] + payload
        while len(waiting) > 2:
            end = 2 + int.from_bytes(waiting[:2], "big")
            if len(waiting) < end:
                break
            self.message(waiting[2:end], ts)
            waiting = waiting[end:]
        state[1] = waiting


def _decoded(path, dns, counts, report=None, dhcp=None, shift=None):
    """The IP packets of one capture as (ts, IP version, IP protocol, src, dst, sport, dport, IP-layer
    bytes, TCP flags, protocol code, note), with the addresses as packed bytes. DNS answers go into
    `dns` unless it is None. The note is None, or the (host, port) of a data connection an FTP
    control message announces. `report` is called with the bytes read since its last call. `shift`
    corrects the capture's clock (clocks.Shift)."""
    names = None if dns is None else _Dns(dns, counts)
    unsupported = 0
    with File(path) as file:
        place = 0
        for ts, linktype, buf in _frames(file, counts):
            if shift is not None:
                ts = shift.corrected(ts)
            counts.packets += 1
            counts.times = counts.times[1], ts
            if report and not counts.packets % REPORT_EVERY:
                report(file.place() - place)
                place = file.place()
            where = packets.LINKS.get(linktype)
            if where is None:
                counts.skip(f"packet(s) of link type {linktype}, which isn't supported")
                unsupported += 1
                continue
            try:
                found = _packet(path, ts, buf, packets.internet(buf, where(buf)), names, dhcp, counts.starts)
            except packets.NotIP as e:
                if e.kind in packets.QUIET:
                    counts.quiet[e.kind] = counts.quiet.get(e.kind, 0) + 1
                else:
                    counts.skip(f"frame(s) that aren't IP: {packets.kind_name(e.kind)}")
                continue
            except Exception:                    # cut short or damaged; no packet stops the case
                counts.skip("packet(s) that can't be decoded")
                continue
            if found is None:
                continue
            # Sent to many hosts at once: its sender started it, as a SYN says for TCP.
            if found[1] != packets.TCP and linktype in packets.TO_GROUP and packets.TO_GROUP[linktype](buf):
                found = (*found[:7], _SYN, *found[8:])
            yield ts, *found
        if report:
            report(file.place() - place)
    if unsupported and unsupported == counts.packets:
        raise Unreadable(f"unsupported link type {linktype}")


def _packet(path, ts, buf, ip, dns, dhcp, starts):
    """What _decoded gives for one IP packet (packets.Packet) after its time; None for None."""
    if ip is None:
        return None
    sport = dport = flags = code = 0
    note = None
    if ip.protocol == packets.TCP:
        sport, dport = packets.ports(buf, ip)
        flags, payload, sequence = packets.tcp(buf, ip)
        if flags & (_SYN | _ACK) == _SYN:
            starts.add(ends(ip.src, sport, ip.dst, dport), ts)
        code = protocols.from_payload(True, sport, dport, payload)
        if not code:
            signal = protocols.ftp_signal(payload)
            if signal:
                code = signal[0]
                if signal[2] is not None:
                    note = signal[1:]
        if sport == 53 and dns is not None and sequence is not None:
            dns.segment((ip.src, ip.dst, dport), sequence, flags, payload, ts)
    elif ip.protocol == packets.UDP:
        sport, dport = packets.ports(buf, ip)
        payload = buf[ip.start + 8:ip.end]
        code = protocols.from_payload(False, sport, dport, payload)
        if dhcp is not None and sport in (67, 68) and dport in (67, 68):         # both 67: a relay's
            dhcp_logs.record_message(payload, ts, dhcp, path)
        if sport == 53 and dns is not None:
            dns.message(payload, ts)
    elif ip.protocol in (packets.ICMP, packets.ICMPV6) and ip.end > ip.start:
        flags = icmp_flags(ip.protocol, buf[ip.start])
    return ip.version, ip.protocol, ip.src, ip.dst, sport, dport, ip.size, flags, code, note


class _Hosts:
    """Packed addresses as text, each worked out once: the same hosts turn up again and again."""

    def __init__(self):
        self.text = {4: {}, 6: {}}

    def __call__(self, version, packed):
        known = self.text[version]
        name = known.get(packed)
        if name is None:
            family, size = (socket.AF_INET, 4) if version == 4 else (socket.AF_INET6, 16)
            name = known[packed] = socket.inet_ntop(family, packed[:size])
        return name


def _logged(path, start, counts, unread, seen):
    if counts.packets:
        seen[path] = start, min(t for t in counts.times if t is not None), counts.starts
    unread.parts(path, counts.left)
    for kind, n in sorted(counts.quiet.items(), key=str):
        log.info("%s: %d frame(s) of %s", shown(path), n, packets.kind_name(kind))
    log.info("%s: %d packets", shown(path), counts.packets)


# A decoded packet as worker processes write it to a file (see _decoded): addresses in 16 bytes, an
# IPv4 address in the first 4; the last byte is the payload's protocol code, or what an FTP
# control message says (its announcement, if any, is kept apart: _decode_file's notes).
_PACKED = struct.Struct("<dBB16s16sHHIBB")


def _decode_file(path, folder, want_dns, want_dhcp=False, shifts=None):
    """In a worker process: one capture's packets, written packed to a file in `folder`. Returns its
    path, how many there are, the DNS answers, the DHCP observations, the FTP data connections
    announced ({packet's index: (host, port)}) and the counts."""
    dns, dhcp = {} if want_dns else None, [] if want_dhcp else None
    counts, notes, n = _Counts(), {}, 0
    packed = bytearray()
    with _room():
        fd, out = tempfile.mkstemp(dir=folder)
    with open(fd, "wb", buffering=0) as fh:
        for n, (*packet, note) in enumerate(_decoded(path, dns, counts, dhcp=dhcp, shift=(shifts or {}).get(path)), 1):
            if note:
                notes[n - 1] = note
            packed += _PACKED.pack(*packet)
            if not n % REPORT_EVERY:
                _write(fh, packed)
        _write(fh, packed)
    return out, n, dns, dhcp, notes, counts


@contextmanager
def _room():
    """Tells a full or missing temporary folder from trouble with the evidence."""
    try:
        yield
    except OSError as e:
        raise NoRoom(f"can't write temporary files in {tempfile.gettempdir()} ({e.strerror}); TMPDIR says where they go")


def _write(fh, data):
    with _room():
        while data:
            del data[:fh.write(data)]


def _unpacked(path, n, notes):
    """The packets a worker process wrote."""
    with open(path, "rb") as fh:
        for start in range(0, n, REPORT_EVERY):
            for i, packet in enumerate(_PACKED.iter_unpack(fh.read(REPORT_EVERY * _PACKED.size)), start):
                yield *packet, notes.get(i)
    os.unlink(path)


def _steady(found):
    """(when to take it, packet) for each packet of a file: its time, but never before the last one,
    nor far ahead of the next one, as one packet's time can be wrong."""
    held, now = next(found, None), float("-inf")
    for packet in found:
        now = max(now, min(held[0], packet[0]))
        yield now, held
        held = packet
    if held is not None:
        yield max(now, held[0]), held


def _together(starts, read):
    """(file, packet) for the packets of several captures in time order. `starts`: {file: when it
    starts}, earliest first; read(file) gives its packets, and is called when they are due."""
    due, waiting = [], deque(starts)               # due: (time, file's number, file, packet, the rest)
    while due or waiting:
        while waiting and (not due or starts[waiting[0]] <= due[0][0]):
            path = waiting.popleft()
            rest = _steady(read(path))
            for at, packet in rest:
                heappush(due, (at, len(starts) - len(waiting), path, packet, rest))
                break
        if not due:
            return
        _, number, path, packet, rest = heappop(due)
        until = min(due[0][0] if due else float("inf"), starts[waiting[0]] if waiting else float("inf"))
        yield path, packet
        for at, packet in rest:
            if at > until:                         # another file's turn
                heappush(due, (at, number, path, packet, rest))
                break
            yield path, packet


def merge_dns(dns, more):
    """Add `more` ({name: {ip: (first, last)}}) to `dns`, widening the times already there."""
    for name, seen in more.items():
        known = dns.setdefault(name, {})
        for ip, (first, last) in seen.items():
            if ip in known:
                known[ip][0] = min(known[ip][0], first)
                known[ip][1] = max(known[ip][1], last)
            else:
                known[ip] = [first, last]


def _starts(paths, stage, unread, shifts):
    """{path: when the capture starts}, the earliest first, without those that can't be read."""
    starts = {}
    for path in paths:
        start = attempt(_first_timestamp, path, shifts.get(path))
        if isinstance(start, float):
            starts[path] = start
        else:
            unread.failed(path, start)
            stage(size_of(path))
    return dict(sorted(starts.items(), key=lambda s: s[1]))


def read_pcaps(paths, dns=None, workers=1, stage=None, dhcp=None, unread=None, shifts=None, seen=None):
    """Flows from tcpdump and Wireshark captures. The packets of all files are taken in time order,
    so a connection that spans rotated files (tcpdump -C / -G), or that several sensors saw,
    comes out as one flow. If `dns` is a dict, DNS answers are added to it (see record_dns).

    With several files and workers, that many worker processes decode files at once; the
    connections are still followed packet by packet in time order, so the flows are the same.
    `stage` (see progress.py) is told the bytes read. If `dhcp` is a list, the DHCP messages seen
    add observations to it (dhcp.py). `unread` gets what isn't read (unread.py).

    `shifts`: {path: clocks.Shift}, what corrects the clocks of some of the captures. `seen`, if a
    dict, gets {path: (first time, last time, clocks.Starts)} for those that hold packets."""
    stage = stage or (lambda amount=0, note=None: None)
    unread = Unread(strict=True) if unread is None else unread
    shifts, seen = shifts or {}, {} if seen is None else seen
    starts = _starts(paths, stage, unread, shifts)
    tracker, hosts = FlowTracker(starts, seen), _Hosts()
    known = {} if dns is not None else None
    with tempfile.TemporaryDirectory(prefix="threatbridge-") as folder:
        if workers <= 1 or len(starts) <= 1:
            read = _live(starts, known, stage, dhcp, unread, shifts, seen)
        else:
            read = _from_workers(starts, folder, workers, known, stage, dhcp, unread, shifts, seen)
        for path, (ts, version, p, src, dst, sport, dport, nbytes, flags, code, note) in (
                _together(starts, read) if len(starts) > 1 else ((path, packet) for path in starts for packet in read(path))):
            tracker.add(ts, hosts(version, src), hosts(version, dst), proto_name(p), sport, dport, nbytes, flags, path,
                        code, note)
    for name, seen in sorted((known or {}).items()):     # the same order however the files were read
        merge_dns(dns, {name: dict(sorted(seen.items(), key=lambda s: (s[1][0], s[0])))})
    return tracker.finish()


def _live(starts, dns, stage, dhcp, unread, shifts, seen):
    """What gives one file's packets (see _together), decoded as they are taken."""
    total, number = [0], {path: i for i, path in enumerate(starts, 1)}

    def read(path):
        counts, told = _Counts(), 0

        def report(amount):
            nonlocal told
            total[0], told = total[0] + counts.packets - told, counts.packets
            stage(amount, f"file {number[path]} of {len(starts)}, {total[0]:,} packets")
        try:
            yield from _decoded(path, dns, counts, report, dhcp, shifts.get(path))
        except PASSED:
            raise
        except Exception as e:                     # one file never stops the case (D39)
            if isinstance(e, Unreadable) or not counts.packets:
                unread.failed(path, e)
                return
            counts.left[f"the rest {why(e)}"] = None
        _logged(path, starts[path], counts, unread, seen)
    return read


def _from_workers(starts, folder, workers, dns, stage, dhcp, unread, shifts, seen):
    """What gives one file's packets (see _together), decoded whole by a worker process before."""
    done = in_order(_decode_or_fail, starts, workers, folder, dns is not None, dhcp is not None, shifts)
    total, number = [0], {path: i for i, path in enumerate(starts, 1)}

    def read(path):
        _, result = next(done)
        size = size_of(path)
        if isinstance(result, Failed):
            unread.failed(path, result)
            stage(size)
            return
        out, n, file_dns, file_dhcp, notes, counts = result
        if dns is not None:
            merge_dns(dns, file_dns)
        if dhcp is not None:
            dhcp.extend(file_dhcp)
        total[0] += counts.packets
        note = f"file {number[path]} of {len(starts)}, {total[0]:,} packets"
        yield from counted(_unpacked(out, n, notes), (lambda k: stage(size * k / n, note)) if n else (lambda k: None),
                           REPORT_EVERY)
        if not n:
            stage(size, note)
        _logged(path, starts[path], counts, unread, seen)
    return read


def _decode_or_fail(path, *args):
    return attempt(_decode_file, path, *args)
