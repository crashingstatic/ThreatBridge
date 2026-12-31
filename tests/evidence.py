"""Build small evidence files for tests: tcpdump-style pcaps and real nfcapd files."""
import os
import shutil
import signal
import socket
import struct
import subprocess
import time
from contextlib import contextmanager

import dpkt

from threatbridge import sources

MAC = bytes.fromhex("001122334455")
SYN, ACK, FIN, RST, PSH = (dpkt.tcp.TH_SYN, dpkt.tcp.TH_ACK, dpkt.tcp.TH_FIN, dpkt.tcp.TH_RST,
                           dpkt.tcp.TH_PUSH)


def _ip(src, dst, proto, payload):
    """(IP packet, ethertype, IP-layer length)."""
    if ":" in src:
        ip = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src),
                          dst=socket.inet_pton(socket.AF_INET6, dst), nxt=proto, hlim=64,
                          data=payload)
        ip.plen = len(payload)
        return ip, dpkt.ethernet.ETH_TYPE_IP6, 40 + len(payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, ttl=64,
                    data=payload)
    ip.len = 20 + len(payload)
    return ip, dpkt.ethernet.ETH_TYPE_IP, ip.len


def tcp(src, dst, sport, dport, flags, payload=b""):
    return _ip(src, dst, 6, dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, off=5,
                                         data=payload))


def udp(src, dst, sport, dport, payload=b""):
    dg = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    dg.ulen = 8 + len(payload)
    return _ip(src, dst, 17, dg)


def dns_answer(qname, answers, rcode=0):
    """A DNS response payload. answers: [(name, "A"|"AAAA"|"CNAME", value)]."""
    msg = dpkt.dns.DNS(id=7, qr=dpkt.dns.DNS_R, rcode=rcode)
    msg.qd = [dpkt.dns.DNS.Q(name=qname, type=dpkt.dns.DNS_A, cls=dpkt.dns.DNS_IN)]
    msg.an = []
    for name, rtype, value in answers:
        rr = dpkt.dns.DNS.RR(name=name, cls=dpkt.dns.DNS_IN, ttl=60)
        if rtype == "A":
            rr.type, rr.ip = dpkt.dns.DNS_A, socket.inet_aton(value)
        elif rtype == "AAAA":
            rr.type, rr.ip6 = dpkt.dns.DNS_AAAA, socket.inet_pton(socket.AF_INET6, value)
        else:
            rr.type, rr.cname = dpkt.dns.DNS_CNAME, value
        msg.an.append(rr)
    return bytes(msg)


def icmp_echo(src, dst, reply=False):
    msg = dpkt.icmp.ICMP(type=0 if reply else 8, code=0,
                         data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"ping"))
    return _ip(src, dst, 1, msg)


def frame(pkt, linktype=1):
    """A packet from tcp()/udp()/icmp_echo() as a frame of a link type; raw frames (bytes) as they are."""
    if isinstance(pkt, bytes):
        return pkt
    ip, etype, _ = pkt
    if linktype == 1:
        return bytes(dpkt.ethernet.Ethernet(src=MAC, dst=MAC, type=etype, data=ip))
    if linktype == 101:
        return bytes(ip)
    if linktype == 113:
        return bytes(dpkt.sll.SLL(type=0, hrd=1, hlen=6, hdr=MAC + b"\0\0", ethtype=etype, data=ip))
    if linktype == 276:
        return bytes(dpkt.sll2.SLL2(ethtype=etype, hdr=MAC + b"\0\0", data=ip))
    raise ValueError(linktype)


def write_pcap(path, packets, linktype=1, nano=False):
    """packets: [(ts, packet)] with packets from tcp()/udp()/icmp_echo(), or raw frames (bytes)."""
    with open(path, "wb") as fh:
        w = dpkt.pcap.Writer(fh, linktype=linktype, nano=nano)
        for ts, pkt in packets:
            w.writepkt(frame(pkt, linktype), ts=ts)


# ---- pcapng, written byte by byte (not with the reader's own library) ----------------------

def _pad4(data):
    return data + bytes(-len(data) % 4)


def pcapng_block(order, btype, body):
    """One block: type, total length, body padded to 4 bytes, total length again."""
    body = _pad4(body)
    return struct.pack(order + "II", btype, len(body) + 12) + body + struct.pack(order + "I", len(body) + 12)


def _pcapng_option(order, code, value):
    return struct.pack(order + "HH", code, len(value)) + _pad4(value)


def pcapng_section(order, interfaces, packets, version=1):
    """A section in byte order `order` ("<" or ">"). interfaces: [(link type, if_tsresol byte or
    None, if_tsoffset seconds or None)]. packets, in order: ("epb", interface, ts, packet),
    ("opb", interface, ts, packet), ("spb", interface, packet), or ("block", type, body);
    a packet as for frame(), in its interface's link type."""
    out = pcapng_block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, version, 0, -1))
    clocks = []
    for linktype, resol, offset in interfaces:
        opts = b""
        if resol is not None:
            opts += _pcapng_option(order, 9, bytes([resol]))
        if offset is not None:
            opts += _pcapng_option(order, 14, struct.pack(order + "q", offset))
        out += pcapng_block(order, 1, struct.pack(order + "HHI", linktype, 0, 262144) + opts
                            + struct.pack(order + "HH", 0, 0))
        ticks = 10 ** 6 if resol is None else (2 ** (resol & 0x7F) if resol & 0x80 else 10 ** resol)
        clocks.append((linktype, ticks, offset or 0))
    for kind, *rest in packets:
        if kind == "block":
            out += pcapng_block(order, rest[0], rest[1])
            continue
        number = rest[0]
        linktype, ticks, offset = clocks[number] if number < len(clocks) else (1, 10 ** 6, 0)
        if kind == "spb":
            data = frame(rest[1], linktype)
            out += pcapng_block(order, 3, struct.pack(order + "I", len(data)) + data)
            continue
        ts, data = rest[1], frame(rest[2], linktype)
        t = round((ts - offset) * ticks)
        if kind == "epb":
            head = struct.pack(order + "IIIII", number, t >> 32, t & 0xFFFFFFFF, len(data), len(data))
            out += pcapng_block(order, 6, head + data)
        else:
            head = struct.pack(order + "HHIIII", number, 0, t >> 32, t & 0xFFFFFFFF, len(data), len(data))
            out += pcapng_block(order, 2, head + data)
    return out


def write_pcapng(path, packets, linktype=1, resol=None):
    """packets as for write_pcap, in one section with one interface."""
    with open(path, "wb") as fh:
        fh.write(pcapng_section("<", [(linktype, resol, None)], [("epb", 0, ts, p) for ts, p in packets]))


def load(paths, dns=None):
    """Flows from every pcap and nfcapd file under `paths`, read as the case backend reads them."""
    return sources.read(sources.find(paths), dns)


def ip_bytes(packets):
    return sum(p[2] for _, p in packets if not isinstance(p, bytes))


# ---- NetFlow ------------------------------------------------------------------------------

def netflow_v5(records, unix_secs, uptime_ms=10_000_000):
    """One NetFlow v5 export packet. records: (src, dst, sport, dport, proto, packets, bytes,
    start_epoch, end_epoch)."""
    out = struct.pack("!HHIIIIBBH", 5, len(records), uptime_ms, unix_secs, 0, 1, 0, 0, 0)
    for src, dst, sport, dport, proto, pkts, octets, start, end in records:
        first = uptime_ms - round((unix_secs - start) * 1000)
        last = uptime_ms - round((unix_secs - end) * 1000)
        out += struct.pack("!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton(src), socket.inet_aton(dst),
                           bytes(4), 0, 0, pkts, octets, first, last, sport, dport, 0, 0x1b, proto,
                           0, 0, 0, 0, 0, 0)
    return out


def ipfix_biflows(records, unix_secs):
    """One IPFIX message with two-way records (RFC 5103: the reverse counts as enterprise
    elements of PEN 29305). records: (src, dst, sport, dport, proto, packets, bytes, reverse
    packets, reverse bytes, start_epoch, end_epoch)."""
    def ie(number, length, pen=None):
        return struct.pack("!HH", number, length) if pen is None else struct.pack("!HHI", number | 0x8000, length, pen)
    # source and destination address and port, protocol, TCP flags, start and end (ms), packets,
    # bytes, then the reverse packets and bytes.
    fields = [ie(8, 4), ie(12, 4), ie(7, 2), ie(11, 2), ie(4, 1), ie(6, 1), ie(152, 8), ie(153, 8), ie(2, 8),
              ie(1, 8), ie(2, 8, 29305), ie(1, 8, 29305)]
    template = struct.pack("!HH", 256, len(fields)) + b"".join(fields)
    data = b"".join(struct.pack("!4s4sHHBBQQQQQQ", socket.inet_aton(src), socket.inet_aton(dst), sport, dport, proto,
                                0x1b, round(start * 1000), round(end * 1000), pkts, octets, back_pkts, back_octets)
                    for src, dst, sport, dport, proto, pkts, octets, back_pkts, back_octets, start, end in records)
    body = struct.pack("!HH", 2, 4 + len(template)) + template + struct.pack("!HH", 256, 4 + len(data)) + data
    return struct.pack("!HHIII", 10, 16 + len(body), unix_secs, 1, 7) + body


def netflow_v9(fields, records, unix_secs):
    """One NetFlow v9 datagram: `fields` as [(element, length)], each record as {element: number}."""
    template = struct.pack("!HH", 256, len(fields)) + b"".join(struct.pack("!HH", *f) for f in fields)
    data = b"".join(int(r.get(e, 0)).to_bytes(n, "big") for r in records for e, n in fields)
    data += bytes(-len(data) % 4)
    return (struct.pack("!HHIIII", 9, 1 + len(records), 10_000_000, unix_secs, 1, 0)
            + struct.pack("!HH", 0, 4 + len(template)) + template + struct.pack("!HH", 256, 4 + len(data)) + data)


def firewall_events(records, unix_secs):
    """What a Cisco ASA exports (NetFlow Secure Event Logging). records: (src, dst, sport, dport,
    event, time, bytes from the source, bytes back); event 1 created, 2 torn down, 3 denied."""
    # connection ID, addresses, ports, protocol, event, extended event, event time (ms), bytes each way
    fields = [(148, 4), (8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (233, 1), (33002, 2), (323, 8), (231, 4), (232, 4)]
    return netflow_v9(fields, [
        {148: i, 8: _number(src), 12: _number(dst), 7: sport, 11: dport, 4: 6, 233: event,
         33002: 1001 if event == 3 else 0, 323: round(t * 1000), 231: sent, 232: received}
        for i, (src, dst, sport, dport, event, t, sent, received) in enumerate(records, 1)], unix_secs)


def dropped_flows(records, unix_secs):
    """Flows with a router's forwarding status (RFC 7270). records: (src, dst, sport, dport,
    status, time); 64 to 127 forwarded, 128 to 191 dropped."""
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (89, 1), (22, 4), (21, 4), (1, 4), (2, 4)]
    return netflow_v9(fields, [
        {8: _number(src), 12: _number(dst), 7: sport, 11: dport, 4: 6, 6: 2, 89: status, 1: 60, 2: 1,
         22: 10_000_000 - round((unix_secs - t) * 1000), 21: 10_000_000 - round((unix_secs - t) * 1000)}
        for src, dst, sport, dport, status, t in records], unix_secs)


def _number(address):
    return int.from_bytes(socket.inet_aton(address), "big")


def have_nfdump():
    return bool(shutil.which("nfcapd") and shutil.which("nfdump"))


def make_nfcapd(directory, records, unix_secs, datagram=None):
    """Write a real nfcapd file into `directory` by exporting NetFlow v5 records (or another
    `datagram`, such as ipfix_biflows()) to a local nfcapd."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(["nfcapd", "-w", str(directory), "-b", "127.0.0.1", "-p", str(port),
                             "-t", "3600"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 10
        while not any(n.startswith("nfcapd.current.") for n in os.listdir(directory)):
            if time.monotonic() > deadline or proc.poll() is not None:
                raise RuntimeError("nfcapd did not start")
            time.sleep(0.05)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(datagram or netflow_v5(records, unix_secs), ("127.0.0.1", port))
        time.sleep(1)  # let nfcapd read the datagram before it is told to stop
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=10)
    files = [n for n in os.listdir(directory) if n.startswith("nfcapd.") and "current" not in n]
    if len(files) != 1:
        raise RuntimeError(f"expected one nfcapd file, found {files}")
    return os.path.join(directory, files[0])


def write_bulk_pcap(path, n, seed=7):
    """n single-packet UDP flows (distinct 5-tuples), written directly for speed.
    About 78 bytes per packet: the most flows a pcap of a given size can hold."""
    import random
    rng = random.Random(seed)
    eth = MAC + MAC + b"\x08\x00"
    t0 = 1_714_564_800
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i in range(n):
            src = bytes((10, rng.randint(0, 3), rng.randint(0, 255), rng.randint(1, 254)))
            dst = bytes((10, rng.randint(0, 3), rng.randint(0, 255), rng.randint(1, 254)))
            dgram = struct.pack("!HHHH", 1024 + i % 60000, 53 + i // 60000, 28, 0) + bytes(20)
            frame = eth + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 48, 0, 0, 64, 17, 0, src, dst) + dgram
            usec = i * 10_000
            fh.write(struct.pack("<IIII", t0 + usec // 1_000_000, usec % 1_000_000,
                                 len(frame), len(frame)) + frame)


# ---- DHCP messages, written byte by byte ---------------------------------------------------

def dhcp_message(msgtype, mac, yiaddr="0.0.0.0", ciaddr="0.0.0.0", lease=None, hostname=None, op=None):
    """A DHCP message (a UDP payload): BOOTP header, magic cookie, options. msgtype: 1 DISCOVER,
    3 REQUEST, 5 ACK, 7 RELEASE; mac as "aa:bb:cc:dd:ee:ff"."""
    op = op or (2 if msgtype in (2, 5, 6) else 1)
    chaddr = bytes.fromhex(mac.replace(":", "")).ljust(16, b"\0")
    head = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", op, 1, 6, 0, 0x3903F326, 0, 0, socket.inet_aton(ciaddr),
                       socket.inet_aton(yiaddr), bytes(4), bytes(4), chaddr, bytes(64), bytes(128))
    opts = bytes([53, 1, msgtype])
    if lease is not None:
        opts += bytes([51, 4]) + struct.pack("!I", lease)
    if hostname:
        opts += bytes([12, len(hostname)]) + hostname.encode()
    return head + b"\x63\x82\x53\x63" + opts + b"\xff"


@contextmanager
def soon(seconds=8):
    """Fails if what is done in it takes longer: work that grows with the square of its input, on so much of it,
    takes a minute; work that grows with its input takes a fraction of a second."""
    def late(*_):
        raise AssertionError(f"not done in {seconds} s")
    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)
