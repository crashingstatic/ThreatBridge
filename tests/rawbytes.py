"""Packets and captures built byte by byte from the RFCs, without dpkt.

ThreatBridge reads captures with dpkt, and tests/evidence.py writes them with it, so a mistake
in dpkt, or in what we believe about it, can't show there. Nothing here imports it."""
import socket
import struct

FIN, SYN, RST, PSH, ACK, ECE, CWR, AE = 1, 2, 4, 8, 16, 64, 128, 256
MAC_A, MAC_B = b"\x02\0\0\0\0\x01", b"\x02\0\0\0\0\x02"
T = 1_714_564_800.0      # 2024-05-01T12:00:00Z


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ip4(src, dst, proto, payload, options=b""):
    words = 5 + len(options) // 4
    head = struct.pack("!BBHHHBBH4s4s", 0x40 | words, 0, words * 4 + len(payload), 1, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + options
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + payload


def ip6(src, dst, next_header, payload):
    return (struct.pack("!IHBB", 6 << 28, len(payload), next_header, 64) + socket.inet_pton(socket.AF_INET6, src)
            + socket.inet_pton(socket.AF_INET6, dst) + payload)


def ip(src, dst, proto, payload):
    return (ip6 if ":" in src else ip4)(src, dst, proto, payload)


def _summed(src, dst, proto, segment, at):
    """The TCP or UDP segment with its checksum, over the pseudo-header, put in at byte `at`."""
    family = socket.AF_INET6 if ":" in src else socket.AF_INET
    pseudo = socket.inet_pton(family, src) + socket.inet_pton(family, dst) + struct.pack("!II", len(segment), proto)
    return segment[:at] + struct.pack("!H", checksum(pseudo + segment) or 0xffff) + segment[at + 2:]


def tcp_segment(src, dst, sport, dport, flags, payload=b""):
    head = struct.pack("!HHIIHHHH", sport, dport, 1, 1 if flags & ACK else 0, 5 << 12 | flags, 65535, 0, 0)
    return _summed(src, dst, 6, head + payload, 16)


def tcp(src, dst, sport, dport, flags, payload=b""):
    return ip(src, dst, 6, tcp_segment(src, dst, sport, dport, flags, payload))


def udp(src, dst, sport, dport, payload=b""):
    return ip(src, dst, 17, _summed(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload, 6))


def ethernet(packet, *tags, ethertype=None):
    """An Ethernet frame; `tags` go between the addresses and the EtherType, e.g. VLAN tags."""
    ethertype = ethertype or (0x86dd if packet[0] >> 4 == 6 else 0x0800)
    return MAC_B + MAC_A + b"".join(tags) + struct.pack("!H", ethertype) + packet


def pcap(path, frames, linktype=1):
    """A tcpdump capture of [(time, frame)]; returns where each record starts in the file."""
    out, starts = bytearray(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, linktype)), []
    for t, frame in frames:
        starts.append(len(out))
        us = round(t * 1e6)
        out += struct.pack("<IIII", us // 10**6, us % 10**6, len(frame), len(frame)) + frame
    path.write_bytes(out)
    return starts


def _block(kind, body):
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


def pcapng(path, frames, linktype=1):
    """A pcapng capture of [(time in microseconds, frame)], one interface."""
    out = _block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1)) + _block(1, struct.pack("<HHI", linktype, 0, 262144))
    for us, frame in frames:
        out += _block(6, struct.pack("<IIIII", 0, us >> 32, us & 0xffffffff, len(frame), len(frame)) + frame)
    path.write_bytes(out)


def session(client, server, sport, dport, t, request=b"GET / HTTP/1.1\r\n\r\n", reply=b"HTTP/1.1 200 OK\r\n\r\n",
            reset=False):
    """A whole TCP connection as [(time, IP packet)], ended by FINs, or by a client reset."""
    there, back = (client, server, sport, dport), (server, client, dport, sport)
    steps = [(there, SYN, b""), (back, SYN | ACK, b""), (there, ACK, b""), (there, PSH | ACK, request),
             (back, PSH | ACK, reply)]
    steps += [(there, RST | ACK, b"")] if reset else [(there, FIN | ACK, b""), (back, FIN | ACK, b""), (there, ACK, b"")]
    return [(t + 0.01 * i, tcp(*ends, flags, data)) for i, (ends, flags, data) in enumerate(steps)]
