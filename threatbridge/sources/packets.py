"""From a captured frame to its IP packet: which bytes are the header, the ports and the payload.

Link types tcpdump writes: Ethernet, Linux "any" (SLL and SLL2), raw IP, BSD loopback. In them,
VLAN tags (any number), MPLS labels, PPPoE sessions and LLC/SNAP are looked through.
"""
import struct
from typing import NamedTuple

IPV4, IPV6 = 0x0800, 0x86dd
TCP, UDP, ICMP, ICMPV6 = 6, 17, 1, 58
_VLAN = {0x8100, 0x88a8, 0x9100, 0x9200}
_MPLS = {0x8847, 0x8848}
_PPPOE = 0x8864
_LLC = 0x0600                     # a "type" below this is a length: 802.2 LLC follows
_PPP = {0x21: IPV4, 0x57: IPV6}
# Frames that carry no connection (by type, "LLC" or "PPP"): nothing the map would show.
QUIET = {0x0806: "ARP", 0x8035: "RARP", 0x88cc: "LLDP", 0x8863: "PPPoE discovery", 0x888e: "802.1X", 0x8809: "LACP",
         0x9000: "loopback", 0x0842: "Wake-on-LAN", 0x88f7: "PTP", 0x8902: "802.1ag", 0x22f0: "AVTP", 0x893a: "1905.1",
         0x88e1: "HomePlug", 0x8912: "HomePlug", 0x88e3: "MRP", "LLC": "LLC (STP, CDP and others)", "PPP": "PPP control"}
_NAMED = {0x88e5: "MACsec (encrypted)", 0x8137: "IPX", 0x809b: "AppleTalk", 0x6003: "DECnet", 0x8906: "FCoE",
          0x8892: "PROFINET", 0x88b8: "GOOSE", 0x88ba: "sampled values", 0x8915: "RoCE"}
# IPv6 extension headers that others follow: hop-by-hop options, routing, destination options.
_OPTIONS = {0, 43, 60}
_FRAGMENT, _AUTHENTICATION = 44, 51

_u16 = struct.Struct(">H").unpack_from
_ports = struct.Struct(">HH").unpack_from


class NotIP(Exception):
    """A whole frame that carries no IP packet; `kind` is its type, or "LLC" or "PPP"."""

    def __init__(self, kind):
        super().__init__(kind)
        self.kind = kind


class Packet(NamedTuple):
    """An IP packet: version, protocol, addresses (packed), size at the IP layer, and where its
    payload starts and ends in the frame."""
    version: int
    protocol: int
    src: bytes
    dst: bytes
    size: int
    start: int
    end: int


def kind_name(kind):
    return QUIET.get(kind) or _NAMED.get(kind) or f"type 0x{kind:04x}"


def _inside(buf, at, kind):
    """Where the IP header starts in a frame whose payload, of type `kind`, starts at `at`."""
    while True:
        if kind in (IPV4, IPV6):
            return at
        if kind in _VLAN:
            kind, at = _u16(buf, at + 2)[0], at + 4
        elif kind in _MPLS:
            while not buf[at + 2] & 1:                     # up to the bottom of the label stack
                at += 4
            at += 4
            if buf[at] >> 4 not in (4, 6):                 # no type field: only IP can be told
                raise NotIP(kind)
            return at
        elif kind == _PPPOE:
            at += 6
            protocol, at = (buf[at], at + 1) if buf[at] & 1 else (_u16(buf, at)[0], at + 2)
            if protocol not in _PPP:
                raise NotIP("PPP")
            return at
        elif kind < _LLC:
            if buf[at:at + 3] != b"\xaa\xaa\x03" or buf[at + 3:at + 6] not in (b"\0\0\0", b"\0\0\xf8"):
                raise NotIP("LLC")
            kind, at = _u16(buf, at + 6)[0], at + 8        # SNAP: a type again
            if kind < _LLC:
                raise NotIP("LLC")
        else:
            raise NotIP(kind)


# Where the IP header starts in a frame, by link type.
LINKS = {
    0: lambda buf: 4,                                      # BSD loopback: 4 bytes of address family
    1: lambda buf: 14 if buf[12:14] == b"\x08\0" else _inside(buf, 14, _u16(buf, 12)[0]),     # Ethernet
    12: lambda buf: 0, 14: lambda buf: 0, 101: lambda buf: 0, 228: lambda buf: 0, 229: lambda buf: 0,    # raw IP
    108: lambda buf: 4,
    113: lambda buf: _inside(buf, 16, _u16(buf, 14)[0]),   # Linux "any"
    276: lambda buf: _inside(buf, 20, _u16(buf, 0)[0]),
}
# Whether a frame was sent to many hosts, by link type: the group bit of an Ethernet address,
# or the packet type Linux gives broadcasts (1) and multicasts (2).
TO_GROUP = {1: lambda buf: buf[0] & 1, 113: lambda buf: buf[1] in (1, 2), 276: lambda buf: buf[10] in (1, 2)}


def internet(buf, at):
    """The Packet whose IP header starts at buf[at]; None for a later piece of a fragmented one,
    which has no ports (only the first is counted). ValueError, IndexError or struct.error if it
    isn't one."""
    version, captured = buf[at] >> 4, len(buf)
    if version == 4:
        header = (buf[at] & 15) * 4
        size, _, fragment = struct.unpack_from(">HHH", buf, at + 2)
        if header < 20 or 0 < size < header or captured < at + 20:
            raise ValueError("not an IPv4 header")
        if fragment & 0x1fff:
            return None
        size = size or captured - at                       # 0: the network card was to split it
        return Packet(4, buf[at + 9], buf[at + 12:at + 16], buf[at + 16:at + 20], size, at + header,
                      min(captured, at + size))
    if version != 6 or captured < at + 40:
        raise ValueError("not an IP header")
    size, following = _u16(buf, at + 4)[0], buf[at + 6]
    size = size + 40 if size or following == 59 else captured - at         # 0: as above, or a jumbogram
    start = at + 40
    while True:
        if following in _OPTIONS:
            following, start = buf[start], start + buf[start + 1] * 8 + 8
        elif following == _AUTHENTICATION:
            following, start = buf[start], start + buf[start + 1] * 4 + 8
        elif following == _FRAGMENT:
            if _u16(buf, start + 2)[0] & 0xfff8:
                return None
            following, start = buf[start], start + 8
        else:
            break
    return Packet(6, following, buf[at + 8:at + 24], buf[at + 24:at + 40], size, start, min(captured, at + size))


def ports(buf, packet):
    """(source port, destination port) of a TCP or UDP packet. They are the first 4 bytes of its
    header, so a short snap length keeps them."""
    if packet.end - packet.start < 4:
        raise ValueError("cut off before the ports")
    return _ports(buf, packet.start)


def tcp(buf, packet):
    """(flags, payload, sequence number) of a TCP packet, as far as captured."""
    start, end = packet.start, packet.end
    if end - start < 20:
        return (buf[start + 13] if end - start > 13 else 0), b"", None
    header = (buf[start + 12] >> 4) * 4
    return buf[start + 13], buf[start + header:end] if header >= 20 else b"", int.from_bytes(buf[start + 4:start + 8], "big")
