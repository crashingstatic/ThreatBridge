"""Read pcapng captures (Wireshark's default format) packet by packet.

Every interface is read, each with its own link type, timestamp resolution and offset, in either
byte order, over any number of sections. (dpkt's reader takes the first interface's link type and
resolution for every packet, which misreads a capture on two interfaces.) Enhanced and obsolete
packet blocks are read; simple packet blocks carry no timestamp, so they are counted and
skipped; every other block is skipped. A damaged block costs that block: the next whole one is
looked for and reading goes on there.
"""
import re
import struct

from .buffer import Buffer
from .unread import Unreadable

MAGIC = b"\x0a\x0d\x0d\x0a"        # section header block: the same bytes in both byte orders
_IDB, _OPB, _SPB, _EPB = 1, 2, 3, 6
_OPT_END, _OPT_TSRESOL, _OPT_TSOFFSET = 0, 9, 14
MAX_BLOCK = 64 * 1024 * 1024       # a longer block is taken as damage, not read into memory
_REACH = 1 << 20                   # a longer one isn't looked for after damage
_ORDERS = {b"\x1a\x2b\x3c\x4d": ">", b"\x4d\x3c\x2b\x1a": "<"}
# Where a block may start after damage: a section header, or an interface or packet block.
_SECTION = re.escape(MAGIC) + rb"....(?:\x1a\x2b\x3c\x4d|\x4d\x3c\x2b\x1a)"
_STARTS = {"<": re.compile(rb"(?=" + _SECTION + rb"|[\x01\x02\x03\x06]\0\0\0..[\0-\x0f]\0)", re.S),
           ">": re.compile(rb"(?=" + _SECTION + rb"|\0\0\0[\x01\x02\x03\x06]\0[\0-\x0f]..)", re.S)}


class Damaged(Exception):
    """A block isn't what it should be."""


class _Interface:
    __slots__ = ("linktype", "ticks", "offset")

    def __init__(self, linktype, ticks, offset):
        self.linktype, self.ticks, self.offset = linktype, ticks, offset


def _options(data, order):
    """{code: value} of an options list."""
    out, i = {}, 0
    while i + 4 <= len(data):
        code, length = struct.unpack_from(order + "HH", data, i)
        if code == _OPT_END:
            break
        out.setdefault(code, data[i + 4:i + 4 + length])
        i += 4 + length + (-length % 4)
    return out


def _interface(body, order):
    if len(body) < 8:
        raise ValueError("interface description too short")
    linktype, _, _ = struct.unpack_from(order + "HHI", body)
    opts = _options(body[8:], order)
    ticks = 10 ** 6                                        # microseconds unless it says otherwise
    resol = opts.get(_OPT_TSRESOL)
    if resol:
        ticks = 2 ** (resol[0] & 0x7F) if resol[0] & 0x80 else 10 ** resol[0]
    offset = opts.get(_OPT_TSOFFSET)
    seconds = struct.unpack(order + "q", offset[:8])[0] if offset and len(offset) >= 8 else 0
    return _Interface(linktype, ticks, seconds)


def _block(data, at, order):
    """(byte order, type, length) of the block at data[at], in a section of this byte `order` (None:
    no section yet); Damaged if it can't be one. Its end isn't looked at."""
    section = data[at:at + 4] == MAGIC
    if section:
        order = _ORDERS.get(data[at + 8:at + 12])
        if order is None:
            raise Damaged("unknown byte order")
    elif order is None:
        raise Damaged("no section header")
    kind, length = struct.unpack_from(order + "II", data, at)
    if length < (28 if section else 12) or length % 4 or length > MAX_BLOCK:
        raise Damaged(f"block length {length}")
    return order, kind, length


def _whole(data, at, order):
    """Whether a whole block starts at data[at], its length the same at both ends."""
    try:
        order, _, length = _block(data, at, order)
    except (Damaged, struct.error):
        return False
    end = at + length
    return length <= _REACH and end <= len(data) and struct.unpack_from(order + "I", data, end - 4)[0] == length


def _blocks(file, left):
    """(byte order, block type, body) for each block, the byte order taken from each section header."""
    b, at, order, parts, skipped = Buffer(file), 0, None, 0, 0
    while True:
        at = b.ahead(at, 12)
        if at == len(b.data):
            break
        cut, why = len(b.data) - at < 12, "too short"
        if not cut:
            try:
                order, kind, length = _block(b.data, at, order)
                at = b.ahead(at, length)
                cut = len(b.data) - at < length
                if not cut:
                    if struct.unpack_from(order + "I", b.data, at + length - 4)[0] != length:
                        raise Damaged("block lengths disagree")
                    yield order, kind, b.data[at + 8:at + length - 4]
                    at += length
                    continue
            except Damaged as e:
                why = str(e)
        start = b.base + at
        if start == 0:                              # nothing says what the file holds
            raise Unreadable("not a readable pcapng file (" + ("cut off in its section header)" if cut else f"{why})"))
        place = b.search(at + 1, _STARTS[order], lambda i: _whole(b.data, i, order), _REACH)
        if place is None and cut:
            left["the capture is cut off after its last whole packet"] = None
            break
        parts, skipped = parts + 1, skipped + b.base + (len(b.data) if place is None else place) - start
        if place is None:
            break
        at = place
    if parts:
        left[f"damaged part(s), {skipped:,} bytes, skipped"] = parts


def _packet(kind, body, order):
    """(interface number, ticks, frame) of an enhanced or obsolete packet block."""
    if len(body) < 20:
        raise Damaged("packet block too short")
    if kind == _EPB:
        number, high, low, captured = struct.unpack_from(order + "IIII", body)
    else:
        number, _, high, low, captured = struct.unpack_from(order + "HHIII", body)
    if len(body) < 20 + captured:
        raise Damaged("packet longer than its block")
    return number, (high << 32) | low, body[20:20 + captured]


def read(file, left):
    """(timestamp, link type, frame) for each packet of an open pcapng file. What is left out is told
    in `left`: {reason: count or None}."""
    interfaces, begun = [], False

    def skip(reason):
        left[reason] = left.get(reason, 0) + 1
    for order, kind, body in _blocks(file, left):
        if kind == struct.unpack(order + "I", MAGIC)[0]:
            major = struct.unpack_from(order + "H", body, 4)[0]
            interfaces = []                                # interface numbers start again
            if major != 1:
                if not begun:
                    raise Unreadable(f"not a readable pcapng file (pcapng version {major})")
                skip(f"section(s) of pcapng version {major}")
            begun = True
        elif kind == _IDB:
            try:
                interfaces.append(_interface(body, order))
            except (ValueError, struct.error):
                interfaces.append(None)                    # the next ones keep their numbers
                skip("damaged interface description(s)")
        elif kind in (_EPB, _OPB):
            try:
                number, ticks, frame = _packet(kind, body, order)
            except Damaged:
                skip("damaged packet block(s)")
                continue
            i = interfaces[number] if number < len(interfaces) else None
            if i is None:
                skip("packet(s) of an interface the file doesn't describe")
            else:
                yield ticks / i.ticks + i.offset, i.linktype, frame
        elif kind == _SPB:
            skip("packet(s) without a timestamp (pcapng simple packet blocks)")
