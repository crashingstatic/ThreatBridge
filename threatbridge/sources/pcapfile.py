"""Read pcap captures (tcpdump's format) packet by packet.

A damaged record costs that record: the next plausible ones are looked for and reading goes on
there. Captures joined end to end (cat a.pcap b.pcap) are read as one, each with its own byte
order, clock and link type.
"""
import re
import struct

from .buffer import Buffer
from .unread import Unreadable

# Byte order and ticks a second, by a file's first four bytes.
MAGICS = {b"\xd4\xc3\xb2\xa1": ("<", 10 ** 6), b"\xa1\xb2\xc3\xd4": (">", 10 ** 6),
          b"\x4d\x3c\xb2\xa1": ("<", 10 ** 9), b"\xa1\xb2\x3c\x4d": (">", 10 ** 9)}
HEADER, RECORD = 24, 16
MAX_PACKET = 262_144               # tcpdump's largest snap length: a longer packet is damage
CHAIN = 3                          # records in a row that must fit before reading goes on there
NEAR = 7 * 86400                   # ... and how near in time they must be to the last good ones
_REACH = CHAIN * (MAX_PACKET + RECORD) + HEADER

# Where a record's header may start: its time isn't 0, its fraction of a second is less than one,
# and its two lengths are less than 16 MB. Or a file's header.
_FILE = b"|".join(re.escape(m) + (rb"\x02\0\x04\0" if order == "<" else rb"\0\x02\0\x04")
                  for m, (order, _) in MAGICS.items())
_STARTS = {
    "<": re.compile(rb"(?=" + _FILE + rb"|...[^\0]...[\0-\x3b]..[\0-\x04]\0...\0)", re.S),
    ">": re.compile(rb"(?=" + _FILE + rb"|[^\0]...[\0-\x3b]...\0[\0-\x04]..\0...)", re.S),
}


def _file_header(data, at):
    """(byte order, ticks a second, link type) of the file header at data[at], or None."""
    kind = MAGICS.get(data[at:at + 4])
    if kind is None or len(data) - at < HEADER:
        return None
    version, _, _, _, _, linktype = struct.unpack_from(kind[0] + "HHiIII", data, at + 4)
    return (*kind, linktype & 0x3ffffff) if version == 2 else None      # its high bits: checksums


def _fits(data, at, ended, header, near, after=None):
    """Whether records of a capture with this `header` (or a file header) follow each other from
    data[at] on: the first within NEAR of the time `near`, and each of the one before; or, with
    `after`, the first later than that and each later than the one before."""
    order, ticks, _ = header
    close, later = True, after is not None
    for n in range(CHAIN):
        if n and ended and at == len(data):
            return True
        if data[at:at + 4] in MAGICS and _file_header(data, at):
            return True
        if len(data) - at < RECORD:
            return n > 1
        seconds, part, size, whole = struct.unpack_from(order + "IIII", data, at)
        if part >= ticks or not 0 < size <= MAX_PACKET or not size <= whole < 1 << 24:
            return False
        close = close and (near is None or abs(seconds - near) <= NEAR)
        later = later and seconds >= after
        if not (close or later):
            return False
        near = after = seconds
        at += RECORD + size
    return at <= len(data) or not ended


def read(file, left):
    """(timestamp, link type, frame) for each packet of an open capture. What is left out is told in
    `left`: {reason: count or None}."""
    b = Buffer(file)
    at = b.ahead(0, HEADER)
    header = _file_header(b.data, at)
    if header is None:
        raise Unreadable("not a readable pcap file")
    at, before, last, parts, skipped = at + HEADER, None, None, 0, 0     # before, last: two packets' times
    odd = False                                     # it says packets are shorter than what it holds of them
    while True:
        order, ticks, linktype = header
        unpack = struct.Struct(order + "IIII").unpack_from
        joined = {struct.unpack(order + "I", m)[0] for m in MAGICS}
        packet = None                               # a good one, before damage
        while True:
            at = b.ahead(at, _REACH)
            data, end = b.data, len(b.data)
            if end - at < RECORD:
                break
            seconds, part, size, whole = unpack(data, at)
            if seconds in joined and _file_header(data, at):
                break
            after = at + RECORD + size
            if last is None:
                odd = whole < size
            # A time far from the last one's is right when the packets that follow agree.
            if size > MAX_PACKET or part > ticks or not (seconds or size) or after > end or whole < size and not odd \
                    or last is not None and not -NEAR < seconds - last < NEAR \
                    and not _fits(data, at, b.ended, header, None, last):
                break
            if end - after >= RECORD:               # the next one tells whether this one's length is right
                then, part_, size_, _ = unpack(data, after)
                if size_ > MAX_PACKET or part_ > ticks or not (then or size_) \
                        or not -NEAR < then - seconds < NEAR and not _fits(data, after, b.ended, header, None, seconds):
                    packet = (seconds + part / ticks, linktype, data[at + RECORD:after])
                    break
            yield seconds + part / ticks, linktype, data[at + RECORD:after]
            at, before, last = after, last, seconds
        if at == len(b.data):
            break
        again = _file_header(b.data, at)
        if again:
            header, at = again, at + HEADER
            continue
        # Damage, unless the file just ends here.
        cut = packet is None and (len(b.data) - at < RECORD or _record_cut(b.data, at, header))
        start = b.base + at
        good_to = start + RECORD + len(packet[2]) if packet else start
        # One packet's time can be damaged itself: only two that agree say when this is.
        near = last if before is not None and abs(last - before) <= NEAR else None
        place = b.search(at + 1, _STARTS[order], lambda i: _fits(b.data, i, b.ended, header, near), _REACH)
        found = b.base + (len(b.data) if place is None else place)
        if packet and found >= good_to:             # it was the next one that is damaged
            yield packet
            start, before, last = good_to, last, int(packet[0])
        if place is None and cut:
            left["the capture is cut off after its last whole packet"] = None
            break
        if found > start:                           # else another capture follows, joined to this one
            parts, skipped = parts + 1, skipped + found - start
        if place is None:
            break
        at = place
    if parts:
        left[f"damaged part(s), {skipped:,} bytes, skipped"] = parts


def _record_cut(data, at, header):
    """Whether the record at data[at] is a plausible one that the end of the file cuts off."""
    order, ticks, _ = header
    seconds, part, size, whole = struct.unpack_from(order + "IIII", data, at)
    return bool(seconds) and part < ticks and size <= MAX_PACKET and whole >= size and at + RECORD + size > len(data)
