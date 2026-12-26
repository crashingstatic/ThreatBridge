"""The readers' smallest rules, each at its last value that fits and its first that doesn't: where a capture's records and
blocks begin and end, DNS messages, numbers in logs, files that begin the same."""
import io
import re
import struct

import pytest

from threatbridge.sources import buffer, dnsmessage, files, netflow, pcap, pcapfile, pcapng, values
from threatbridge.sources.pcapfile import MAX_PACKET, NEAR

T = 1714564800
MAGIC = b"\xd4\xc3\xb2\xa1"


def record(seconds=T, part=0, size=4, whole=None, held=None, order="<"):
    return struct.pack(order + "IIII", seconds, part, size, size if whole is None else whole) + bytes(size if held is None else held)


def fits(*parts, ended=False, near=None, after=None, ticks=10 ** 6, order="<"):
    return pcapfile._fits(b"".join(parts), 0, ended, (order, ticks, 1), near, after)


@pytest.mark.parametrize("what, fields", [
    (True, {"part": 999_999}), (False, {"part": 10 ** 6}), (False, {"part": 10 ** 6 + 1}),
    (True, {"size": 1}), (False, {"size": 0}), (True, {"size": MAX_PACKET}), (False, {"size": MAX_PACKET + 1}),
    (True, {"size": 4, "whole": 5}), (False, {"size": 4, "whole": 3}),
    (True, {"whole": (1 << 24) - 1}), (False, {"whole": 1 << 24}),
    (True, {"seconds": T + NEAR}), (False, {"seconds": T + NEAR + 1}), (True, {"seconds": T - NEAR}), (False, {"seconds": T - NEAR - 1})])
def test_what_a_record_may_say(what, fields):
    good = record(T)
    assert fits(record(**fields), record(fields.get("seconds", T)), record(fields.get("seconds", T)), near=T) is what
    if "seconds" not in fields:                                     # nor may the ones that follow it
        assert fits(good, record(**fields), good, near=T) is what
        assert fits(good, good, record(**fields), near=T) is what


def test_how_many_records_must_fit():
    good, magic = record(), MAGIC + struct.pack("<HHiIII", 2, 4, 0, 0, MAX_PACKET, 1)
    assert fits(good, good, good) and fits(good, good, good, ended=True)
    # The file ends right after one, or in the third one's header.
    assert fits(good, ended=True) and not fits(good) and not fits(ended=True)
    assert fits(good, good, good[:15]) and not fits(good, good[:15]) and not fits(good, good[:15], ended=True)
    assert not fits(good, good, record(part=10 ** 6)[:16])                        # a whole header is looked at
    # The third one goes on past what was read, or past the file's end.
    assert fits(good, good, record(size=9, held=8)) and not fits(good, good, record(size=9, held=8), ended=True)
    assert fits(magic) and fits(good, magic) and not fits(MAGIC + bytes(20))      # another capture's header follows


def test_times_after_a_long_pause():
    """After a time that is far from the last one: each later than the one before, or near it."""
    far = 10 * NEAR
    assert fits(record(T), record(T + far), record(T + 2 * far), after=T)
    assert not fits(record(T - 1), record(T + far), record(T + 2 * far), after=T)
    assert not fits(record(T), record(T + far), record(T), after=T)
    assert fits(record(T), record(T - 1), record(T - 2), after=T + far)
    late = 2 ** 31 + 5                                              # the year 2038
    assert fits(*[record(late, order=">")] * 3, near=late, order=">")


@pytest.mark.parametrize("cut, fields", [
    (True, {"held": 3}), (False, {"held": 4}), (False, {"seconds": 0, "held": 3}),
    (True, {"part": 999_999, "held": 3}), (False, {"part": 10 ** 6, "held": 3}),
    (True, {"size": MAX_PACKET, "held": 0}), (False, {"size": MAX_PACKET + 1, "held": 0}),
    (False, {"whole": 3, "held": 3}), (True, {"seconds": 2 ** 31, "held": 0})])
def test_a_record_the_end_of_the_file_cuts_off(cut, fields):
    assert pcapfile._record_cut(b"??" + record(**fields), 2, ("<", 10 ** 6, 1)) is cut


# ---- pcapng ----------------------------------------------------------------------------------------

def block(kind, body, order="<", length=None, end=None):
    length = 12 + len(body) if length is None else length
    return struct.pack(order + "II", kind, length) + body + struct.pack(order + "I", length if end is None else end)


def section(order="<", body=b""):
    return block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1) + body, order)


def test_options_are_read_to_their_end():
    option = lambda code, value: struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)
    assert pcapng._options(option(9, b"\6") + option(2, b"eth0!") + option(14, b""), "<") == {9: b"\6", 2: b"eth0!", 14: b""}
    assert pcapng._options(option(9, b"\6") + bytes(4) + option(14, b"later"), "<") == {9: b"\6"}      # after the end mark
    assert pcapng._options(option(9, b"\6") + option(9, b"\7") + b"\x0e\0\1", "<") == {9: b"\6"}        # the first; cut off
    assert pcapng._options(struct.pack(">HH", 0x8001, 1) + b"x", ">") == {0x8001: b"x"}


@pytest.mark.parametrize("body, reads", [
    (12 * b"\0", 12), (b"", 12), (bytes(pcapng.MAX_BLOCK - 12), pcapng.MAX_BLOCK), (bytes(pcapng.MAX_BLOCK - 8), None)])
def test_how_long_a_block_may_be(body, reads):
    data = b"??" + block(6, body)
    if reads is None:
        with pytest.raises(pcapng.Damaged, match=f"block length {len(body) + 12}"):
            pcapng._block(data, 2, "<")
    else:
        assert pcapng._block(data, 2, "<") == ("<", 6, len(body) + 12)


@pytest.mark.parametrize("length", [0, 8, 13, 14, 15])
def test_lengths_no_block_has(length):
    with pytest.raises(pcapng.Damaged, match=f"block length {length}"):
        pcapng._block(block(6, b"", length=length), 0, "<")


def test_a_section_header_says_its_own_byte_order():
    for order in "<>":
        for before in "<>":
            assert pcapng._block(section(order), 0, before) == (order, 0x0A0D0D0A, 28)
    for data, before, why in ((block(6, b""), None, "no section header"), (section()[:8] + b"abcd", "<", "unknown byte order"),
                              (block(0x0A0D0D0A, struct.pack("<IHH", 0x1A2B3C4D, 1, 0)), "<", "block length 20"),
                              (block(0x0A0D0D0A, struct.pack("<IHHI", 0x1A2B3C4D, 1, 0, 0)), "<", "block length 24")):
        with pytest.raises(pcapng.Damaged, match=why):
            pcapng._block(data, 0, before)


def test_a_whole_block():
    good = block(6, bytes(8))
    whole = lambda data, at=0, order="<": pcapng._whole(data, at, order)
    assert whole(good) and whole(b"???" + good + b"?", 3) and whole(section(), 0, ">")
    assert not whole(good[:-1]) and not whole(block(6, bytes(8), end=24)) and not whole(b"") and not whole(good, 0, None)
    reach = pcapng._REACH
    assert whole(block(6, bytes(reach - 12))) and not whole(block(6, bytes(reach - 8)))


def test_a_packet_block_holds_its_packet():
    enhanced = lambda size, held: struct.pack("<IIIII", 70000, 0x80000001, 0xffffffff, size, 9) + bytes(range(held))
    ticks = 0x80000001 << 32 | 0xffffffff
    assert pcapng._packet(6, enhanced(4, 4), "<") == (70000, ticks, bytes(range(4)))
    assert pcapng._packet(6, enhanced(3, 4), "<") == (70000, ticks, bytes(range(3)))           # without its padding
    assert pcapng._packet(6, enhanced(0, 0), "<") == (70000, ticks, b"")
    obsolete = struct.pack(">HHIIII", 65535, 1, 0x80000001, 0xffffffff, 2, 9) + b"ab"
    assert pcapng._packet(2, obsolete, ">") == (65535, ticks, b"ab")
    for body, why in ((enhanced(5, 4), "packet longer than its block"), (enhanced(0, 0)[:19], "packet block too short")):
        with pytest.raises(pcapng.Damaged, match=why):
            pcapng._packet(6, body, "<")


# ---- DNS messages ----------------------------------------------------------------------------------

def name(*labels):
    return b"".join(bytes([len(x)]) + x for x in labels) + b"\0"


def answer(kind, value, owner=b"\xc0\x0c", cls=1, size=None):
    return owner + struct.pack(">HHIH", kind, cls, 60, len(value) if size is None else size) + value


def message(*records, asked=(name(b"a", b"example"),), flags=0x8180, answered=None):
    return struct.pack(">HHHHHH", 7, flags, len(asked), len(records) if answered is None else answered, 0, 0) + \
        b"".join(q + b"\0\1\0\1" for q in asked) + b"".join(records)


A = ("a.example", "address", "10.0.0.80")


def test_what_a_dns_response_says():
    good = answer(1, bytes([10, 0, 0, 80]))
    assert dnsmessage.answers(message(good)) == ({"a.example"}, [A], True)
    assert dnsmessage.answers(message(answer(28, bytes(15) + b"\1"))) == ({"a.example"}, [("a.example", "address", "::1")], True)
    assert dnsmessage.answers(message(answer(5, name(b"B", b"example")), good)) == ({"a.example"}, [("a.example", "alias", "b.example"), A], True)
    # Not a response, or an error; a header alone answers nothing.
    for flags in (0x0180, 0x8183, 0x8181):
        assert dnsmessage.answers(message(good, flags=flags)) is None
    assert dnsmessage.answers(message(asked=())) == (set(), [], True) and dnsmessage.answers(message(asked=())[:11]) is None
    # Records of another class, type or length say nothing, and cost nothing.
    odd = (answer(1, bytes(4), cls=3), answer(1, bytes(5)), answer(28, bytes(4)), answer(16, b"text"))
    assert dnsmessage.answers(message(*odd, good)) == ({"a.example"}, [A], True)


def test_a_dns_response_cut_short_or_damaged():
    good = answer(1, bytes([10, 0, 0, 80]))
    whole = message(good, good)
    assert dnsmessage.answers(whole[:-1]) == ({"a.example"}, [A], False)                 # in the second one's value
    assert dnsmessage.answers(whole[:-len(good)]) == ({"a.example"}, [A], False)         # before it
    assert dnsmessage.answers(message(answer(5, b"\xc0\xff"), good)) == ({"a.example"}, [A], False)    # an alias that points forward
    assert dnsmessage.answers(message(asked=(b"\x40" + bytes(80),), answered=0)) == (set(), [], False)      # no label is so long


def test_names_in_dns_messages():
    read = dnsmessage._name
    assert read(b"??" + name(b"WWW", b"Example") + b"?", 2) == ("www.example", 15)
    assert read(name(b"a.b", b"c"), 0) == ("a\\.b.c", 7)                                  # a dot in a label
    assert read(name(b"\xe9") + b"?", 0) == ("\ufffd", 3) and read(name(b"x" * 63) + b"?", 0) == ("x" * 63, 65)
    # The rest is somewhere before, also more than 256 bytes before; never here or further on.
    far = bytes(300) + name(b"example") + b"\1b" + struct.pack(">H", 0xc000 | 300)
    assert read(far, 309) == ("b.example", 313)
    for at, target in ((12, 12), (12, 13), (12, 400)):
        with pytest.raises(ValueError, match="points forward"):
            read(bytes(at) + struct.pack(">H", 0xc000 | target) + bytes(500), at)
    twice = name(b"example") + b"\1b\xc0\0" + b"\1c\xc0\x09"
    assert read(twice, 13) == ("c.b.example", 17)
    # A label must end within the message, and a name within 255 bytes.
    assert read(b"\3abc\0", 0) == ("abc", 5)
    with pytest.raises(ValueError, match="cut short"):
        read(b"\3ab", 0)
    with pytest.raises(IndexError):
        read(b"\3abc", 0)
    longest = [b"x" * 63] * 3 + [b"y" * 61]
    assert len(read(name(*longest), 0)[0]) == 253
    with pytest.raises(ValueError, match="too long"):
        read(name(*longest[:3], b"y" * 62), 0)


SYN, FIN, RST, ACK = 2, 1, 4, 16


def test_dns_messages_over_tcp(monkeypatch):
    """Whole again from the pieces they come in, whatever is sent twice, missing or numbered past 2^32."""
    def heard(*segments, most=None):
        got = []
        monkeypatch.setattr(pcap, "record_dns", lambda payload, ts, dns: got.append(payload) or True)
        dns = pcap._Dns({}, None)
        dns.MOST = most or dns.MOST
        for stream, sequence, flags, payload in segments:
            dns.segment(stream, sequence, flags, payload, 1.0)
        return got, len(dns.streams)
    one, two = b"\0\3abc", b"\1\0" + b"d" * 256
    assert heard((1, 9, SYN | ACK, b""), (1, 10, ACK, one + two)) == ([b"abc", b"d" * 256], 1)
    assert heard((1, 9, SYN, one)) == ([b"abc"], 1)                                                   # with the first segment
    assert heard(*((1, 50 + i, ACK, one[i:i + 1]) for i in range(5))) == ([b"abc"], 1)               # its start wasn't seen
    end = 2 ** 32 - 3
    assert heard((1, end - 1, SYN, b""), (1, end, ACK, one[:3]), (1, 0, ACK, one[3:])) == ([b"abc"], 1)
    assert heard((1, 10, ACK, one[:3]), (1, 10, ACK, one[:3]), (1, 13, ACK, one[3:])) == ([b"abc"], 1)       # sent again
    assert heard((1, 10, ACK, one[:3]), (1, 20, ACK, one), (1, 25, ACK, one)) == ([b"abc", b"abc"], 1)       # one is missing
    assert heard((1, 10, ACK, one[:3]), (1, 90, SYN, b""), (1, 91, ACK, one)) == ([b"abc"], 1)               # a new connection
    assert heard((1, 10, ACK, one[:3]), (1, 13, FIN | ACK, b"")) == ([], 0) == heard((1, 10, ACK, one[:3]), (1, 13, RST, b""))
    assert heard((1, 10, ACK, one[:3]), (1, 13, ACK, b""), (1, 13, ACK, one[3:])) == ([b"abc"], 1)
    assert heard((1, 13, FIN, b"")) == ([], 0)
    streams = [(i, 10, ACK, one[:3]) for i in range(3)]
    assert heard(*streams, most=3)[1] == 3 and heard(*streams, most=2)[1] == 1                         # it starts over


# ---- numbers, times and addresses in logs ----------------------------------------------------------

def test_numbers_in_logs():
    assert [values.number(v) for v in ("1.5", 2, "nan", "inf", "-1e999", "x", None, 10 ** 400)] == [1.5, 2.0] + [None] * 6
    assert [values.count(v) for v in (0, "7", 2.9, -1, -0.1, 2 ** 62, 2 ** 63, "x")] == [0, 7, 2, None, None, 2 ** 62, None, None]
    assert [values.port(v) for v in (0, "443", 65535, 65536, -1, None)] == [0, 443, 65535, None, None, None]
    assert (values.total(1, None, "2"), values.total(None, "x"), values.total(0), values.total(2 ** 62, 2 ** 62)) == (3, None, 0, None)


def test_times_in_logs():
    first_ms, last = 10 ** 11, values.LAST_TIME
    assert [values.epoch(v) for v in (0, -0.5, first_ms - 1, first_ms, last * 1000 - 1000, last * 1000)] == \
        [0.0, None, first_ms - 1, first_ms / 1000, last - 1, None]
    assert [values.epoch(v) for v in ("1970-01-01T00:00:10Z", " 1970-01-01T01:00:10+01:00 ", "1969-12-31T23:59:59Z", "x", None)] == \
        [10.0, 10.0, None, None, None]


def test_addresses_and_text_in_logs():
    assert [values.address(v) for v in (" 10.0.0.5 ", "FE80::1%eth0", "10.0.0.256", None, "")] == ["10.0.0.5", "fe80::1", None, None, None]
    assert values.shown("a\x1b[2J\u202eb\xe9") == "a\\u001b[2J\\u202eb\xe9"
    assert values.from_json('{"a": "\\ud800x", "b": "\\ud83d\\ude00"}') == {"a": "?x", "b": "\U0001f600"}


# ---- files that begin the same, and searching through one --------------------------------------------

def test_files_that_begin_the_same(tmp_path):
    a, b, chunk = tmp_path / "a", tmp_path / "b", files._CHUNK
    for first, second, which in ((b"xy", b"xy", b), (b"xyz", b"xy", b), (b"xy", b"xyz", a), (b"xy", b"xz", None), (b"xyz", b"xz", None),
                                 (b"xz", b"xyz", None), (b"", b"x", a), (b"", b"", b)):
        for before in (b"", bytes(chunk), bytes(chunk - 1), bytes(chunk + 1)):
            a.write_bytes(before + first)
            b.write_bytes(before + second)
            assert files.contained(a, b) == which, (first, second, len(before))


def test_searching_through_a_file(monkeypatch):
    """Every place is offered once, with the bytes that follow it, wherever the stretches read end."""
    monkeypatch.setattr(buffer, "CHUNK", 8)
    for ends in range(40, 49):
        data = bytes(i % 7 for i in range(ends))
        b, offered = buffer.Buffer(io.BytesIO(data)), []

        def fits(place):
            assert b.data[place:place + 5] == data[b.base + place:b.base + place + 5]
            offered.append(b.base + place)
            return b.base + place == wanted
        wanted, threes = 38, re.compile(rb"(?=\x03)", re.S)
        found = b.search(b.ahead(0, 1), threes, fits, 5)
        assert b.base + found == 38 and offered == [3, 10, 17, 24, 31, 38], ends
        wanted = None
        assert b.search(found + 1, threes, fits, 5) is None and offered[6:] == [45][:ends > 45], ends


# ---- a connection's records in NetFlow ---------------------------------------------------------------

def test_flags_of_every_record_count():
    """A reset or an answer in any one of its records tells what became of a connection."""
    def of(*halves):
        record = lambda back, flags, start: netflow.Record(start, start, "tcp", *(("10.0.0.9", 445, "10.0.0.5", 50000) if back else
                                                                                  ("10.0.0.5", 50000, "10.0.0.9", 445)), 1, 60, flags)
        [flow] = netflow.pair_records([record(back, flags, float(i)) for i, (back, flags) in enumerate(halves)])
        return flow.src, flow.state
    assert of((False, SYN), (False, ACK), (True, SYN | ACK), (True, ACK)) == ("10.0.0.5", "")
    assert of((True, SYN | ACK), (True, FIN), (False, SYN), (False, RST)) == ("10.0.0.5", "")
    assert of((False, SYN), (True, RST | ACK)) == ("10.0.0.5", "refused")
