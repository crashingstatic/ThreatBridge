"""Evidence that is damaged, unusual or can't be read (FIX_PLAN items 11 to 16, D39): what is whole
is read, what isn't is named, and the analyst is asked before going on without a file."""
import gzip
import io
import itertools
import json
import logging
import os
import random
import struct
from collections import Counter

import pytest

import rawbytes
from rawbytes import ACK, FIN, PSH, SYN, T, ethernet, ip4, session, tcp
from test_sources import CAT_LINES, fake_nfdump, in_process, nf_line
from threatbridge import sources
from threatbridge.app import create_app
from threatbridge.backends import MAX_UNREAD, CaseBackend
from threatbridge.config import Config
from threatbridge.model import SourceError, Stopped
from threatbridge.progress import ask_to_skip
from threatbridge.sources import dhcp, finding, pcap, pcapfile
from threatbridge.sources.unread import NoRoom, NotRead, Unread, attempt, named

A, B, SERVER = "10.0.0.5", "10.0.0.77", "10.0.0.9"


def frames(packets):
    return [(t, ethernet(p)) for t, p in packets]


GOOD = frames(session(A, SERVER, 50000, 80, T))


def many(n, first=40000, t=T):
    return [p for i in range(n) for p in frames(session(f"10.0.1.{i % 200 + 1}", SERVER, first + i, 445, t + i))]


def read(*paths, workers=1, dns=None, dhcp_observations=None):
    """(flows, what wasn't read as "file name: what") of the evidence at `paths`."""
    unread = Unread()
    found = sources.find([str(p) for p in paths], unread)
    flows = sources.read(found, dns, workers, None, dhcp_observations, unread=unread)
    return flows, said(unread.items)


def said(items):
    return [str(i._replace(file=os.path.basename(i.file))) for i in items]


def ends(flows):
    return [(f.src, f.sport, f.dst, f.dport) for f in flows]


def config(tmp_path, *paths, **settings):
    return Config(backend="case", case_paths=[str(p) for p in paths], live_dns=False, read_workers=1,
                  exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                  sessions_dir=str(tmp_path / "s"), **settings)


# ---- damaged captures (item 11) ------------------------------------------------------------------

def capture(order, nano, packets, linktype=1):
    """A pcap file in either byte order, in microseconds or nanoseconds."""
    ticks = 10 ** 9 if nano else 10 ** 6
    out = struct.pack(order + "IHHiIII", 0xa1b23c4d if nano else 0xa1b2c3d4, 2, 4, 0, 0, 262144, linktype)
    for t, frame in packets:
        at = round(t * 1e6) * (ticks // 10 ** 6)
        out += struct.pack(order + "IIII", at // ticks, at % ticks, len(frame), len(frame)) + frame
    return out


@pytest.mark.parametrize("order", "<>")
@pytest.mark.parametrize("nano", [False, True])
def test_damage_costs_what_it_touches(tmp_path, order, nano):
    path, packets = tmp_path / "a.pcap", many(60)
    whole = capture(order, nano, packets)
    path.write_bytes(whole)
    expect, nothing = read(path)
    assert len(expect) == 60 and nothing == []
    rng = random.Random(f"{order}{nano}")
    for _ in range(60):
        data = bytearray(whole)
        at = rng.randrange(24, len(data) - 200)
        size = rng.randrange(1, 150)
        if rng.random() < 0.3:
            del data[at:at + size]
        elif rng.random() < 0.5:
            data[at:at + size] = bytes(size)
        else:
            data[at:at + size] = rng.randbytes(size)
        path.write_bytes(data)
        flows, left = read(path)
        lost = {f.sport for f in expect} - {f.sport for f in flows if f.packets == 8}
        assert len(lost) <= 2, (at, size, left)
        packets_read = sum(f.packets for f in flows)
        assert packets_read >= len(packets) - 6 and (packets_read == len(packets) or left or lost), (at, size)


def test_a_damaged_record_is_counted_with_its_size(tmp_path):
    path = tmp_path / "a.pcap"
    starts = rawbytes.pcap(path, many(20))
    data = bytearray(path.read_bytes())
    for n in (40, 90):
        data[starts[n] + 11] = 0x7f                   # its length: 2 GB
    path.write_bytes(data)
    flows, left = read(path)
    lost = starts[41] - starts[40] + starts[91] - starts[90]
    assert len(flows) == 20 and sum(f.packets for f in flows) == 158
    assert left == [f"a.pcap: 2 damaged part(s), {lost} bytes, skipped"]
    with pcap.File(path) as file:                     # and changes nothing about the packet before it
        assert [t for t, _, _ in pcapfile.read(file, {})] == pytest.approx([t for i, (t, _) in enumerate(many(20)) if i not in (40, 90)], abs=1e-6)


def test_gaps_and_steps_in_time_are_no_damage(tmp_path):
    day, packet = 86400, GOOD[0][1]
    for times in ([T + 30 * day * i for i in range(6)],                        # a packet a month
                  [T, T + 1, T + 400 * day, T + 400 * day + 1],                 # a long pause
                  [T, T + 1, T + 2, T - 90 * day, T - 90 * day + 1, T - 90 * day + 2],      # captures appended
                  [5, 6, T, T + 1, T + 2],                                      # a clock set after its start
                  [T, T + 400 * day]):
        rawbytes.pcap(tmp_path / "a.pcap", [(t, packet) for t in times])
        with pcap.File(tmp_path / "a.pcap") as file:
            left = {}
            assert [t for t, _, _ in pcapfile.read(file, left)] == times and left == {}


def test_a_writer_that_gives_no_whole_length(tmp_path):
    path = tmp_path / "a.pcap"
    starts = rawbytes.pcap(path, GOOD)
    data = bytearray(path.read_bytes())
    for start in starts:
        data[start + 12:start + 16] = bytes(4)
    path.write_bytes(data)
    flows, left = read(path)
    assert flows[0].packets == 8 and left == []


def test_junk_at_the_end_of_a_capture(tmp_path):
    path = tmp_path / "a.pcap"
    rawbytes.pcap(path, GOOD)
    path.write_bytes(path.read_bytes() + b"\xff" * 100)
    flows, left = read(path)
    assert flows[0].packets == 8 and left == ["a.pcap: 1 damaged part(s), 100 bytes, skipped"]


def test_captures_of_two_kinds_joined_end_to_end(tmp_path):
    (tmp_path / "a.pcap").write_bytes(capture("<", False, GOOD) + capture(">", True, [
        (t + 5, p) for t, p in session(B, SERVER, 50001, 80, T)], 101))
    flows, left = read(tmp_path / "a.pcap")
    assert ends(flows) == [(A, 50000, SERVER, 80), (B, 50001, SERVER, 80)] and left == []


def test_a_cut_capture_says_so(tmp_path):
    path = tmp_path / "a.pcap"
    starts = rawbytes.pcap(path, GOOD)
    whole = path.read_bytes()
    for cut in (len(whole) - 1, starts[-1] + 7, starts[-1] + 16):
        path.write_bytes(whole[:cut])
        flows, left = read(path)
        assert flows[0].packets == 7 and left == ["a.pcap: the capture is cut off after its last whole packet"]


@pytest.mark.parametrize("workers", [1, 2])
def test_a_capture_that_can_t_be_read_costs_only_itself(tmp_path, workers):
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    (tmp_path / "b.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(4))
    rawbytes.pcap(tmp_path / "c.pcap", many(2), linktype=147)                      # one ThreatBridge doesn't know
    flows, left = read(tmp_path, workers=workers)
    assert ends(flows) == [(A, 50000, SERVER, 80)] and len(left) == 2
    assert left[0].startswith("b.pcap: ") and left[1] == "c.pcap: unsupported link type 147"


def test_a_fault_of_the_reader_costs_the_rest_of_a_capture(tmp_path, monkeypatch, caplog):
    """The packets before it are kept. The log has where a fault was, but not for a file that just can't be read."""
    rawbytes.pcap(tmp_path / "a.pcap", many(3))
    whole, _ = read(tmp_path)
    frames_of = pcap._frames

    def fails(*args):
        yield from itertools.islice(frames_of(*args), 9)
        raise ValueError("no such thing")
    monkeypatch.setattr(pcap, "_frames", fails)
    flows, left = read(tmp_path)
    assert ends(flows) == ends(whole)[:2] and left == ["a.pcap: the rest can't be read (ValueError: no such thing)"]
    caplog.clear()
    assert attempt(lambda path: 1 / 0, "a.pcap").reason == "can't be read (ZeroDivisionError: division by zero)"
    assert [r.exc_info[0] for r in caplog.records] == [ZeroDivisionError]
    caplog.clear()
    assert attempt(open, str(tmp_path / "none")).reason == "can't be read (No such file or directory)"
    quiet = Unread(quiet=True)
    quiet.whole("a.pcap", "empty")
    assert said(quiet.items) == ["a.pcap: empty"] and not caplog.records


def test_a_damaged_block_is_counted_with_its_size(tmp_path):
    path = tmp_path / "a.pcapng"
    rawbytes.pcapng(path, [(round(t * 1e6), f) for t, f in many(20)])
    data = bytearray(path.read_bytes())
    blocks, at = [], 0
    while at < len(data):
        blocks.append((at, size := int.from_bytes(data[at + 4:at + 8], "little")))
        at += size
    lost = [blocks[40], blocks[90]]
    for at, _ in lost:
        data[at + 7] = 0x7f                           # its length: 2 GB
    path.write_bytes(data)
    flows, left = read(path)
    assert sum(f.packets for f in flows) == 158 and left == [f"a.pcapng: 2 damaged part(s), {sum(n for _, n in lost)} bytes, skipped"]


def test_impossible_times_are_dropped(tmp_path):
    rawbytes.pcapng(tmp_path / "a.pcapng", [(round(t * 1e6), f) for t, f in GOOD] + [(0xffffffff << 32, GOOD[0][1])])
    flows, left = read(tmp_path / "a.pcapng")
    assert flows[0].packets == 8 and left == ["a.pcapng: 1 packet(s) with an impossible time"]


def test_a_compressed_capture_cut_short_is_read_as_far_as_it_goes(tmp_path):
    whole = gzip.compress(capture("<", False, many(200)), mtime=0)
    (tmp_path / "a.pcap.gz").write_bytes(whole)
    flows, left = read(tmp_path / "a.pcap.gz")
    assert len(flows) == 200 and left == []
    (tmp_path / "a.pcap.gz").write_bytes(whole[:len(whole) // 2])
    flows, left = read(tmp_path / "a.pcap.gz")
    assert 50 < len(flows) < 150 and "a.pcap.gz: its compressed data is cut off" in left
    (tmp_path / "a.pcap.gz").write_bytes(gzip.compress(capture("<", False, GOOD)) + gzip.compress(
        capture("<", False, many(3))) + bytes(100))                  # two members, then padding
    flows, left = read(tmp_path / "a.pcap.gz")
    assert len(flows) == 4 and left == []


# ---- captures that overlap (item 12) -------------------------------------------------------------

@pytest.mark.parametrize("parallel", [False, True])
def test_two_sensors_on_one_network_give_one_flow_each(tmp_path, monkeypatch, parallel):
    """Eight connections of 10 minutes, a packet a minute, each packet at one sensor or the other: what
    counts for each side is the sensor that saw the most of it."""
    rng, sensors, most = random.Random(3), ([], []), Counter()
    for i in range(8):
        there, back = (A, SERVER, 50000 + i, 445), (SERVER, A, 445, 50000 + i)
        steps = [(0, tcp(*there, SYN)), (0.01, tcp(*back, SYN | ACK)), (0.02, tcp(*there, ACK))]
        steps += [(60 * m, tcp(*(there if m % 2 else back), PSH | ACK, b"data")) for m in range(1, 11)]
        for t, p in steps:
            at = rng.randrange(2)
            sensors[at].append((T + i * 700 + t, ethernet(p)))
            most[i, p[12:16], at] += 1                                                 # its source address
    for name, packets in zip("ab", sensors):
        rawbytes.pcap(tmp_path / f"{name}.pcap", sorted(packets, key=lambda p: p[0]))
    if parallel:
        monkeypatch.setattr(pcap, "in_order", in_process)
    flows, _ = read(tmp_path, workers=2 if parallel else 1)
    sides = {p[1] for p in most}
    assert [(f.sport, f.packets) for f in flows] == [(50000 + i, sum(max(most[i, s, 0], most[i, s, 1]) for s in sides)) for i in range(8)]
    assert len(sides) == 2


def test_one_wrong_time_moves_no_other_packet(tmp_path):
    # A packet stamped a year ahead in one of two captures that overlap.
    a, b = GOOD[::2], GOOD[1::2]
    a = [a[0], (T + 365 * 86400, ethernet(tcp(B, SERVER, 1, 2, SYN))), *a[1:]]
    rawbytes.pcapng(tmp_path / "a.pcapng", [(round(t * 1e6), f) for t, f in a])
    rawbytes.pcap(tmp_path / "b.pcap", b)
    flows, _ = read(tmp_path)
    assert [(f.sport, f.packets) for f in flows] == [(50000, 8), (1, 1)]


def test_no_room_for_temporary_files_stops_the_case(tmp_path, monkeypatch):
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    rawbytes.pcap(tmp_path / "b.pcap", many(2))
    monkeypatch.setattr(pcap, "in_order", in_process)

    def full(**_):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(pcap.tempfile, "mkstemp", full)
    with pytest.raises(NoRoom, match="can't write temporary files in .*No space left on device.*TMPDIR"):
        read(tmp_path, workers=2)


# ---- frames that carry no IP, and DNS over TCP (item 13) -----------------------------------------

def test_what_isnt_ip_is_counted_by_kind(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="threatbridge")
    odd = [ethernet(b"\0" * 46, ethertype=kind) for kind in (0x88e5, 0x8137, 0x8137, 0x1234, 0x0806, 0x88cc, 0x0806)]
    rawbytes.pcap(tmp_path / "a.pcap", GOOD + [(T + 1, f) for f in odd])
    flows, left = read(tmp_path / "a.pcap")
    assert flows[0].packets == 8 and sorted(left) == [
        "a.pcap: 1 frame(s) that aren't IP: MACsec (encrypted)", "a.pcap: 1 frame(s) that aren't IP: type 0x1234",
        "a.pcap: 2 frame(s) that aren't IP: IPX"]                    # ARP and LLDP: nothing the map would show
    assert "a.pcap: 2 frame(s) of ARP" in caplog.text and "a.pcap: 1 frame(s) of LLDP" in caplog.text


def answer(name, *ips):
    question = b"".join(bytes([len(p)]) + p for p in name.encode().split(b".")) + b"\0\0\1\0\1"
    body = b"\0\7\x81\x80\0\1" + struct.pack("!H", len(ips)) + bytes(4) + question + b"".join(
        b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes(map(int, ip.split("."))) for ip in ips)
    return struct.pack("!H", len(body)) + body


def segment(seq, payload, flags=PSH | ACK, ports=(53, 40000)):
    head = struct.pack("!HHIIHHHH", *ports, seq & 0xffffffff, 1, 5 << 12 | flags, 65535, 0, 0)
    return ethernet(ip4("10.0.0.1", A, 6, head + payload))


@pytest.mark.parametrize("start", [1000, 2 ** 32 - 20])
def test_dns_over_tcp(tmp_path, start):
    first, second = answer("one.example", "192.0.2.1", "192.0.2.2"), answer("two.example", "192.0.2.3")
    data, seq = first + second, start + 1
    packets = [segment(start, b"", SYN | ACK), segment(seq, data[:2]), segment(seq + 2, data[2:40]),
               segment(seq + 2, data[2:40]),                          # sent again
               segment(seq + 40, data[40:]), segment(seq + len(data), b"", FIN | ACK)]
    rawbytes.pcap(tmp_path / "a.pcap", [(T + i, p) for i, p in enumerate(packets)])
    dns = {}
    read(tmp_path / "a.pcap", dns=dns)
    assert dns == {"one.example": {"192.0.2.1": [T + 4, T + 4], "192.0.2.2": [T + 4, T + 4]},
                   "two.example": {"192.0.2.3": [T + 4, T + 4]}}
    # With a segment missing, what follows it is read from the next message that starts a segment.
    rawbytes.pcap(tmp_path / "a.pcap", [(T, segment(seq, first[:20])), (T + 1, segment(seq + len(first), second))])
    dns = {}
    read(tmp_path / "a.pcap", dns=dns)
    assert set(dns) == {"two.example"}
    # Two clients asking at once; and what isn't from a DNS server's port is nobody's answer.
    rawbytes.pcap(tmp_path / "a.pcap", [(T, segment(seq, first[:20])), (T + 1, segment(seq + 9, second[:20], ports=(53, 40001))),
                                        (T + 2, segment(seq + 20, first[20:])), (T + 3, segment(seq + 29, second[20:], ports=(53, 40001))),
                                        (T + 4, segment(seq, answer("three.example", "192.0.2.4"), ports=(8053, 40002)))])
    dns = {}
    read(tmp_path / "a.pcap", dns=dns)
    assert set(dns) == {"one.example", "two.example"}


# ---- which files are read (item 14) --------------------------------------------------------------

def test_what_is_in_a_folder_and_isnt_read_is_listed(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    rawbytes.pcap(d / "a.pcap", GOOD)
    (d / "notes.txt").write_text("to do")
    (d / "b.pcap").write_bytes(b"")
    (d / "c.pcap.xz").write_bytes(b"\xfd7zXZ\0" + bytes(50))
    (d / "d.zip").write_bytes(b"PK\3\4" + bytes(50))
    (d / "e.tar").write_bytes(bytes(257) + b"ustar" + bytes(300))
    (d / "nfcapd.202405011200").write_bytes(gzip.compress(b"\x0c\xa5" + bytes(300)))
    (d / "nfcapd.current.77").write_bytes(b"\x0c\xa5" + bytes(300))
    (d / "conn.log").write_text("garbage\n")
    os.symlink(d / "gone.pcap", d / "f.pcap")
    os.mkfifo(d / "pipe")
    unread = Unread()
    assert sources.find([d], unread)["pcap"] == [str(d / "a.pcap")]
    assert {os.path.basename(i.file): (i.reason, i.ask) for i in unread.items} == {
        "notes.txt": (finding.UNKNOWN, False), "b.pcap": ("empty", True),
        "c.pcap.xz": ("a xz archive: unpack it first", True), "d.zip": ("a zip archive: unpack it first", True),
        "e.tar": ("a tar archive: unpack it first", True),
        "nfcapd.202405011200": ("a compressed nfcapd file: unpack it first", True),
        "nfcapd.current.77": ("nfcapd is still being written to; use the files it has already rotated", False),
        "conn.log": (finding.UNKNOWN, True), "f.pcap": ("a link to nothing", True),
        "pipe": ("a pipe, socket or device, not a file", True)}
    assert all(i.whole for i in unread.items)


def test_a_file_named_itself_is_always_asked_about(tmp_path):
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    (tmp_path / "notes.txt").write_text("to do")
    unread = Unread()
    sources.find([tmp_path / "a.pcap", tmp_path / "notes.txt"], unread)
    assert [(i.reason, i.ask) for i in unread.items] == [(finding.UNKNOWN, True)]
    with pytest.raises(SourceError, match="missing.pcap: no such file or directory"):       # a slip, not evidence
        sources.find([tmp_path / "a.pcap", tmp_path / "missing.pcap"], unread)


def test_a_folder_or_file_that_cant_be_opened_is_named(tmp_path, monkeypatch):
    d = tmp_path / "case"
    (d / "locked").mkdir(parents=True)
    rawbytes.pcap(d / "a.pcap", GOOD)
    rawbytes.pcap(d / "b.pcap", many(2))
    real_scan, real_open = os.scandir, open

    def scandir(path):
        if str(path).endswith("locked"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_scan(path)

    def opening(path, *args, **kwargs):
        if str(path).endswith("b.pcap"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)
    monkeypatch.setattr(os, "scandir", scandir)
    monkeypatch.setattr("builtins.open", opening)
    unread = Unread()
    sources.find([d], unread)
    assert sorted((os.path.basename(i.file), i.reason, i.ask) for i in unread.items) == [
        ("b.pcap", "can't be opened (Permission denied)", True), ("locked", "can't be read (Permission denied)", True)]


def test_linked_folders_are_read_once(tmp_path):
    outside, d = tmp_path / "outside", tmp_path / "case"
    outside.mkdir()
    d.mkdir()
    rawbytes.pcap(outside / "a.pcap", GOOD)
    os.symlink(outside, d / "linked")
    os.symlink(outside, d / "linked again")
    os.symlink(d, d / "loop")
    flows, left = read(d)
    assert ends(flows) == [(A, 50000, SERVER, 80)] and left == []


def test_copies_are_read_once(tmp_path):
    line = {"id.orig_h": A, "id.orig_p": 50000, "id.resp_h": SERVER, "id.resp_p": 445, "proto": "tcp", "conn_state": "SF"}
    log = "".join(json.dumps({"ts": T + i, **line, "note": "x" * 90}) + "\n" for i in range(100)).encode()
    (tmp_path / "conn.log").write_bytes(log)
    (tmp_path / "conn.log.gz").write_bytes(gzip.compress(log))
    rawbytes.pcap(tmp_path / "a.pcap", many(100, t=T + 1000))
    whole = (tmp_path / "a.pcap").read_bytes()
    (tmp_path / "early.pcap").write_bytes(whole[:len(whole) // 2])            # copied while it was written
    (tmp_path / "other.pcap").write_bytes(whole[:-1] + b"\1")                 # the same size, but not the same
    unread = Unread()
    found = sources.find([tmp_path], unread)
    assert [os.path.basename(p) for p in found["zeek"] + found["pcap"]] == ["conn.log", "a.pcap", "other.pcap"]
    assert sorted(said(unread.items)) == [f"conn.log.gz: a copy of {tmp_path / 'conn.log'}, which is read",
                                          f"early.pcap: a copy of {tmp_path / 'a.pcap'}, which is read"]
    assert not unread.to_ask()


def test_logs_in_utf_16(tmp_path):
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    log = "\t\tMicrosoft DHCP Service Activity Log\r\n\r\nID,Date,Time,Description,IP Address,Host Name,MAC Address\r\n" \
          "10,05/01/24,12:00:00,Assign,10.0.0.5,ws01,001122334455\r\n"
    event = {"Event": {"System": {"EventID": 4624, "Computer": "FS01", "TimeCreated": {
        "#attributes": {"SystemTime": "2024-05-01T12:00:00Z"}}}, "EventData": {
            "LogonType": 3, "IpAddress": A, "TargetUserName": "alice"}}}
    for encoding in ("utf-16", "utf-16-le", "utf-8-sig"):
        (tmp_path / "DhcpSrvLog-Wed.log").write_bytes(log.encode(encoding))
        (tmp_path / "Security.jsonl").write_bytes((json.dumps(event) + "\r\n").encode(encoding))
        found = sources.find([tmp_path], Unread())
        assert len(found["dhcp"]) == len(found["events"]) == 1, encoding
        observations, claims = [], []
        sources.read(found, dhcp_observations=observations, logon_claims=claims)
        assert [(o[0], o[1], o[2], o[3]) for o in observations] == [(A, "00:11:22:33:44:55", "ws01", T)], encoding
        assert [c[3] for c in claims] == ["alice"], encoding


LEASES6 = r'''# The format of this file is documented in the dhcpd.leases(5) manual page.
server-duid "\000\001\000\001\036\304\276\014\010\000'\221^B";

ia-na "\001\000\000\000\000\001\000\001\036\304\276\014\000\021\"3DU" {
  cltt 3 2024/05/01 08:00:00;
  iaaddr 2001:db8::5 {
    binding state active;
    preferred-life 3600;
    max-life 7200;
    ends 3 2024/05/01 20:00:00;
  }
}
ia-na "\002\000\000\000\000\003\000\001fw\210\231\252\273" {
  cltt 3 2024/05/01 09:00:00;
  iaaddr 2001:db8::6 {
    binding state expired;
    ends 3 2024/05/01 10:00:00;
  }
  iaaddr 2001:db8::7 {
    binding state active;
    ends 3 2024/05/01 21:00:00;
  }
}
ia-na "\003\000\000\000\000\004abcdefghijklmnop" {
  cltt 3 2024/05/01 09:00:00;
  iaaddr 2001:db8::8 {
    binding state active;
    ends 3 2024/05/01 21:00:00;
  }
}
'''


def test_ipv6_leases(tmp_path):
    left = {}
    assert dhcp.read_isc(LEASES6, left) == [
        ("2001:db8::5", "00:11:22:33:44:55", None, T - 4 * 3600, T + 8 * 3600, "assign"),
        ("2001:db8::6", "66:77:88:99:aa:bb", None, T - 2 * 3600, None, "release"),
        ("2001:db8::7", "66:77:88:99:aa:bb", None, T - 3 * 3600, T + 9 * 3600, "assign")]
    assert left == {dhcp.UNKNOWN_CLIENT: 1}                                   # identified by a UUID
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    (tmp_path / "dhcpd6.leases").write_text(LEASES6.split("\n", 1)[1])        # told without its first line
    observations = []
    _, unread = read(tmp_path, dhcp_observations=observations)
    assert len(observations) == 3 and unread == [f"dhcpd6.leases: 1 {dhcp.UNKNOWN_CLIENT}"]


# ---- bad lines and files (item 15) ---------------------------------------------------------------

def test_bad_lines_are_counted(tmp_path):
    conn = {"ts": T, "id.orig_h": A, "id.orig_p": 50000, "id.resp_h": SERVER, "id.resp_p": 445, "proto": "tcp"}
    (tmp_path / "conn.log").write_text("".join(json.dumps(r) + "\n" for r in (
        {**conn, "conn_state": "SF"}, {**conn, "ts": float("nan")}, {**conn, "id.resp_p": 1e99}, {**conn, "ts": T * 1000,
         "id.orig_p": 50001, "orig_pkts": 1e300, "duration": -5})) + "{cut")
    (tmp_path / "dhcpd.leases").write_text("lease 10.0.0.7 {\n  starts epoch x;\n  hardware ethernet 00:11:22:33:44:55;\n}\n"
                                           "lease 10.0.0.8 {\n  starts 3 2024/05/01 08:00:00;\n")
    (tmp_path / "DhcpSrvLog-Wed.log").write_text("\t\tMicrosoft DHCP Service Activity Log\n\nID,Date,Time,\n"
                                                 "10,13/45/24,12:00:00,Assign,10.0.0.5,ws01,001122334455\n10,x\n")
    flows, left = read(tmp_path, dhcp_observations=[])
    assert [(f.sport, f.start, f.end, f.packets) for f in flows] == [(50000, T, T, None), (50001, T, T, None)]
    assert sorted(left) == ["DhcpSrvLog-Wed.log: 2 line(s) that can't be read",
                            "conn.log: 1 line(s) that can't be read",
                            "conn.log: 2 record(s) without addresses, a time, a protocol or its ports",
                            "dhcpd.leases: 2 lease(s) without an address, a start or an end that can be read"]


def test_what_nfdump_couldnt_read_is_told(tmp_path, monkeypatch):
    fake_nfdump(tmp_path, monkeypatch, CAT_LINES + 'cat "$arg.err" >&2\nexit $(cat "$arg.rc")\n')
    d = tmp_path / "case"
    d.mkdir()

    def nfcapd(name, lines, err="", rc=0):
        (d / name).write_bytes(b"\x0c\xa5" + name.encode())
        for kind, text in (("lines", lines), ("err", err), ("rc", str(rc))):
            (d / f"{name}.{kind}").write_text(text)
    good = nf_line(T, T + 1, 50000) + "\n"
    nfcapd("nfcapd.1", good + "\n1|2|3\n" + "4|5|6\n" + good.replace("50000", "50004"))
    nfcapd("nfcapd.2", "No matching flows\n")
    nfcapd("nfcapd.3", nf_line(T + 9, T + 10, 50001) + "\n", "Skip unknown record type 99\n")
    nfcapd("nfcapd.4", nf_line(T + 19, T + 20, 50002) + "\n" + nf_line(T + 21, T + 22, 50003) + "\n", "Short read\n", 255)
    nfcapd("nfcapd.5", "", "Open file failed\n", 1)
    unread = Unread()
    flows = sources.read({"pcap": [], "nfcapd": [str(d / f"nfcapd.{i}") for i in range(1, 6)]}, unread=unread)
    assert [f.sport for f in flows] == [50000, 50004, 50001, 50002, 50003]
    assert [(os.path.basename(i.file), i.reason, i.count, i.whole) for i in unread.items] == [
        ("nfcapd.1", "record(s) that nfdump printed can't be read", 2, False),
        ("nfcapd.3", "nfdump says: Skip unknown record type 99", None, False),
        ("nfcapd.4", "nfdump failed: Short read; the 2 record(s) before that are read", None, False),
        ("nfcapd.5", "nfdump failed: Open file failed", None, True)]


# ---- a case tells, and asks (item 16) ------------------------------------------------------------

@pytest.fixture
def folder(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    rawbytes.pcap(d / "a.pcap", GOOD)
    return d


def test_the_case_asks_before_it_goes_on_without_a_file(tmp_path, folder):
    (folder / "b.pcap").write_bytes(b"")                                                 # found while looking
    (folder / "c.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 4)                      # while reading
    (folder / "notes.txt").write_text("to do")
    asked = []
    case = CaseBackend(config(tmp_path, folder), go_on=lambda text: asked.append(text) or True)
    assert asked == [f"  {folder / 'b.pcap'}: empty", f"  {folder / 'c.pcap'}: not a readable pcap file"]
    assert case.summary()["flows"] == 1 and case.summary()["unread"] == {"files": 3, "in_part": 0, "total": 3, "list": [
        {"file": str(folder / "b.pcap"), "reason": "empty", "count": None, "whole": True},
        {"file": str(folder / "notes.txt"), "reason": finding.UNKNOWN, "count": None, "whole": True},
        {"file": str(folder / "c.pcap"), "reason": "not a readable pcap file", "count": None, "whole": True}]}
    for said_no in (1, 2):
        answers = [True] * (said_no - 1) + [False]
        with pytest.raises(Stopped):
            CaseBackend(config(tmp_path, folder), go_on=lambda text: answers.pop(0))
        assert not answers


def test_with_nobody_to_ask_a_file_that_cant_be_read_stops_the_case(tmp_path, folder):
    (folder / "b.pcap").write_bytes(b"")
    with pytest.raises(SourceError, match=r"(?s)b\.pcap: empty\n--skip-unreadable \(TB_SKIP_UNREADABLE=1\) goes on without it"):
        CaseBackend(config(tmp_path, folder))
    case = CaseBackend(config(tmp_path, folder, skip_unreadable=True))
    assert case.summary()["unread"]["files"] == 1


def test_damaged_parts_are_told_not_asked(tmp_path, folder):
    path = folder / "a.pcap"
    path.write_bytes(path.read_bytes()[:-3])
    c = create_app(config(tmp_path, folder), CaseBackend(config(tmp_path, folder))).test_client()
    assert c.get("/api/config").get_json()["case"]["unread"] == {"files": 0, "in_part": 1, "total": 1, "list": [
        {"file": str(path), "reason": "the capture is cut off after its last whole packet", "count": None, "whole": False}]}


def test_a_reopened_case_keeps_the_list_and_asks_only_about_what_is_new(tmp_path, folder):
    (folder / "b.pcap").write_bytes(b"")
    (folder / "c.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 4)
    rawbytes.pcap(folder / "e.pcap", [*GOOD, (T + 1, ethernet(b"\0" * 46, ethertype=0x8137))])
    asked, cfg = [], config(tmp_path, folder, case_db=str(tmp_path / "case.db"))
    first = CaseBackend(cfg, go_on=lambda text: asked.append(text) or True).summary()["unread"]
    assert len(asked) == 2
    again = CaseBackend(cfg, go_on=lambda text: asked.append(text) or True).summary()["unread"]
    assert len(asked) == 2 and again == first and [i["count"] for i in first["list"] if i["count"]] == [1]
    (folder / "b.pcap").unlink()
    (folder / "d.pcap").write_bytes(b"")
    third = CaseBackend(cfg, go_on=lambda text: asked.append(text) or True).summary()["unread"]
    assert asked[2:] == [f"  {folder / 'd.pcap'}: empty"]
    assert {os.path.basename(i["file"]) for i in third["list"]} == {"c.pcap", "d.pcap", "e.pcap"}


def test_installing_nfdump_reads_the_files_it_was_missing_for(tmp_path, folder, monkeypatch):
    (folder / "nfcapd.202405011200").write_bytes(b"\x0c\xa5" + bytes(10))
    monkeypatch.setenv("TB_NFDUMP", str(tmp_path / "nfdump"))
    cfg = config(tmp_path, folder, case_db=str(tmp_path / "case.db"), skip_unreadable=True)
    case = CaseBackend(cfg).summary()
    assert case["flows"] == 1 and case["unread"]["list"][0]["reason"].startswith("nfdump not found: install nfdump")
    fake_nfdump(tmp_path, monkeypatch, f"echo '{nf_line(T, T + 1, 50007)}'\n")
    case = CaseBackend(cfg).summary()
    assert case["flows"] == 2 and case["unread"]["total"] == 0


def test_a_case_nothing_can_be_read_of_is_an_error(tmp_path, folder):
    (folder / "a.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 4)
    with pytest.raises(SourceError, match=r"(?s)no captures, NetFlow or connection logs can be read:\n.*a\.pcap: not a readable"):
        CaseBackend(config(tmp_path, folder, skip_unreadable=True))
    (folder / "a.pcap").write_bytes(b"")
    with pytest.raises(SourceError, match=r"(?s)no pcap, pcapng, nfcapd or Zeek conn log files found in: .*Not read:\n.*a\.pcap: empty"):
        CaseBackend(config(tmp_path, folder, skip_unreadable=True))


def test_the_list_is_kept_whole_and_sent_in_part(tmp_path, folder):
    for i in range(MAX_UNREAD + 5):
        (folder / f"note{i:04}.txt").write_text("x")
    unread = CaseBackend(config(tmp_path, folder)).summary()["unread"]
    assert (unread["files"], unread["total"], len(unread["list"])) == (MAX_UNREAD + 5, MAX_UNREAD + 5, MAX_UNREAD)


def test_the_question(monkeypatch):
    out, prompts, answers = io.StringIO(), [], ["y", "", "no", " YES "]

    def answer_next(prompt):
        prompts.append(prompt)
        return answers.pop(0)
    assert [ask_to_skip("  b.pcap: empty", out, answer_next) for _ in range(4)] == [True, False, False, True]
    assert out.getvalue().startswith("\nNot read:\n  b.pcap: empty\n") and prompts[0] == "Go on without this evidence? [y/N] "


def test_files_with_one_reason_are_named_together():
    items = [NotRead(f"nfcapd.{i}", "nfdump not found", None, True, True) for i in range(500)]
    items += [NotRead(f"{i}.pcap", f"reason {i}", None, True, True) for i in range(12)]
    lines = named(items).split("\n")
    assert lines[0] == "  500 files, nfcapd.0 and others: nfdump not found"
    assert lines[1] == "  0.pcap: reason 0" and len(lines) == 11 and lines[-1] == "  and 3 more"
