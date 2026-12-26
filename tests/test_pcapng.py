"""pcapng captures (ING-6): every interface with its own link type and clock, both byte orders,
several sections, the blocks that carry packets and those that don't, and damaged files. The
files are written byte by byte (evidence.pcapng_section), not with the reader's library."""
import dataclasses
import io
import logging
import os
import shutil
import struct
import subprocess

import pytest

from evidence import (ACK, FIN, PSH, SYN, pcapng_block, pcapng_section, tcp, udp, write_pcap, write_pcapng)
from threatbridge import sources
from threatbridge.model import SourceError
from threatbridge.sources import pcap, pcapng

T = 1_714_564_800.0
C, S, D = "10.0.0.5", "10.0.0.9", "10.0.0.53"
ETHERNET, RAW, WIFI = 1, 101, 105


def handshake(c=C, s=S, cport=50000, sport=445, t=T):
    return [(t + 0.000, tcp(c, s, cport, sport, SYN)), (t + 0.001, tcp(s, c, sport, cport, SYN | ACK)),
            (t + 0.002, tcp(c, s, cport, sport, ACK)), (t + 0.003, tcp(c, s, cport, sport, PSH | ACK, b"x" * 100)),
            (t + 0.004, tcp(s, c, sport, cport, FIN | ACK)), (t + 0.005, tcp(c, s, cport, sport, FIN | ACK))]


def read(*paths, workers=1):
    return sources.read(sources.find([str(p) for p in paths]), workers=workers)


def without_source(flows):
    return [dataclasses.replace(f, source="") for f in flows]


def conn(flows, dport):
    [f] = [f for f in flows if f.dport == dport]
    return f


def test_a_pcapng_gives_the_flows_its_pcap_gives(tmp_path):
    packets = handshake() + handshake(cport=50001, t=T + 5) + [(T + 9, udp(C, D, 53000, 53, b"q" * 30))]
    write_pcap(tmp_path / "a.pcap", packets)
    write_pcapng(tmp_path / "a.pcapng", packets)
    pcapng = read(tmp_path / "a.pcapng")
    assert len(pcapng) == 3 and without_source(pcapng) == without_source(read(tmp_path / "a.pcap"))
    assert {f.source for f in pcapng} == {str(tmp_path / "a.pcapng")}


def test_each_interface_has_its_own_link_type_and_clock(tmp_path):
    # Ethernet in microseconds; raw IP in nanoseconds, from an offset; raw IP in 1/1024 s.
    interfaces = [(ETHERNET, None, None), (RAW, 9, 1_700_000_000), (RAW, 0x8A, None)]
    blocks = [("epb", 0, ts, p) for ts, p in handshake(t=T)]
    blocks += [("epb", 1, ts, p) for ts, p in handshake(cport=50001, sport=22, t=T + 1.123456789)]
    blocks += [("epb", 2, ts, p) for ts, p in handshake(cport=50002, sport=3389, t=T + 2.5)]
    (tmp_path / "three.pcapng").write_bytes(pcapng_section("<", interfaces, sorted(blocks, key=lambda b: b[2])))
    flows = read(tmp_path / "three.pcapng")
    assert [(f.dport, f.packets) for f in flows] == [(445, 6), (22, 6), (3389, 6)]
    assert conn(flows, 445).start == T
    assert conn(flows, 22).start == pytest.approx(T + 1.123456789, abs=1e-6)
    assert conn(flows, 3389).start == T + 2.5                   # exact in 1/1024 s


def test_sections_in_both_byte_orders_each_number_their_interfaces(tmp_path):
    # Interface 0 is Ethernet in the first (big-endian) section and raw IP in the second.
    first = pcapng_section(">", [(ETHERNET, None, None)], [("epb", 0, ts, p) for ts, p in handshake()])
    second = pcapng_section("<", [(RAW, 6, None)], [("epb", 0, ts, p) for ts, p in handshake(cport=50001, t=T + 10)])
    (tmp_path / "two.pcapng").write_bytes(first + second)
    flows = read(tmp_path / "two.pcapng")
    assert [(f.sport, f.start, f.packets) for f in flows] == [(50000, T, 6), (50001, T + 10, 6)]


def test_blocks_that_carry_no_timed_packet(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="threatbridge.sources")
    p = handshake()
    blocks = [("block", 4, b"\0" * 4),                           # name resolution
              ("epb", 0, *p[0]), ("opb", 0, *p[1]),              # an obsolete packet block counts
              ("spb", 0, p[2][1]),                               # no timestamp: left out
              ("block", 0x00000BAD, b"custom data"),             # custom block
              ("epb", 7, T + 0.0025, p[2][1]),                   # an interface never described
              *[("epb", 0, ts, pkt) for ts, pkt in p[3:]],
              ("block", 5, b"\0" * 16)]                          # interface statistics
    path = tmp_path / "blocks.pcapng"
    path.write_bytes(pcapng_section("<", [(ETHERNET, None, None)], blocks))
    [f] = read(path)
    assert (f.src, f.dst, f.packets) == (C, S, 5)
    logs = [r.getMessage() for r in caplog.records]
    assert f"{path}: 1 packet(s) without a timestamp (pcapng simple packet blocks)" in logs
    assert f"{path}: 1 packet(s) of an interface the file doesn't describe" in logs
    assert f"{path}: 5 packets" in logs


def test_a_cut_off_pcapng_keeps_what_came_before(tmp_path, caplog):
    data = pcapng_section("<", [(ETHERNET, None, None)], [("epb", 0, ts, p) for ts, p in handshake()])
    path = tmp_path / "cut.pcapng"
    path.write_bytes(data[:-10])                                 # the last block cut short
    [f] = read(path)
    assert f.packets == 5
    assert f"{path}: the capture is cut off after its last whole packet" in caplog.text


def test_a_damaged_pcapng_costs_only_the_damaged_block(tmp_path, caplog):
    good = pcapng_section("<", [(ETHERNET, None, None)], [("epb", 0, ts, p) for ts, p in handshake()])
    rest = pcapng_section("<", [(ETHERNET, None, None)],
                          [("epb", 0, ts, p) for ts, p in handshake(cport=50001, t=T + 10)])
    for damage in (b"\x06\0\0\0\x0d\0\0\0" + b"\0" * 8,             # a block 13 bytes long
                   pcapng_block("<", 6, b"\0" * 24)[:-4] + b"\x99\0\0\0"):   # lengths disagree
        path = tmp_path / "damaged.pcapng"
        path.write_bytes(good + damage + rest)
        caplog.clear()
        assert [(f.sport, f.packets) for f in read(path)] == [(50000, 6), (50001, 6)]
        assert f"{path}: 1 damaged part(s), {len(damage)} bytes, skipped" in caplog.text


HEADER = pcapng_section("<", [], [])
FRAME = b"\x45" + b"\0" * 19


def interface(order="<", options=b"", linktype=RAW):
    return pcapng_block(order, 1, struct.pack(order + "HHI", linktype, 0, 0) + options)


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


def packet(ticks, number=0, frame=FRAME):
    return pcapng_block("<", 6, struct.pack("<IIIII", number, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame)


def packets(*blocks):
    left = {}
    return [(t, linktype, frame) for t, linktype, frame in pcapng.read(io.BytesIO(b"".join(blocks)), left)], left


def test_an_interface_s_clock_after_its_other_options():
    # As Wireshark writes them: a name and a description first, the first of a kind counts, and what
    # follows the end of the options isn't one.
    options = option(2, b"eth0") + option(3, b"the uplink") + option(9, b"\x03") + option(9, b"\x09") + \
        option(14, struct.pack("<q", -5)) + option(0, b"") + option(9, b"\x01")
    assert packets(HEADER, interface(options=options), packet(12_500)) == ([(7.5, RAW, FRAME)], {})
    # Options that reach the end of the block without an end of their own, one of them the wrong size.
    assert packets(HEADER, interface(options=option(14, b"\1\0\0\0") + option(9, b"\0")), packet(9)) == ([(9.0, RAW, FRAME)], {})


def test_an_obsolete_packet_block_that_says_how_many_were_dropped():
    old = pcapng_block("<", 2, struct.pack("<HHIIII", 1, 0xFFFF, 0, 3_000_000, 20, 20) + FRAME)
    assert packets(HEADER, interface(linktype=ETHERNET), interface(), old) == ([(3.0, RAW, FRAME)], {})


def test_a_block_that_says_too_much_costs_only_itself():
    """Whole blocks, so nothing is looked for: what they say doesn't fit in them."""
    short = pcapng_block("<", 6, struct.pack("<IIII", 0, 0, 1, 0))
    longer = pcapng_block("<", 6, struct.pack("<IIIII", 0, 0, 1, len(FRAME) + 1, 60) + FRAME)
    found, left = packets(HEADER, interface(), pcapng_block("<", 1, b"\0" * 4), short, longer, packet(1_000_000),
                          packet(2_000_000, 1), packet(3_000_000, 2), packet(4_000_000, frame=b""))
    assert found == [(1.0, RAW, FRAME), (4.0, RAW, b"")]
    assert left == {"damaged interface description(s)": 1, "damaged packet block(s)": 2,
                    "packet(s) of an interface the file doesn't describe": 2}


def test_a_later_section_of_another_version():
    other = pcapng_section("<", [], [], version=2)
    assert packets(HEADER, other, interface(), packet(1_000_000), other) == \
        ([(1.0, RAW, FRAME)], {"section(s) of pcapng version 2": 2})


@pytest.mark.parametrize("damage,why", [
    (b"\x06\0\0\0\x08\0\0\0" + b"\0" * 8, 16),                  # shorter than any block
    (b"\x06\0\0\0\x04\0\0\x04" + b"\0" * 24, 32),               # longer than any
    (HEADER[:4] + struct.pack("<I", 20) + HEADER[8:20], 20),   # a section's header without room for one
])
def test_damage_of_each_kind_and_two_places(damage, why):
    good = interface(), packet(1_000_000)
    found, left = packets(HEADER, *good, damage, packet(2_000_000), damage, packet(3_000_000), damage)
    assert [t for t, _, _ in found] == [1.0, 2.0, 3.0]
    assert left == {f"damaged part(s), {3 * why} bytes, skipped": 3}


@pytest.mark.parametrize("cut", range(1, 52))
def test_a_file_cut_anywhere_in_its_last_block(cut):
    found, left = packets(HEADER, interface(), packet(1_000_000), packet(2_000_000)[:-cut])
    assert [t for t, _, _ in found] == [1.0] and left == {"the capture is cut off after its last whole packet": None}


@pytest.mark.parametrize("data, why", [
    (b"\x0a\x0d\x0d\x0a" + b"\0" * 28, "unknown byte order"),
    (pcapng_section("<", [], [], version=2), "pcapng version 2"),
    (b"\x0a\x0d\x0d\x0a\x0d\0\0\0\x4d\x3c\x2b\x1a" + b"\0" * 16, "block length 13"),
    (pcapng_section("<", [], [])[:20], "cut off in its section header"),
])
def test_files_that_are_not_readable_pcapng(tmp_path, data, why):
    path = tmp_path / "bad.pcapng"
    path.write_bytes(data)
    with pytest.raises(SourceError, match=f"bad.pcapng: not a readable pcapng file .*{why}"):
        read(path)


def test_interfaces_of_a_link_type_not_decoded(tmp_path, caplog):
    wifi = [("epb", 0, T + 1, b"\x80\0" + b"\0" * 30)] * 3      # 802.11 frames: no decoder
    path = tmp_path / "mixed.pcapng"
    path.write_bytes(pcapng_section("<", [(WIFI, None, None), (ETHERNET, None, None)],
                                    wifi + [("epb", 1, ts, p) for ts, p in handshake(t=T + 2)]))
    [f] = read(path)
    assert f.packets == 6
    assert f"{path}: 3 packet(s) of link type 105, which isn't supported" in caplog.text
    only = tmp_path / "wifi.pcapng"
    only.write_bytes(pcapng_section("<", [(WIFI, None, None)], wifi))
    with pytest.raises(SourceError, match="wifi.pcapng: unsupported link type 105"):
        read(only)


def test_rotated_pcapng_files_in_worker_processes(tmp_path):
    # One connection across two files, named against capture order; read one at a time and in
    # worker processes: the same single flow.
    p = handshake()
    write_pcapng(tmp_path / "b.pcapng", p[:3])
    write_pcapng(tmp_path / "a.pcapng", p[3:], resol=9)
    one = read(tmp_path, workers=1)
    assert [(f.sport, f.packets, f.source) for f in one] == [(50000, 6, str(tmp_path / "b.pcapng"))]
    assert read(tmp_path, workers=2) == one


def test_first_timestamp_orders_pcapng_with_pcap(tmp_path):
    write_pcap(tmp_path / "late.pcap", handshake(t=T + 100))
    write_pcapng(tmp_path / "early.pcapng", handshake())
    assert pcap._first_timestamp(str(tmp_path / "early.pcapng")) == T
    assert sorted([str(tmp_path / "late.pcap"), str(tmp_path / "early.pcapng")],
                  key=pcap._first_timestamp)[0].endswith("early.pcapng")


# CI installs Wireshark's command-line tools, so there a missing one fails the test instead of
# skipping it.
@pytest.mark.skipif(not (shutil.which("mergecap") and shutil.which("editcap")) and not os.environ.get("CI"),
                    reason="Wireshark's mergecap and editcap not installed")
def test_pcapng_written_by_wireshark(tmp_path):
    # editcap turns a pcap into pcapng; mergecap merges captures of two link types (Ethernet in
    # microseconds, raw IP in nanoseconds) into one pcapng with an interface for each.
    write_pcap(tmp_path / "eth.pcap", handshake())
    write_pcap(tmp_path / "raw.pcap", handshake(cport=50001, sport=22, t=T + 0.0105), linktype=RAW, nano=True)
    one, merged = tmp_path / "one.pcapng", tmp_path / "merged.pcapng"
    subprocess.run(["editcap", "-F", "pcapng", str(tmp_path / "eth.pcap"), str(one)], check=True)
    subprocess.run(["mergecap", "-F", "pcapng", "-w", str(merged), str(tmp_path / "eth.pcap"),
                    str(tmp_path / "raw.pcap")], check=True)
    assert one.read_bytes()[:4] == merged.read_bytes()[:4] == bytes.fromhex("0a0d0d0a")
    assert without_source(read(one)) == without_source(read(tmp_path / "eth.pcap"))
    flows = read(merged)
    assert [(f.dport, f.packets) for f in flows] == [(445, 6), (22, 6)]
    assert conn(flows, 22).start == pytest.approx(T + 0.0105, abs=1e-6)
