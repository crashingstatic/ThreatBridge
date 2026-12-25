"""Evidence written without the reader's own library (tests/rawbytes.py), and evidence damaged at
random. What is known to be read wrong is an expected failure naming its item in
docs/FIX_PLAN.md; strict, so fixing it makes the test say so."""
import json
import logging
import os
import random
import shutil
import struct
import traceback
import zlib

import pytest

import evidence
import threatbridge
from rawbytes import (ACK, AE, CWR, ECE, PSH, RST, SYN, T, ethernet, ip4, ip6, pcap, pcapng, session, tcp,
                      tcp_segment, udp)
from threatbridge import sources
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.sources.pcap import _decode_file

A, B, SERVER, OUTSIDE = "10.0.0.5", "10.0.0.77", "10.0.0.9", "203.0.113.7"


def item(number, what):
    return pytest.mark.xfail(strict=True, reason=f"docs/FIX_PLAN.md item {number}: {what}")


def flows(*paths, workers=1):
    return sources.read(sources.find([str(p) for p in paths]), None, workers)


def ends(found):
    return [(f.src, f.sport, f.dst, f.dport) for f in found]


def config(tmp_path, *paths):
    return Config(backend="case", case_paths=[str(p) for p in paths], live_dns=False, read_workers=1,
                  exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                  sessions_dir=str(tmp_path / "s"))


def frames(packets):
    return [(t, ethernet(p)) for t, p in packets]


def test_a_connection_written_byte_by_byte(tmp_path):
    packets = session(A, SERVER, 50000, 80, T) + session("2001:db8::5", "2001:db8::9", 50001, 80, T + 10)
    pcap(tmp_path / "a.pcap", frames(packets))
    pcapng(tmp_path / "b.pcapng", [(round((t + 60) * 1e6), f) for t, f in frames(packets)])
    found = flows(tmp_path / "a.pcap", tmp_path / "b.pcapng")
    assert ends(found) == [(A, 50000, SERVER, 80), ("2001:db8::5", 50001, "2001:db8::9", 80)] * 2
    assert [(f.packets, f.service, round(f.start - T, 3), round(f.end - T, 3)) for f in found[:2]] == [
        (8, "http", 0.0, 0.07), (8, "http", 10.0, 10.07)]
    assert [f.bytes for f in found[:2]] == [40 * 8 + 37, 60 * 8 + 37]


# ---- how packets are wrapped -------------------------------------------------------------------

P4, P6 = tcp(A, SERVER, 50000, 445, SYN), tcp("2001:db8::5", "2001:db8::9", 50000, 445, SYN)
OPTIONS = ip4(A, SERVER, 6, tcp_segment(A, SERVER, 50000, 445, SYN), options=b"\1\1\1\1")


def tag(vlan, kind=0x8100):
    return struct.pack("!HH", kind, vlan)


def ppp(packet, kind=0x0021):
    return struct.pack("!BBHHH", 0x11, 0, 1, len(packet) + 2, kind) + packet


def cooked(ethertype, payload):                    # Linux "any" captures (LINKTYPE_LINUX_SLL)
    return struct.pack("!HHH", 0, 1, 6) + b"\x02\0\0\0\0\x01\0\0" + struct.pack("!H", ethertype) + payload


def cooked2(ethertype, payload):                   # LINKTYPE_LINUX_SLL2
    return struct.pack("!HHIHBB", ethertype, 0, 3, 1, 0, 6) + b"\x02\0\0\0\0\x01\0\0" + payload


dropped = item(13, "dropped, and counted as decoded")
WRAPPED = [
    ("IPv4", 1, ethernet(P4)), ("IPv6", 1, ethernet(P6)),
    ("VLAN", 1, ethernet(P4, tag(5))), ("two VLAN tags", 1, ethernet(P4, tag(5, 0x88a8), tag(6))),
    ("MPLS", 1, ethernet(P4, b"\x88\x47" + b"\0\1\1\x40")[:14] + b"\0\1\1\x40" + P4),
    ("raw IP", 101, P4), ("loopback", 0, b"\2\0\0\0" + P4), ("cooked", 113, cooked(0x0800, P4)),
    ("cooked v2", 276, cooked2(0x0800, P4)),
    ("cooked VLAN", 113, cooked(0x8100, b"\0\5\x08\0" + P4)), ("cooked v2 VLAN", 276, cooked2(0x8100, b"\0\5\x08\0" + P4)),
    ("PPPoE", 1, ethernet(ppp(P4), ethertype=0x8864)), ("PPPoE, IPv6", 1, ethernet(ppp(P6, 0x0057), ethertype=0x8864)),
    ("LLC/SNAP", 1, ethernet(b"\xaa\xaa\3\0\0\0\x08\0" + P4, ethertype=8 + len(P4))),
    ("MPLS, IP options", 1, ethernet(P4)[:12] + b"\x88\x47\0\1\1\x40" + OPTIONS),
]
UNREAD = {"cooked VLAN", "cooked v2 VLAN", "PPPoE", "PPPoE, IPv6", "LLC/SNAP", "MPLS, IP options"}


@pytest.mark.parametrize("linktype,frame", [
    pytest.param(link, frame, id=name, marks=[dropped] if name in UNREAD else []) for name, link, frame in WRAPPED])
def test_a_packet_is_read_however_it_is_wrapped(tmp_path, linktype, frame):
    pcap(tmp_path / "a.pcap", [(T, frame)], linktype)
    assert [(f.sport, f.dport) for f in flows(tmp_path / "a.pcap")] == [(50000, 445)]


# ---- connections that never happened -------------------------------------------------------------

@pytest.mark.parametrize("everyone", ["10.0.0.255", "255.255.255.255", "224.0.0.251"])
def test_no_path_goes_through_a_broadcast(tmp_path, everyone):
    packets = [(T + 70 * i + late, udp(host, everyone, 137, 137, b"\0" * 50))
               for i in range(3) for host, late in ((A, 0), (B, 30))]
    pcap(tmp_path / "a.pcap", frames(packets))
    c = create_app(config(tmp_path, tmp_path / "a.pcap")).test_client()
    for host, time in ((A, "2024-05-01T12:00:00Z"), (B, "2024-05-01T12:10:00Z")):
        assert c.post("/api/compromised", json={"ip": host, "time": time}, headers={"X-ThreatBridge": "1"}).status_code == 200
    assert [p for pair in c.get("/api/paths?window=24h").get_json()["pairs"] for p in pair["paths"]] == []


def test_a_broadcast_is_one_flow_from_its_sender(tmp_path):
    # In a /26 the address looks like a host's; the frame says it is everyone's.
    def ends(frame, linktype):
        pcap(tmp_path / "a.pcap", [(T, frame)], linktype)
        return [(f.src, f.dst) for f in flows(tmp_path / "a.pcap")]
    everyone, packet = "10.0.0.63", udp(A, "10.0.0.63", 137, 137, b"\0" * 50)
    to_all = b"\xff" * 6 + ethernet(packet)[6:]
    assert ends(to_all, 1) == [(A, everyone)]
    assert ends(b"\0\1" + cooked(0x0800, packet)[2:], 113) == [(A, everyone)]
    assert ends(cooked2(0x0800, packet)[:10] + b"\1" + cooked2(0x0800, packet)[11:], 276) == [(A, everyone)]
    # Sent to one host, the same packet doesn't say who started it.
    assert ends(ethernet(packet), 1) == [(A, everyone), (everyone, A)]


def test_a_host_whose_address_ends_in_255_is_still_a_host(tmp_path):
    # 10.1.0.255 is an ordinary address in a /16; its flags and ports are believed.
    host = "10.1.0.255"
    pcap(tmp_path / "a.pcap", frames(session(host, OUTSIDE, 50000, 443, T) + [(T + 9, udp(host, A, 3389, 50001))]))
    assert sorted((f.src, f.dst) for f in flows(tmp_path / "a.pcap")) == sorted([(host, OUTSIDE), (A, host)])


def test_a_syn_ack_stamped_before_the_syn(tmp_path):
    # Two sensors a few milliseconds apart. The ports can't tell: both are ephemeral.
    one = session(A, B, 50000, 49668, T)
    pcap(tmp_path / "a.pcap", frames([(one[1][0] - 1, one[1][1])] + one[:1] + one[2:]))
    assert [(f.src, f.dport) for f in flows(tmp_path / "a.pcap")] == [(A, 49668)]


def polls(after_reset):
    """40 connections out, a minute apart, each reset by the client; then `after_reset`."""
    out = []
    for i in range(40):
        one = session(A, OUTSIDE, 50000 + i, 443, T + 60 * i, reset=True)
        out += one + [(one[-1][0] + 0.005 * n, p) for n, p in enumerate(after_reset(50000 + i), 1)]
    return out


@pytest.mark.parametrize("after_reset", [
    pytest.param(lambda port: [], id="nothing"),
    pytest.param(lambda port: [tcp(A, OUTSIDE, port, 443, RST)], id="a second reset"),
    pytest.param(lambda port: [tcp(OUTSIDE, A, 443, port, PSH | ACK, b"x" * 500)], id="data in flight"),
])
def test_what_follows_a_reset_belongs_to_the_connection(tmp_path, after_reset):
    pcap(tmp_path / "a.pcap", frames(polls(after_reset)))
    c = create_app(config(tmp_path, tmp_path / "a.pcap")).test_client()
    assert c.get("/api/config").get_json()["case"]["flows"] == 40
    assert c.get(f"/api/neighbors?ip={A}&direction=in&window=30d&ts=2024-05-02T12:00:00Z").get_json()["peers"] == []
    assert [(b["src"], b["dst"], b["flows"]) for b in c.get("/api/flagged").get_json()["beacons"]] == [(A, OUTSIDE, 40)]


# ---- damaged captures ----------------------------------------------------------------------------

def many(n=1000):
    return [p for i in range(n) for p in frames(session(f"10.0.1.{i % 200 + 1}", SERVER, 40000 + i, 445, T + i))]


@item(11, "everything after the damage is lost")
def test_one_damaged_record_costs_one_record(tmp_path):
    path = tmp_path / "a.pcap"
    starts = pcap(path, many())
    data = bytearray(path.read_bytes())
    data[starts[80] + 11] = 0x7f                   # the record's length: 2 GB
    path.write_bytes(data)
    assert len(flows(path)) >= 999


@item(11, "the second capture is lost")
def test_captures_joined_end_to_end(tmp_path):
    pcap(tmp_path / "a.pcap", many(20))
    pcap(tmp_path / "b.pcap", frames(session(A, SERVER, 50000, 80, T + 100)))
    (tmp_path / "both.pcap").write_bytes((tmp_path / "a.pcap").read_bytes() + (tmp_path / "b.pcap").read_bytes())
    assert len(flows(tmp_path / "both.pcap")) == 21


@item(11, "nothing says the capture was cut")
def test_a_capture_cut_in_a_packet_says_so(tmp_path, caplog):
    path = tmp_path / "a.pcap"
    pcap(path, many(5))
    path.write_bytes(path.read_bytes()[:-30])
    with caplog.at_level(logging.WARNING):
        assert len(flows(path)) == 5
    assert "a.pcap" in caplog.text


# ---- one bad packet, line or file ----------------------------------------------------------------

GOOD = frames(session(A, SERVER, 50000, 80, T))
ESP = ethernet(ip6("2001:db8::5", "2001:db8::9", 50, b"\0\0\1\0\0\0\0\1" + b"\x5a" * 40))
ACCURATE_ECN = [(T + 5, ethernet(tcp(B, SERVER, 50001, 445, SYN | AE | CWR | ECE))),
                (T + 5.01, ethernet(tcp(SERVER, B, 445, 50001, SYN | ACK)))]


# The first piece of a fragmented packet with destination options, which follow the fragment header.
FRAGMENT = ethernet(ip6("2001:db8::5", "2001:db8::9", 44, b"\x3c\0\0\1\0\0\0\7" + b"\x06\0\1\4\0\0\0\0" + tcp_segment(
    "2001:db8::5", "2001:db8::9", 50000, 445, SYN)))


@item(15, "the packet stops the case")
@pytest.mark.parametrize("packet", [pytest.param(ESP, id="IPsec"), pytest.param(FRAGMENT, id="fragment, then options")])
def test_an_ipv6_extension_header_stops_nothing(tmp_path, packet):
    pcap(tmp_path / "a.pcap", GOOD + [(T + 1, packet)])
    assert (A, 50000, SERVER, 80) in ends(flows(tmp_path / "a.pcap"))


@pytest.mark.parametrize("workers", [1, pytest.param(2, marks=item(15, "the flag doesn't fit the packed record"))])
def test_a_syn_with_the_newer_congestion_flag(tmp_path, workers):
    pcap(tmp_path / "a.pcap", GOOD)
    pcap(tmp_path / "b.pcap", ACCURATE_ECN)
    assert ends(flows(tmp_path / "a.pcap", tmp_path / "b.pcap", workers=workers)) == [
        (A, 50000, SERVER, 80), (B, 50001, SERVER, 445)]


@item(15, "the case's end is no date")
def test_a_packet_from_the_far_future_stops_nothing(tmp_path):
    pcapng(tmp_path / "a.pcapng", [(round(t * 1e6), f) for t, f in GOOD] + [(0xffffffff << 32, GOOD[0][1])])
    case = CaseBackend(config(tmp_path, tmp_path / "a.pcapng"))
    assert case.summary()["flows"] >= 1


@item(15, "a deeply nested line stops the case")
@pytest.mark.parametrize("name", ["conn.log", "Security.jsonl", "dhcp.log"])
def test_a_deeply_nested_line_stops_nothing(tmp_path, name):
    (tmp_path / "case").mkdir()
    pcap(tmp_path / "case" / "a.pcap", GOOD)
    good = {"conn.log": LOGS["conn.json.log"], "Security.jsonl": LOGS["Security.jsonl"], "dhcp.log": lines(
        {"ts": T, "mac": "00:11:22:33:44:55", "assigned_addr": A, "msg_types": ["ACK"]})}[name]
    (tmp_path / "case" / name).write_bytes(good + b'{"a":' * 100_000 + b"\n")
    assert CaseBackend(config(tmp_path, tmp_path / "case")).summary()["flows"] >= 1


@pytest.mark.skipif(not (shutil.which("nfcapd") and shutil.which("nfdump")), reason="nfdump/nfcapd not installed")
@item(15, "an interval without flows stops the case")
def test_an_empty_netflow_file_stops_nothing(tmp_path):
    for name in ("case", "nf"):
        (tmp_path / name).mkdir()
    pcap(tmp_path / "case" / "a.pcap", GOOD)
    shutil.copy(evidence.make_nfcapd(tmp_path / "nf", [], int(T)), tmp_path / "case" / "nfcapd.202405011200")
    assert len(flows(tmp_path / "case")) == 1


# ---- evidence damaged at random --------------------------------------------------------------------
# Nothing may stop a case. What is known to is listed here as (function, exception), under item 15 of
# docs/FIX_PLAN.md; the seed is fixed, so the tests see all of it, and fail both on something new and
# on something fixed but still listed.

BYTES = (0, 1, 2, 6, 17, 41, 43, 44, 50, 51, 58, 60, 0x40, 0x45, 0x60, 0x86, 0xc0, 0xff)


def damaged(rng, data, tokens=()):
    data = bytearray(data)
    for _ in range(rng.randrange(1, 5)):
        at, how = rng.randrange(len(data) + 1), rng.random()
        if tokens and how < 0.5:                                # a value replaced by an odd one
            cuts = [i for i, c in enumerate(data) if c in b'\t ,;:"{}\n'] or [0]
            i = rng.randrange(len(cuts))
            data[cuts[i] + 1:cuts[i + 1] if i + 1 < len(cuts) else len(data)] = rng.choice(tokens)
        elif how < 0.7:
            data[at:at + 1] = bytes([rng.choice((*BYTES, rng.randrange(256)))])
        elif how < 0.8:
            del data[at:]
        elif how < 0.9:
            del data[at:at + rng.randrange(1, 9)]
        else:
            data[at:at] = rng.randbytes(rng.randrange(1, 9))
    return bytes(data)


def stopped_by(read):
    """Where in threatbridge an exception came from, and which, or None: (function, exception)."""
    try:
        read()
    except Exception as e:
        package = os.path.dirname(threatbridge.__file__)
        where = [f.name for f in traceback.extract_tb(e.__traceback__) if f.filename.startswith(package)]
        return where[-1] if where else "?", type(e).__name__


def agrees(seen, known):
    new = {stop: example for stop, example in seen.items() if stop not in known}
    assert not new, "stops a case"
    assert not known - set(seen), "listed, but no longer stops a case"


DNS_ANSWER = bytes.fromhex("000781800001000200000000") + b"\3www\7example\0\0\1\0\1" + (
    b"\xc0\x0c\0\5\0\1\0\0\0\x3c\0\x06\3cdn\xc0\x10" + b"\xc0\x29\0\1\0\1\0\0\0\x3c\0\4\x0a\0\0\x4d")
DHCP_ACK = (b"\2\1\6\0" + bytes(12) + b"\x0a\0\0\5" + bytes(8) + b"\0\x11\x22\x33\x44\x55" + bytes(202)
            + b"\x63\x82\x53\x63" + b"\x35\1\5" + b"\x33\4\0\1\x51\x80" + b"\x0c\4ws01" + b"\xff")
SEEDS = [(link, frame) for _, link, frame in WRAPPED] + [(1, ethernet(p)) for p in (
    udp("10.0.0.1", A, 53, 40000, DNS_ANSWER), udp("10.0.0.1", A, 67, 68, DHCP_ACK),
    tcp(A, SERVER, 50000, 21, PSH | ACK, b"PORT 10,0,0,5,200,1\r\n"),
    tcp(SERVER, A, 21, 50000, PSH | ACK, b"229 Entering (|||5000|)\r\n"),
    ip4(A, SERVER, 1, b"\x08\0\0\0\0\1\0\1ping"), ip4(A, SERVER, 47, b"\0\0\x08\0" + P4),
    ip6("2001:db8::5", "2001:db8::9", 0, b"\x06\0\1\4\0\0\0\0" + tcp_segment("2001:db8::5", "2001:db8::9", 50000, 445, SYN)),
    ip6("2001:db8::5", "2001:db8::9", 44, b"\x06\0\0\1\0\0\0\7" + tcp_segment("2001:db8::5", "2001:db8::9", 50000, 445, SYN)))]


def test_damaged_packets_stop_nothing(tmp_path):
    rng, path, seen = random.Random(25), tmp_path / "a.pcap", {}
    for _ in range(4000):
        link, frame = rng.choice(SEEDS)
        frame = damaged(rng, frame)
        pcap(path, [(T, frame)], link)
        for read in (lambda: flows(path), lambda: _decode_file(str(path), True, True)):
            stop = stopped_by(read)
            if stop:
                seen.setdefault(stop, (link, frame.hex()))
    agrees(seen, {("<lambda>", "AttributeError"),              # in dpkt: IPv6 fragments with options (above)
                  ("_decode_file", "error")})                  # the newer congestion flag (above)


ZEEK = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\t{}
#fields\t{}
#types\t{}
{}
"""


def zeek(path, fields, types, *rows):
    return ZEEK.format(path, *("\t".join(x.split()) for x in (fields, types)),
                       "\n".join("\t".join(r.split()) for r in rows)).encode()


def lines(*records):
    return "".join(json.dumps(r) + "\n" for r in records).encode()


CONN = {"ts": T, "uid": "C1", "id.orig_h": A, "id.orig_p": 50000, "id.resp_h": SERVER, "id.resp_p": 445, "proto": "tcp",
        "service": "smb", "duration": 1.5, "conn_state": "SF", "orig_pkts": 5, "orig_ip_bytes": 300, "resp_pkts": 4,
        "resp_ip_bytes": 200}
LOGON = {"Event": {"System": {"EventID": 4624, "Computer": "FS01.corp.example",
                              "TimeCreated": {"#attributes": {"SystemTime": "2024-05-01T12:00:00.5Z"}}},
                   "EventData": {"LogonType": 3, "IpAddress": A, "IpPort": "50000", "TargetUserName": "alice",
                                 "TargetDomainName": "CORP"}}}
LOGS = {
    "conn.log": zeek("conn", "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration conn_state orig_pkts "
                     "orig_ip_bytes resp_pkts resp_ip_bytes", "time string addr port addr port enum string interval string "
                     "count count count count", f"{T} C1 {A} 50000 {SERVER} 445 tcp smb 1.5 SF 5 300 4 200",
                     f"{T + 1} C2 {A} 50001 {SERVER} 53 udp dns - S0 1 60 0 0"),
    "conn.json.log": lines(CONN, {**CONN, "ts": T + 1, "id.orig_p": 50001}),
    "dns.log": zeek("dns", "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto query answers rejected",
                    "time string addr port addr port enum string vector[string] bool",
                    f"{T} C1 {A} 5353 10.0.0.1 53 udp www.example cdn.example,10.0.0.77 F"),
    "dhcp.log": zeek("dhcp", "ts uids client_addr server_addr mac host_name assigned_addr lease_time msg_types",
                     "time set[string] addr addr string string addr interval vector[string]",
                     f"{T} C1 {A} 10.0.0.1 00:11:22:33:44:55 ws01 {A} 86400.0 REQUEST,ACK"),
    "dhcpd.leases": b"lease 10.0.0.5 {\n  starts 3 2024/05/01 08:00:00;\n  ends 3 2024/05/01 20:00:00;\n"
                    b"  hardware ethernet 00:11:22:33:44:55;\n  client-hostname \"ws01\";\n}\n",
    "DhcpSrvLog-Wed.log": b"\t\tMicrosoft DHCP Service Activity Log\n\nID,Date,Time,Description,IP Address,Host Name,"
                          b"MAC Address,User Name, TransactionID\n10,05/01/24,08:00:00,Assign,10.0.0.5,ws01.corp.example,"
                          b"001122334455,,1,0\n12,05/01/24,20:00:00,Release,10.0.0.5,ws01.corp.example,001122334455,,2,0\n",
    "Security.jsonl": lines(LOGON, LOGON),
}
TOKENS = (b"", b"-", b"NaN", b"Infinity", b"1e999", b"-1", b"0", b"99999999999999999999", b"1.8e12", b"1714564801000",
          b"null", b"[]", b"{}", b'"x"', b'"', b"\xff\xfe", b"\0", "\u2028".encode(), b"2024/02/30", b"::1", b"epoch")


def gzipped(data):
    """A gzip file holding `data` as it is, the same whatever the zlib."""
    return (b"\x1f\x8b\x08" + bytes(6) + b"\xff" + b"\1" + struct.pack("<HH", len(data), len(data) ^ 0xffff) + data
            + struct.pack("<II", zlib.crc32(data), len(data)))


@pytest.mark.parametrize("name,known", [
    ("conn.log", {("_int", "OverflowError"), ("_utc", "OverflowError"), ("_utc", "ValueError"), ("head", "error"),
                  ("read", "TypeError"), ("write", "OverflowError")}),
    ("conn.json.log", {("_int", "OverflowError"), ("head", "error"), ("read", "TypeError")}),
    ("dns.log", {("records", "ValueError")}),
    ("dhcp.log", {("head", "error")}),
    ("dhcpd.leases", {("_isc_time", "ValueError"), ("head", "error")}),
    ("DhcpSrvLog-Wed.log", {("head", "error")}),
    ("Security.jsonl", {("head", "error"), ("records", "SourceError")}),
])
def test_damaged_logs_stop_nothing(tmp_path, name, known):
    rng, seen = random.Random(25), {}
    (tmp_path / "case").mkdir()
    pcap(tmp_path / "case" / "a.pcap", GOOD)
    for i in range(600):
        for kind, data in ((name, damaged(rng, LOGS[name], TOKENS)), (name + ".gz", gzipped(LOGS[name]))):
            if kind.endswith(".gz"):
                if i % 10:
                    continue
                data = damaged(rng, data)
            path = tmp_path / "case" / kind
            path.write_bytes(data)
            stop = stopped_by(lambda: CaseBackend(config(tmp_path, tmp_path / "case")).summary())
            path.unlink()
            if stop:
                seen.setdefault(stop, data[:3000])
    agrees(seen, known)
