"""A connection that more than one sensor saw is one flow, and what one of them saw is what counts (D7, D26)."""
import itertools
import random

import pytest
from evidence import ACK, PSH, RST, SYN, tcp, udp, write_pcap
from test_zeek import CONN_FIELDS, CONN_TYPES, tsv

from threatbridge import sources
from threatbridge.beacons import score
from threatbridge.sources import netflow, pcap
from threatbridge.sources.clocks import NEGLIGIBLE

T = 1714564800.0
C, S = "10.0.0.5", "10.0.0.9"


def session(sport=50000, at=T, n=60, every=1.0):
    """A connection's packets: a request of 10 bytes, and an answer of 100, every so many seconds."""
    there, back = (C, S, sport, 445), (S, C, 445, sport)
    out = [(at, tcp(*there, SYN)), (at + 0.01, tcp(*back, SYN | ACK)), (at + 0.02, tcp(*there, ACK))]
    for i in range(1, n + 1):
        out += [(at + i * every, tcp(*there, PSH | ACK, b"q" * 10)), (at + i * every + 0.05, tcp(*back, PSH | ACK, b"a" * 100))]
    return out


def read(folder, workers=1):
    return sources.read(sources.find([str(folder)]), {}, workers)


def told(flows):
    return [(f.src, f.sport, f.dst, f.dport, f.packets, f.bytes, f.bytes_sent, f.bytes_received) for f in flows]


def alone(tmp_path, packets):
    folder = tmp_path / "alone"
    folder.mkdir()
    write_pcap(folder / "a.pcap", packets)
    return read(folder)


@pytest.fixture
def case(tmp_path):
    (tmp_path / "case").mkdir()
    return tmp_path / "case"


# ---- captures ------------------------------------------------------------------------------------

@pytest.mark.parametrize("workers", [1, 2])
def test_a_packet_two_sensors_saw_counts_once(tmp_path, case, workers):
    packets = session() + session(50001, T + 5)
    packets.sort(key=lambda p: p[0])
    for i, name in enumerate(("core", "edge", "third")):
        write_pcap(case / f"{name}.pcap", [(t + i * 0.002, p) for t, p in packets])
    assert told(read(case, workers)) == told(alone(tmp_path, packets)) and len(told(read(case, workers))) == 2


@pytest.mark.parametrize("workers", [1, 2])
def test_one_sensor_s_rotated_files_add_up_beside_another_s(tmp_path, case, workers):
    packets = session(n=300)
    for i, (first, last) in enumerate([(0, 100), (100, 350), (350, len(packets))]):       # with no gap between them
        write_pcap(case / f"core.{i}.pcap", packets[first:last])
    whole = told(alone(tmp_path, packets))
    assert told(read(case, workers)) == whole
    write_pcap(case / "edge.pcap", packets[200:])                                          # started late
    assert told(read(case, workers)) == whole
    # Files need no names alike.
    (case / "core.1.pcap").rename(case / "tuesday.pcap")
    assert told(read(case, workers)) == whole


def test_each_side_counts_as_the_sensor_that_saw_the_most_of_it_has_it(tmp_path, case):
    packets = session()
    requests, answers = ([p for p in packets if p[1][0].src == packets[i][1][0].src] for i in (0, 1))
    write_pcap(case / "out.pcap", requests + answers[-3:])                                 # each way by another route
    write_pcap(case / "back.pcap", answers)
    assert told(read(case)) == told(alone(tmp_path, packets))


def test_a_connection_over_before_the_captures_are(tmp_path, case):
    """What each holds is known, and whether they overlap, though both are still being read."""
    packets = session(n=5) + [(T + 6, tcp(S, C, 445, 50000, RST))] + session(50000, T + 20, n=5) + session(50001, T + 1000, n=5)
    write_pcap(case / "core.pcap", packets)
    write_pcap(case / "edge.pcap", packets)
    assert told(read(case)) == told(alone(tmp_path, packets)) and len(read(case)) == 3
    # One of them ended long before the connection did, and before the other began.
    write_pcap(case / "core.pcap", session(n=50)[:41])
    write_pcap(case / "edge.pcap", session(n=50)[41:] + session(50002, T + 5000))
    assert [f.packets for f in read(case)] == [103, 123]


def test_the_most_that_captures_can_have_seen():
    """Against every choice of captures none of which overlap."""
    rng = random.Random(5)
    for _ in range(400):
        parts = []
        for _ in range(rng.randrange(1, 7)):
            begin = rng.randrange(20)
            parts.append((begin, begin + rng.choice([0, 1, 5, 12]), rng.randrange(30), rng.randrange(1000)))
        apart = lambda some: all(a[1] <= b[0] + NEGLIGIBLE or b[1] <= a[0] + NEGLIGIBLE for a, b in itertools.combinations(some, 2))  # noqa: E731
        best = max((sum(p[2] for p in some), sum(p[3] for p in some))
                   for n in range(len(parts) + 1) for some in itertools.combinations(parts, n) if apart(some))
        assert pcap.most_seen(parts) == best, parts


# ---- NetFlow -------------------------------------------------------------------------------------

def rec(there, start, end, packets, nbytes, exporter="10.9.0.1", source="/nf/a/nfcapd.1", **kw):
    ends = (C, 50000, S, 445) if there else (S, 445, C, 50000)
    return netflow.Record(start, end, "tcp", *ends, packets, nbytes, SYN if there else SYN | ACK, exporter=exporter, source=source, **kw)


def test_exporters_on_one_way_each_have_the_whole_connection():
    one = [rec(True, T, T + 60, 10, 1000), rec(False, T, T + 60, 8, 9000), rec(True, T + 60, T + 90, 5, 500)]
    whole = (C, 50000, S, 445, 23, 10500, 1500, 9000)
    assert told(netflow.pair_records(one)) == [whole]
    # The next exporter lost the last record; one behind a relay has the same address, and a folder of its own.
    for other in ({"exporter": "10.9.0.2"}, {"source": "/nf/b/nfcapd.1"}):
        assert told(netflow.pair_records(one + [r._replace(start=r.start + 0.01, **other) for r in one[:2]])) == [whole]
    # The same exporter's next file, on another day too: more of the connection.
    for more in ("/nf/a/nfcapd.2", "/nf/a/2024/05/01/nfcapd.1"):
        assert told(netflow.pair_records(one[:2] + [one[2]._replace(source=more)])) == [whole]
    # Each way through another exporter.
    assert told(netflow.pair_records([one[0], one[2], one[1]._replace(exporter="10.9.0.2")])) == [whole]


def test_exporters_with_two_way_records():
    two_way = rec(True, T, T + 60, 18, 1000, back=9000, back_packets=8)
    assert told(netflow.pair_records([two_way])) == [(C, 50000, S, 445, 18, 10000, 1000, 9000)]
    halves = [rec(True, T, T + 60, 10, 1000, "10.9.0.2"), rec(False, T, T + 60, 9, 9500, "10.9.0.2")]
    assert told(netflow.pair_records([two_way, *halves])) == [(C, 50000, S, 445, 19, 10500, 1000, 9500)]
    # As the other exporter saw it: the server first.
    turned = rec(False, T + 1, T + 60, 18, 9000, "10.9.0.3", back=1000, back_packets=10)
    assert told(netflow.pair_records([two_way, turned])) == [(C, 50000, S, 445, 18, 10000, 1000, 9000)]


# ---- Zeek ----------------------------------------------------------------------------------------

def conn(folder, sensor, rows):
    """A Zeek sensor's conn.log. rows: (start, seconds, client's port, packets each way, service, turned round)."""
    (folder / sensor).mkdir(exist_ok=True)
    out = []
    for i, (start, lasts, sport, n, service, turned) in enumerate(rows):
        ends = f"{S} 445 {C} {sport}" if turned else f"{C} {sport} {S} 445"
        out.append(f"{start:.6f} C{i} {ends} tcp {service} {lasts:.6f} 1 1 SF - - 0 ShADFf {n} {n * 100} {n} {n * 200} -")
    (folder / sensor / "conn.log").write_text(tsv("conn", out, CONN_FIELDS, CONN_TYPES))


def seen(flows):
    return [(f.sport, round(f.start - T, 3), round(f.end - T, 3), f.packets, f.bytes, f.service) for f in flows]


def test_what_two_zeek_sensors_recorded_is_one_flow(case):
    conn(case, "core", [(T, 10, 50000, 20, "smb", False), (T + 50, 10, 50001, 5, "smb", False), (T + 70, 1, 50003, 1, "smb", False)])
    conn(case, "edge", [(T + 0.01, 10.02, 50000, 19, "smb", False), (T + 49, 12, 50001, 6, "smb", False), (T + 60, 1, 50002, 1, "smb", False)])
    assert seen(read(case)) == [(50000, 0, 10.03, 40, 6000, "smb"), (50001, 49, 61, 12, 1800, "smb"),
                                (50002, 60, 61, 2, 300, "smb"), (50003, 70, 71, 2, 300, "smb")]


def test_one_zeek_sensor_s_flows_stay_as_they_are(case):
    # Even two of the same ends at the same time, and logs of several hours.
    (case / "a").mkdir()
    conn(case, "a", [(T, 10, 50000, 20, "smb", False), (T + 5, 10, 50000, 4, "smb", False)])
    text = (case / "a" / "conn.log").read_text()
    (case / "a" / "conn.log").rename(case / "a" / "conn.12:00:00-13:00:00.log")
    (case / "a" / "conn.13:00:00-14:00:00.log").write_text(text.replace("50000", "50001"))
    assert len(read(case)) == 4


def test_zeek_connections_with_the_same_ends_one_after_the_other(case):
    rows = [(T + 20 * i, 5, 50000, i + 1, "smb", False) for i in range(4)]
    conn(case, "core", rows)
    conn(case, "edge", [(t + 0.05, lasts, *rest) for t, lasts, *rest in rows])
    assert [f[1::2] for f in seen(read(case))] == [(20.0 * i, 2 * i + 2, "smb") for i in range(4)]
    # One of them split the first, and saw less of it.
    conn(case, "edge", [(T, 1, 50000, 0, "smb", False), (T + 2, 3, 50000, 0, "smb", False)])
    assert [f[1::2] for f in seen(read(case))] == [(20.0 * i, 2 * i + 2, "smb") for i in range(4)]
    # It saw more: its two flows, over the whole time.
    conn(case, "edge", [(T + 0.5, 1, 50000, 5, "smb", False), (T + 2, 2, 50000, 6, "smb", False)])
    assert seen(read(case))[:2] == [(50000, 0, 1.5, 10, 1500, "smb"), (50000, 2, 5, 12, 1800, "smb")]


def test_short_zeek_connections_a_moment_apart(case):
    conn(case, "core", [(T, 0, 50000, 1, "smb", False), (T + 9, 0, 50000, 1, "smb", False)])
    conn(case, "edge", [(T + 0.06, 0, 50000, 1, "smb", False), (T + 9.4, 0, 50000, 1, "smb", False)])
    assert [f[:3] for f in seen(read(case))] == [(50000, 0, 0.06), (50000, 9, 9), (50000, 9.4, 9.4)]   # 0.4 s: more than clocks are off


def test_only_another_sensor_s_log_tells_that_it_is_one_connection(case):
    conn(case, "core", [(T, 10, 50000, 5, "smb", False), (T + 5, 10, 50000, 6, "smb", False)])
    conn(case, "edge", [(T, 2, 50000, 20, "smb", False)])                                  # over before the second
    assert seen(read(case)) == [(50000, 0, 10, 40, 6000, "smb"), (50000, 5, 15, 12, 1800, "smb")]


def test_a_long_zeek_connection_goes_on_after_a_short_one_inside_it(case):
    conn(case, "core", [(T, 20, 50000, 20, "smb", False), (T + 2, 1, 50000, 1, "smb", False)])
    conn(case, "edge", [(T + 1, 9, 50000, 3, "smb", False), (T + 15, 3, 50000, 4, "smb", False)])     # split it
    assert seen(read(case)) == [(50000, 0, 20, 40, 6000, "smb"), (50000, 2, 20, 2, 300, "smb")]


def test_zeek_sensors_that_disagree_who_started_it_keep_both(case):
    conn(case, "core", [(T, 10, 50000, 20, "smb", False)])
    conn(case, "edge", [(T, 10, 50000, 20, "smb", True)])
    assert [(f.src, f.dst) for f in read(case)] == [(C, S), (S, C)]


# ---- beacons -------------------------------------------------------------------------------------

def test_a_beacon_two_sensors_saw_scores_as_with_one(tmp_path, case):
    """The second lost a packet in ten: counted together, sizes would jump about."""
    rng, packets = random.Random(1), []
    for i in range(60):
        for k in range(10):
            packets.append((T + 60 * i + k * 0.1, udp(C, S, 40000 + i, 443, b"x" * 80)))
    write_pcap(case / "core.pcap", packets)
    write_pcap(case / "edge.pcap", [p for p in packets if rng.random() < 0.9])
    one, two = ([(f.start, f.bytes) for f in flows] for flows in (alone(tmp_path, packets), read(case)))
    assert len(one) == 60 and score(*zip(*one)) == score(*zip(*two)) and score(*zip(*one))
