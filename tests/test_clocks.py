"""Clocks that differ between the sources of a case (D42): measured from the connections two of them
saw, corrected, and told; where they saw none in common, a tolerance."""
import random
from datetime import datetime, timedelta, timezone

import pytest
from evidence import ACK, FIN, SYN, dhcp_message, dns_answer, tcp, udp, write_pcap
from test_sources import CAT_LINES, fake_nfdump, nf_line
from test_zeek import CONN_FIELDS, CONN_TYPES, DNS_FIELDS, DNS_TYPES, tsv

from threatbridge import sources
from threatbridge.analysis import Mark
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.progress import Progress, Stage
from threatbridge.sources import clocks, finding, netflow, zeek
from threatbridge.sources.clocks import Clock, Shift, Source, Starts
from threatbridge.sources.netflow import Record

T = datetime(2024, 5, 1, 12, tzinfo=timezone.utc).timestamp()
A, X, B, DNS = "10.0.0.5", "10.0.0.9", "10.0.1.7", "10.0.0.53"
DAY = timedelta(hours=24)


def connection(client, server, sport, at, dport=445, lasts=1.0):
    """The packets of one TCP connection."""
    return [(at, tcp(client, server, sport, dport, SYN)), (at + 0.001, tcp(server, client, dport, sport, SYN | ACK)),
            (at + lasts, tcp(client, server, sport, dport, FIN | ACK))]


def everyday(n=20, first=0):
    """Connections of an ordinary day, one a minute."""
    return [p for i in range(first, first + n) for p in connection(f"10.0.0.{100 + i % 50}", "10.0.1.2", 40000 + i, T + 60 * i, 443)]


def by_clock(packets, behind):
    """The packets as a sensor stamps them whose clock is `behind` seconds behind."""
    return sorted(((t - behind, p) for t, p in packets), key=lambda p: p[0])


# A takes X over at 5 minutes, and X goes on to B 10 seconds later.
CHAIN = connection(A, X, 50001, T + 300), connection(X, B, 50002, T + 310)


def two_captures(folder, behind=30.0, shared=20, onward=CHAIN[1]):
    """One sensor saw A -> X, another, with a clock behind the first's, X -> B; both saw `shared` other
    connections, the first some more."""
    folder.mkdir(exist_ok=True)
    write_pcap(folder / "core.pcap", sorted(everyday(shared + 10) + CHAIN[0], key=lambda p: p[0]))
    write_pcap(folder / "branch.pcap", by_clock(everyday(shared) + onward, behind))
    return folder


def case(folder, **settings):
    return CaseBackend(Config(backend="case", case_paths=[str(folder)], **settings))


def told(backend):
    """What is known of each source's clock, by the name of its file."""
    return {c.name.rsplit("/", 1)[-1]: c for c in backend.clocks}


def paths(backend, window=DAY, bounds=(None, None)):
    """The attack paths from A to B, as lists of hosts."""
    found = backend.attack_paths({A: Mark(), B: Mark()}, window, 6, [], bounds=bounds)["pairs"]
    return [[p["hops"][0]["source"], *(h["target"] for h in p["hops"])] for pair in found if pair["from"] == A for p in pair["paths"]]


# ---- two captures -----------------------------------------------------------------------------

@pytest.mark.parametrize("workers", [1, 2])
@pytest.mark.parametrize("behind", [30.0, -30.0, 3600.0])
def test_the_difference_between_two_sensors_is_measured_corrected_and_told(tmp_path, behind, workers):
    backend = case(two_captures(tmp_path / "case", behind), read_workers=workers)
    assert paths(backend) == [[A, X, B]]
    core, branch = (told(backend)[name] for name in ("core.pcap", "branch.pcap"))
    assert core == Clock(str(tmp_path / "case" / "core.pcap"), 1, 0, True)
    assert (branch.name, branch.shared, branch.agreeing, branch.corrected) == (str(tmp_path / "case" / "branch.pcap"), 20, 20, True)
    assert branch.behind == branch.behind_last == pytest.approx(behind, abs=1e-3)
    # What both saw is one connection, at the reference's time.
    summary = backend.summary()
    assert summary["flows"] == 32 and summary["start"] == "2024-05-01T12:00:00.000Z"
    assert summary["clocks"]["corrected"] == 1 and summary["clocks"]["groups"] == 1
    assert summary["clocks"]["tolerance"] < 0.01
    hop = backend.flows(X, B, datetime.fromtimestamp(T, timezone.utc), datetime.fromtimestamp(T + 3600, timezone.utc), 0, 10)
    assert [f["start"] for f in hop["flows"]] == ["2024-05-01T12:05:10.000Z"]


def test_with_nothing_shared_the_setting_applies(tmp_path):
    # X -> B seems to start 3 seconds before A -> X, by another clock.
    onward = connection(X, B, 50002, T + 297, lasts=0.5)
    folder = two_captures(tmp_path / "case", 0, 0, onward)
    backend = case(folder)
    assert paths(backend) == [[A, X, B]] and backend.slack == 5.0
    assert [(c.group, c.reference, c.behind) for c in backend.clocks] == [(0, True, None), (1, True, None)]
    assert paths(case(folder, clock_tolerance="2s")) == []
    assert paths(case(folder, clock_tolerance="0s")) == [] and case(folder, clock_tolerance="0s").slack == 0.001
    # The same from one sensor: the order is what it saw.
    one = tmp_path / "one"
    one.mkdir()
    write_pcap(one / "core.pcap", sorted(everyday() + CHAIN[0] + onward, key=lambda p: p[0]))
    assert paths(case(one)) == [] and case(one).slack == 0.001


def test_the_tolerance_is_not_for_the_analysts_own_times(tmp_path):
    onward = connection(X, B, 50002, T + 297, lasts=0.5)
    backend = case(two_captures(tmp_path / "case", 0, 0, onward))
    at = lambda s: datetime.fromtimestamp(T + s, timezone.utc)  # noqa: E731
    assert paths(backend, bounds=(at(290), at(310))) == [[A, X, B]]
    assert paths(backend, bounds=(at(299), at(310))) == []             # X -> B was over 1.5 s before
    assert backend.neighbors(X, "out", at(299), at(310), 10, "top", [])["peers"] == []


def test_two_shared_connections_are_too_few(tmp_path):
    backend = case(two_captures(tmp_path / "case", 30, 2))
    assert not any(c.corrected for c in backend.clocks) and backend.slack == 5.0
    assert told(case(two_captures(tmp_path / "case", 30, 3)))["branch.pcap"].corrected


def test_a_small_difference_is_allowed_for_not_corrected(tmp_path):
    # Reading the captures twice isn't worth it.
    backend = case(two_captures(tmp_path / "case", 0.06, onward=connection(X, B, 50002, T + 300.03, lasts=0.01)))
    assert [c.corrected for c in backend.clocks] == [False, False] and backend.slack == pytest.approx(0.06, abs=1e-3)
    assert paths(backend) == [[A, X, B]]


def test_dns_answers_and_dhcp_leases_are_corrected_too(tmp_path):
    folder = two_captures(tmp_path / "case")
    extra = [(T + 400, udp(DNS, A, 53, 50000, dns_answer("evil.example", [("evil.example", "A", "203.0.113.9")]))),
             (T + 500, udp("10.0.0.1", "10.0.0.7", 67, 68, dhcp_message(5, "aa:bb:cc:dd:ee:01", "10.0.0.7", lease=3600)))]
    write_pcap(folder / "branch.pcap", by_clock(everyday() + CHAIN[1] + extra, 30))
    for workers in (1, 2):
        backend = case(folder, read_workers=workers)
        assert backend.dns["evil.example"]["203.0.113.9"] == pytest.approx([T + 400] * 2, abs=2e-3)
        [held] = backend.leases["10.0.0.7"]
        assert held[3:5] == pytest.approx((T + 500, T + 4100), abs=2e-3)


def test_what_is_not_read_is_told_once_though_captures_are_read_twice(tmp_path, caplog):
    folder = two_captures(tmp_path / "case")
    with open(folder / "core.pcap", "ab") as fh:
        fh.write(b"cut off")
    backend = case(folder)
    assert told(backend)["branch.pcap"].corrected and [i.file for i in backend.unread] == [str(folder / "core.pcap")]
    assert sum("core.pcap" in r.getMessage() and r.levelname == "WARNING" for r in caplog.records) == 1
    assert any("branch.pcap: its clock is 30.0 s behind; corrected" in r.getMessage() for r in caplog.records)


def test_one_sensors_rotated_captures_are_one_source(tmp_path):
    folder = tmp_path / "case"
    folder.mkdir()
    packets = sorted(everyday() + CHAIN[0] + CHAIN[1], key=lambda p: p[0])
    for name, some in (("cap.pcap", packets[:20]), ("cap.pcap1", packets[20:40]), ("cap.pcap2", packets[40:])):
        write_pcap(folder / name, some)
    backend = case(folder)
    assert [(c.name, c.files) for c in backend.clocks] == [(str(folder / "cap.pcap"), 3)]
    assert backend.slack == 0.001 and paths(backend) == [[A, X, B]]


def test_a_reopened_case_keeps_its_clocks_and_a_new_tolerance_needs_no_reading(tmp_path, monkeypatch):
    folder, db = two_captures(tmp_path / "case"), str(tmp_path / "case.db")
    first = case(folder, case_db=db)
    apart = two_captures(tmp_path / "apart", shared=0)
    assert case(apart, case_db=str(tmp_path / "apart.db")).slack == 5.0
    monkeypatch.setattr(sources, "read", lambda *a, **k: pytest.fail("evidence read again"))
    again = case(folder, case_db=db)
    assert again.clocks == first.clocks and again.slack == first.slack
    assert case(apart, case_db=str(tmp_path / "apart.db"), clock_tolerance="1m").slack == 60.0


def test_the_api_tells_the_clocks(tmp_path):
    cfg = Config(backend="case", case_paths=[str(two_captures(tmp_path / "case"))], exclude_file=str(tmp_path / "e.json"),
                 compromised_file=str(tmp_path / "c.json"))
    api = create_app(cfg).test_client().get("/api/config").get_json()["case"]["clocks"]
    assert (api["corrected"], api["groups"], api["total"]) == (1, 1, 2)
    assert [c["reference"] for c in api["list"]] == [True, False]
    assert api["list"][1]["behind"] == pytest.approx(30, abs=1e-3)


# ---- NetFlow and Zeek ----------------------------------------------------------------------------

def nf_records(exporter, behind, some):
    """nfdump's lines for connections as one exporter saw them: (client, server, client's port, start)."""
    return "".join(nf_line(at - behind, at - behind + 1, sport, src=c, dst=s, exporter=exporter) + "\n" for c, s, sport, at in some)


ORDINARY = [(f"10.0.0.{100 + i}", "10.0.1.2", 40000 + i, T + 60 * i) for i in range(20)]


def test_netflow_exporters_have_a_clock_each(tmp_path, monkeypatch):
    # Both exporters' records are in one collector's files.
    fake_nfdump(tmp_path, monkeypatch, CAT_LINES)
    folder = tmp_path / "case"
    folder.mkdir()
    for name, some in (("nfcapd.202405011200", slice(0, 10)), ("nfcapd.202405011205", slice(10, 20))):
        (folder / name).write_bytes(finding.NFCAPD_MAGIC + name.encode())
        (folder / f".{name}").touch()
        lines = nf_records("10.9.0.1", 0, ORDINARY[some]) + nf_records("10.9.0.2", 30, ORDINARY[some])
        if name.endswith("1200"):
            lines += nf_records("10.9.0.1", 0, [(A, X, 50001, T + 300)]) + nf_records("10.9.0.2", 30, [(X, B, 50002, T + 310)])
        (tmp_path / f"{name}.lines").write_text(lines)
    fake_nfdump(tmp_path, monkeypatch, f'for arg; do :; done\ncat "{tmp_path}/$(basename "$arg").lines"\n')
    backend = case(folder)
    assert paths(backend) == [[A, X, B]] and backend.summary()["flows"] == 22
    reference, other = backend.clocks
    assert (reference.name, reference.files, reference.reference) == (f"NetFlow from 10.9.0.1 in {folder}", 2, True)
    assert (other.name, other.corrected, round(other.behind, 3)) == (f"NetFlow from 10.9.0.2 in {folder}", True, 30.0)


def test_exporters_with_one_address_are_told_apart_by_folder():
    def record(folder, exporter=""):
        return Record(T, T, "tcp", A, 50000, B, 445, 1, 60, SYN, source=f"/nf/{folder}/nfcapd.202405011200", exporter=exporter)
    records = [record("a/2024/05/01", "10.9.0.1"), record("a/2024/05/02", "10.9.0.1"), record("b", "10.9.0.1"), record("b")]
    assert {name: len(found) for name, found in netflow.exporters(records).items()} == {
        "NetFlow from 10.9.0.1 in /nf/a": 2, "NetFlow from 10.9.0.1 in /nf/b": 1, "NetFlow in /nf/b": 1}


def zeek_conn(some, behind):
    row = "{:.6f} C{} {} {} {} 445 tcp smb 1.0 100 100 SF - - 0 ShADFf 5 400 5 400 -"
    return tsv("conn", [row.format(at - behind, i, c, sport, s) for i, (c, s, sport, at) in enumerate(some)], CONN_FIELDS, CONN_TYPES)


def test_zeek_sensors_have_a_clock_each_for_all_their_logs(tmp_path):
    folder = tmp_path / "case"
    for name in ("core", "branch/2024-05-01"):
        (folder / name).mkdir(parents=True)
    (folder / "core" / "conn.log").write_text(zeek_conn([*ORDINARY, (A, X, 50001, T + 300)], 0))
    (folder / "branch" / "2024-05-01" / "conn.12:00:00-13:00:00.log").write_text(zeek_conn([*ORDINARY[:15], (X, B, 50002, T + 310)], 30))
    row = f"{T + 370:.6f} C1 {A} 50000 {DNS} 53 udp 1 0.1 evil.example 1 C_INTERNET 1 A 0 NOERROR F F T T 0 203.0.113.9 60.0 F"
    (folder / "branch" / "2024-05-01" / "dns.12:00:00-13:00:00.log").write_text(tsv("dns", [row], DNS_FIELDS, DNS_TYPES))
    (folder / "branch" / "2024-05-01" / "dhcp.log").write_text(
        '{"ts": %f, "mac": "aa:bb:cc:dd:ee:01", "assigned_addr": "10.0.0.7", "lease_time": 3600.0, "msg_types": ["ACK"], '
        '"uids": ["C1"]}\n' % (T + 470))
    backend = case(folder)
    assert paths(backend) == [[A, X, B]]
    assert {name: (c.files, c.corrected) for name, c in told(backend).items()} == {
        "conn.log": (1, False), "conn.12:00:00-13:00:00.log": (1, True)}
    assert backend.dns["evil.example"]["203.0.113.9"] == pytest.approx([T + 400] * 2, abs=1e-3)
    [held] = backend.leases["10.0.0.7"]
    assert held[3:5] == pytest.approx((T + 500, T + 4100), abs=1e-3)


def test_a_capture_and_a_zeek_log_are_compared_too(tmp_path):
    folder = tmp_path / "case"
    folder.mkdir()
    write_pcap(folder / "core.pcap", sorted(CHAIN[0] + [p for c, s, sport, at in ORDINARY for p in connection(c, s, sport, at)],
                                            key=lambda p: p[0]))
    (folder / "conn.log").write_text(zeek_conn([*ORDINARY, (X, B, 50002, T + 310)], -45))
    backend = case(folder)
    assert paths(backend) == [[A, X, B]] and backend.summary()["clocks"]["corrected"] == 1


# ---- the measurement ---------------------------------------------------------------------------------

def seen(name, connections, behind, rng, share=1.0, late=0.0):
    """A source that saw a `share` of `connections` ([(key, time)]), its clock behind(t) seconds
    behind, `late` of them from some time after their start."""
    starts = Starts()
    for key, t in connections:
        if rng.random() < share:
            t += rng.uniform(60, 9e4) if rng.random() < late else 0
            starts.add(key, t - behind(t) + rng.gauss(0, 0.002))
    return Source(name, 1, starts)


def some(n, rng, days=1):
    return [(k.to_bytes(12, "big"), T + rng.uniform(0, days * 86400)) for k in range(n)]


def test_a_clock_that_runs_fast_or_was_set_right():
    rng = random.Random(1)
    connections = some(4000, rng, 10)
    drifts, jumps = lambda t: 10 + (t - T) * 2e-5, lambda t: 40 if t < T + 5 * 86400 else 0
    core, fast, reset = clocks.measure([seen("core", connections, lambda t: 0, rng), seen("fast", connections, drifts, rng, 0.5),
                                        seen("reset", connections, jumps, rng, 0.5)])
    assert core == (Clock("core", 1, 0, True), None)
    assert (round(fast[0].behind), round(fast[0].behind_last)) == (10, 27) and fast[0].spread < 0.02
    assert (round(reset[0].behind), round(reset[0].behind_last)) == (40, 0)
    for _, t in connections[::50]:
        assert fast[1].corrected(t - drifts(t)) == pytest.approx(t, abs=0.15)
        if abs(t - T - 5 * 86400) > 3600:
            assert reset[1].corrected(t - jumps(t)) == pytest.approx(t, abs=0.02)


def test_connections_seen_late_are_outvoted_and_chance_ones_say_nothing():
    rng = random.Random(2)
    connections = some(1000, rng)
    _, (clock, shift) = clocks.measure([seen("a", connections, lambda t: 0, rng), seen("b", connections, lambda t: 30, rng, 0.5, late=0.3)])
    assert round(clock.behind, 1) == 30 and shift and clock.agreeing < clock.shared
    # The same ends at unrelated times.
    other = [(key, T + rng.uniform(0, 86400)) for key, _ in connections]
    (a, _), (b, shift) = clocks.measure([seen("a", connections, lambda t: 0, rng), seen("b", other, lambda t: 0, rng)])
    assert shift is None and a.group != b.group


def test_how_far_apart_what_agrees_still_is():
    # 30 seconds behind, give or take 2: 19 of 20 are no further off than about 1.9 s.
    rng = random.Random(5)
    at = [(k.to_bytes(12, "big"), T + 2 * k) for k in range(250)]
    behind = {key: 30 + rng.uniform(-2, 2) for key, _ in at}
    one, other = Starts(), Starts()
    for key, t in at:
        one.add(key, t)
        other.add(key, t - behind[key])
    _, (clock, _) = clocks.measure([Source("a", 1, one), Source("b", 1, other)])
    assert clock.behind == pytest.approx(30, abs=0.5) and 1.6 < clock.spread < 2.3


def test_too_few_that_agree_say_nothing():
    # Four of ten connections 30 seconds apart, the others at unrelated times.
    at = [(k.to_bytes(12, "big"), T + 7 * k) for k in range(10)]
    one, other = Starts(), Starts()
    for k, (key, t) in enumerate(at):
        one.add(key, t)
        other.add(key, t - 30 if k < 4 else t + 1000 * k)
    assert [shift for _, shift in clocks.measure([Source("a", 1, one), Source("b", 1, other)])] == [None, None]
    # ... but in a long case, a stretch where they don't agree doesn't undo the rest.
    for k in range(10, 40):
        key = k.to_bytes(12, "big")
        one.add(key, T + 3600 * k)
        other.add(key, T + 3600 * k - 30)
    clock, shift = clocks.measure([Source("a", 1, one), Source("b", 1, other)])[1]
    assert round(clock.behind) == 30 and shift and (clock.shared, clock.agreeing) == (40, 34)


@pytest.mark.parametrize("agree", [(1,), (1, 3)])
def test_stretches_that_agree_do_not_speak_for_the_most(agree):
    # Five stretches of twelve connections; only in these are all 30 seconds apart.
    one, other = Starts(), Starts()
    for k in range(60):
        key, t = k.to_bytes(12, "big"), T + 720 * (k // 12) + 60 * (k % 12)
        one.add(key, t)
        other.add(key, t - 30 if k // 12 in agree else t + 100 * k)
    assert [shift for _, shift in clocks.measure([Source("a", 1, one), Source("b", 1, other)])] == [None, None]


def test_a_connection_is_the_same_whoever_is_named_first():
    v4, v6 = [bytes([10, 0, 0, 5]), bytes([10, 0, 0, 9])], [bytes(15) + b"\1", bytes(15) + b"\2"]
    for a, b in (v4, v6):
        assert clocks.ends(a, 50000, b, 445) == clocks.ends(b, 445, a, 50000) != clocks.ends(a, 445, b, 50000)


def test_only_a_connection_seen_to_start_counts():
    def record(flags, at=T, proto="tcp"):
        return Record(at, at + 1, proto, A, 50000, B, 445, 1, 60, flags)
    assert netflow.starts([record(ACK), record(ACK | FIN), record(SYN, proto="udp")]).at == {}
    [at] = netflow.starts([record(ACK | SYN, T + 1), record(SYN)]).at.values()
    assert at == T


def test_a_zeek_record_without_a_syn_does_not_count(tmp_path):
    path = tmp_path / "conn.log"
    text = zeek_conn(ORDINARY[:3], 0)
    path.write_text(text.replace("ShADFf", "DdA", 1).replace("ShADFf", "^hADF", 1))
    starts = Starts()
    zeek.conn_flows(str(path), starts)
    assert list(starts.at.values()) == [ORDINARY[2][3]]


def test_sources_are_linked_through_others_and_most_of_them_set_the_time():
    # c saw most, and is the one that is wrong; a and d agree, and share nothing with each other.
    rng = random.Random(3)
    one, two, three = some(300, rng), [(k + b"x", t) for k, t in some(300, rng)], [(k + b"y", t) for k, t in some(300, rng)]
    right, wrong = lambda t: 0, lambda t: 30
    out = clocks.measure([seen("a", one, right, rng), seen("c", one + two + three, wrong, rng), seen("d", two, right, rng), seen("e", [], right, rng)])
    assert [c.reference for c, _ in out] == [True, False, False, True] and [c.group for c, _ in out][:3] == [0, 0, 0]
    assert round(out[1][0].behind) == 30 and round(out[2][0].behind) == 0 and not out[2][0].corrected
    assert out[3][0].group == 1 and out[3][1] is None
    # Those compared with nothing have a group each, and come last.
    out = [c for c, _ in clocks.measure([seen("x", [], right, rng), seen("y", [], right, rng), seen("a", one, right, rng), seen("c", one, wrong, rng)])]
    assert sorted(c.group for c in out) == [0, 0, 1, 2] and [c.name for c in clocks.by_group(out)] == ["a", "c", "x", "y"]
    assert [c.name for c in clocks.by_group([Clock("x", 1, 0, True), Clock("c", 1, 1, False), Clock("a", 1, 1, True)])] == ["a", "c", "x"]


def test_every_source_keeps_the_same_connections_of_too_many(monkeypatch):
    monkeypatch.setattr(Starts, "MOST", 1000)
    rng = random.Random(4)
    connections = some(20_000, rng)
    big, small = seen("big", connections, lambda t: 0, rng), seen("small", connections[:4000], lambda t: 30, rng)
    assert len(big.starts.at) <= 1000 and len(small.starts.at) <= 1000
    clock, _ = clocks.measure([big, small])[1]
    assert round(clock.behind) == 30 and clock.shared >= len(small.starts.at) // 10
    starts = Starts()
    for at in (5, 3, 9):
        starts.add(b"k", at)
    assert starts.at == {b"k": 3}                                     # the first time


def test_a_correction_between_and_beyond_its_points():
    shift = Shift(((100.0, 10.0), (200.0, 20.0)))
    assert [shift(t) for t in (0, 100, 150, 200, 900)] == [10, 10, 15, 20, 20] and shift.most == 20
    assert shift.corrected(150) == 165 and Shift(((5.0, -3.0),)).corrected(7) == 4


def test_the_tolerance():
    ref, fixed, close = Clock("a", 1, 0, True), Clock("b", 1, 0, False, 30, 31, 9, 9, 0.2, True), Clock("c", 1, 0, False, -0.05, 0.04, 9, 9, 0.01)
    assert clocks.tolerance([], 5) == clocks.tolerance([ref], 5) == 0
    assert clocks.tolerance([ref, fixed], 5) == 0.2 and clocks.tolerance([ref, fixed, close], 5) == pytest.approx(0.26)
    assert clocks.tolerance([ref, fixed, ref._replace(group=1)], 5) == 5 and clocks.tolerance([ref, fixed, ref._replace(group=1)], 0) == 0.2


def test_the_difference_in_words():
    said = lambda a, b: clocks.behind(Clock("x", 1, 0, False, a, b))  # noqa: E731
    assert said(30, 30.01) == "30.0 s behind" and said(-3600, -3600) == "3,600.0 s ahead"
    assert said(29.8, 31.2) == "29.8 s behind at first, 31.2 s at last" and said(0.2, 0.3) == "0.2 s behind at first, 0.3 s at last"


@pytest.mark.parametrize("captures,together", [
    ([("cap.pcap", 0, 5), ("cap.pcap1", 5, 9), ("cap.pcap10", 9, 12)], [3]),
    ([("a/cap1.pcap", 0, 5), ("b/cap2.pcap", 5, 9)], [1, 1]),                    # another folder
    ([("core1.pcap", 0, 5), ("core2.pcap", 1, 6)], [1, 1]),                      # at the same time
    ([("core.pcap", 0, 5), ("dmz.pcap", 5, 6)], [1, 1]),
    ([("2024/05/01/cap.pcap", 0, 5), ("2024/05/02/cap.pcap", 5, 9), ("2024-05-03/cap.pcap", 9, 12)], [3]),
    ([("1/cap.pcap", 0, 5), ("2/cap.pcap", 5, 9)], [1, 1]),
    ([("s1-09.pcap", 0, 10), ("s2-09.pcap", 1, 9), ("s1-10.pcap", 10, 20), ("s2-10.pcap", 10, 21)], [2, 2])])
def test_which_captures_one_sensor_wrote(captures, together):
    found = clocks.rotated([(f"/case/{name}", *times) for name, *times in captures])
    assert sorted(map(len, found)) == together
    assert all(len({p.split("/")[-1][:2] for p in paths}) == 1 for paths in found)


def test_which_zeek_logs_one_sensor_wrote():
    same = ["/z/conn.log", "/z/2024-05-01/conn.12:00:00-13:00:00.log.gz", "/z/dns.12:00:00-13:00:00.log.gz", "/z/dhcp.log",
            "/z/2024-05-02/conn.log", "/z/conn.2024-05-01-10-00-00.log", "/z/conn-24-05-01_10.00.00.log", "/z/conn.240501.log"]
    assert len(set(map(clocks.zeek_sensor, same))) == 1
    others = ["/y/conn.log", "/z/conn1.log", "/z/conn2.log", "/z/conn-dmz.log", "/z/core-conn.log"]
    assert len(set(map(clocks.zeek_sensor, [same[0], *others]))) == 6
    assert clocks.zeek_sensor("/z/dns-dmz.log") == clocks.zeek_sensor("/z/conn-dmz.log")


# ---- how far it has got ---------------------------------------------------------------------------

def test_progress_starts_over_for_what_is_read_again():
    now = [0.0]
    stage = Stage(Progress(stream=open("/dev/null", "w"), clock=lambda: now[0]), "Reading", 100)
    now[0] = 10
    stage(100)
    stage(-40, "again")
    now[0] = 12
    stage(10)
    assert stage.describe(now[0]) == "Reading: 25%, again, about 6 s left"


def test_reading_again_for_long_is_asked_about_too():
    now, asked = [0.0], []
    backend = CaseBackend(Config(backend="case"), flows=[], confirm=lambda left: asked.append(round(left)) or True)
    stage = backend._projected(lambda amount=0, note=None: None, 1000, lambda: now[0])
    now[0] = 60
    stage(900)                                                       # about a minute in all
    assert asked == []
    stage(-1000, "again")
    now[0] = 120
    stage(10)
    assert len(asked) == 1 and asked[0] > 3600
