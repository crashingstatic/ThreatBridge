"""Post-mortem ("case") backend: the flow store, graph queries and the HTTP API on top of them."""
import ipaddress
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from evidence import ACK, SYN, tcp, udp, write_pcap
from threatbridge.communityid import community_id
from threatbridge import protocols, sources
from threatbridge import store as store_mod
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, DemoBackend, ElasticBackend
from threatbridge.compromised import told
from threatbridge.config import Config
from threatbridge.excludes import ExcludeStore
from threatbridge.graph import build_graph
from threatbridge.model import Flow, SourceError
from threatbridge.query import ValidationError, fmt_time
from threatbridge.store import FlowStore, NotAStore


T = 1_714_564_800.0
H = "10.0.0.9"   # host under investigation
WRITE = {"X-ThreatBridge": "1"}


def flow(src, dst, dport, start, proto="tcp", sport=50000):
    return Flow(src, dst, sport, dport, proto, start, start + 1, 2, 120, "x.pcap",
                protocols.name(proto, 0, dport, sport))


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc)


def iso(epoch):
    return fmt_time(utc(epoch))


FLOWS = [
    flow("10.0.0.1", H, 445, T + 10), flow("10.0.0.1", H, 445, T + 20), flow("10.0.0.1", H, 3389, T + 30),
    flow("10.0.0.2", H, 22, T + 40),
    flow("10.1.0.7", H, 445, T + 50),
    flow("10.0.0.3", H, 0, T + 60, proto="icmp", sport=0),
    flow("10.0.0.4", H, 445, T + 5000),                       # outside the window below
    flow(H, "10.0.0.20", 443, T + 70), flow(H, H, 8080, T + 80),
]


@pytest.fixture
def backend():
    return CaseBackend(Config(backend="case"), flows=FLOWS)


def case_client(tmp_path, flows, **cfg_args):
    """An API client on a case backend holding `flows`."""
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), **cfg_args)
    return create_app(cfg, CaseBackend(cfg, flows=flows),
                      ExcludeStore(str(tmp_path / "ex.json"))).test_client()


def test_how_many_flows_carry_each_protocol(tmp_path):
    c = case_client(tmp_path, FLOWS)
    smb, one = {"protocol": "smb", "name": "SMB"}, lambda p, name: {"protocol": p, "name": name, "flows": 1}
    assert c.get("/api/protocols").get_json() == {"incomplete": [], "start": None, "end": None, "protocols": [
        dict(smb, flows=4), one("http", "HTTP"), one("icmp", "ICMP"), one("rdp", "RDP"), one("ssh", "SSH"),
        one("ssl", "TLS")]}
    r = c.get("/api/protocols?range_from=2024-05-01T12:00:20Z&range_to=2024-05-01T12:01:00Z").get_json()
    assert (r["start"], r["end"]) == ("2024-05-01T12:00:20.000Z", "2024-05-01T12:01:00.000Z")
    assert r["protocols"] == [dict(smb, flows=2), one("icmp", "ICMP"), one("rdp", "RDP"), one("ssh", "SSH")]
    r = c.post("/api/protocols", json={"filters": ["NOT SMB", "dport < 1000"]}, headers=WRITE).get_json()
    assert [p["protocol"] for p in r["protocols"]] == ["icmp", "ssh", "ssl"]


# ---- the flow store -----------------------------------------------------------------------

def test_store_queries(tmp_path):
    store = FlowStore(str(tmp_path / "case.db"))
    store.write(FLOWS, {"x.example": {"10.0.0.1": [T, T + 1]}}, [("/e/cap.pcap", 10, 5)])
    assert store.stats() == (9, T + 10, T + 5001)
    assert store.details(H, "in", ["10.0.0.1", "10.0.0.2", "10.0.0.3"], T + 15, T + 45) == {
        "10.0.0.1": (T + 20, T + 30, 240, {445: 1, 3389: 1}, ["rdp", "smb"]),
        "10.0.0.2": (T + 40, T + 40, 120, {22: 1}, ["ssh"])}                # 10.0.0.3: nothing then
    assert store.details(H, "in", ["10.0.0.3"], 0, T * 2) == {"10.0.0.3": (T + 60, T + 60, 120, {}, ["icmp"])}  # no ports
    assert store.details(H, "out", ["10.0.0.20"], 0, T * 2) == {"10.0.0.20": (T + 70, T + 70, 120, {443: 1}, ["ssl"])}
    assert store.details("10.9.9.9", "in", [], 0, T * 2) == {}
    assert store.edge("10.0.0.1", H, [(T, T + 25)]) == (2, T + 10, T + 20, T + 21, 240, {445: 2}, ["smb"])
    assert store.edge("10.0.0.1", H, [(T, T + 15), (T + 25, T + 35)]) == (2, T + 10, T + 30, T + 31, 240,
                                                                       {445: 1, 3389: 1}, ["rdp", "smb"])
    assert store.edge("10.0.0.1", H, [(-float("inf"), float("inf"))])[0] == 3
    assert store.flow_at("10.0.0.2", H, T + 40) == FLOWS[3]
    # A port's flows are counted together whatever was spoken on it.
    other = FlowStore(str(tmp_path / "two.db"))
    other.write([FLOWS[0], *(replace(FLOWS[0], start=T + i, service=name) for i, name in ((11, "http"), (12, "ssl")))], {}, [])
    assert other.edge("10.0.0.1", H, [(T, T + 25)])[5:] == ({445: 3}, ["http", "smb", "ssl"])
    assert store.dns() == {"x.example": {"10.0.0.1": [T, T + 1]}}
    assert store.matches([("/e/cap.pcap", 10, 5)])
    assert not store.matches([("/e/cap.pcap", 10, 6)])                 # file changed
    assert not FlowStore(str(tmp_path / "other.db")).matches([])      # never built
    store.write(FLOWS[:1], {}, [])                                     # rebuild replaces
    assert store.stats()[0] == 1


def test_store_pages_a_connections_flows_oldest_first(tmp_path):
    store = FlowStore(str(tmp_path / "case.db"))
    store.write(FLOWS[::-1], {}, [])
    assert [f.start for f in store.flows("10.0.0.1", H, T, T + 100, 0, 2)] == [T + 10, T + 20]
    assert [f.start for f in store.flows("10.0.0.1", H, T, T + 100, 2, 2)] == [T + 30]
    assert store.flows("10.0.0.1", H, T + 11.5, T + 29, 0, 9) == [FLOWS[1]]
    assert store.flows("10.0.0.1", H, T + 11, T + 29, 0, 9) == FLOWS[:2]    # the first was open to T + 11


def test_flows_with_the_same_start_page_without_gaps(tmp_path):
    same = [Flow("10.0.0.1", H, 50000 + i, 445, "tcp", T, T + 1, 2, 120, "x") for i in range(5)]
    store = FlowStore(str(tmp_path / "case.db"))
    store.write(same, {}, [])
    pages = [store.flows("10.0.0.1", H, T, T, off, 2) for off in (0, 2, 4)]
    assert sorted(f.sport for page in pages for f in page) == [50000 + i for i in range(5)]


def test_flow_at_without_a_match(tmp_path):
    store = FlowStore(str(tmp_path / "case.db"))
    store.write(FLOWS, {}, [])
    assert store.flow_at("10.0.0.1", H, T + 11) == FLOWS[0] and store.flow_at("10.0.0.1", H, T + 12) is None


def test_reuse_keeps_dns_and_ignores_file_order(tmp_path):
    store = FlowStore(str(tmp_path / "case.db"))
    dns = {"x.example": {"10.0.0.1": [T, T + 1]}}
    files = [("/e/a.pcap", 1, 1), ("/e/b.pcap", 2, 2)]
    store.write(FLOWS, dns, files)
    again = FlowStore(store.path)
    assert again.matches(files[::-1]) and again.dns() == dns
    assert not again.matches(files[:1]) and not again.matches(files + [("/e/c.pcap", 3, 3)])


def test_store_refuses_to_overwrite_other_databases(tmp_path):
    path = str(tmp_path / "app.db")
    sqlite3.connect(path).execute("CREATE TABLE users (name TEXT)").connection.commit()
    with pytest.raises(NotAStore):
        FlowStore(path).write(FLOWS, {}, [])
    assert sqlite3.connect(path).execute("SELECT name FROM sqlite_master").fetchall() == [("users",)]


def test_a_non_sqlite_file_is_never_overwritten(tmp_path):
    notes = tmp_path / "notes.txt"
    notes.write_text("analyst notes, not a database\n" * 20)
    with pytest.raises(NotAStore):
        FlowStore(str(notes)).write(FLOWS, {}, [])
    assert notes.read_text() == "analyst notes, not a database\n" * 20
    cfg = Config(backend="case", case_db=str(notes))
    with pytest.raises(SourceError, match="not a ThreatBridge case database"):
        CaseBackend(cfg, flows=FLOWS)


def test_an_interrupted_build_is_not_reused(tmp_path, monkeypatch):
    path = str(tmp_path / "case.db")
    monkeypatch.setattr(store_mod, "_INDEXES", "CREATE INDEX broken ON nowhere (x);")
    with pytest.raises(sqlite3.Error):
        FlowStore(path).write(FLOWS, {}, [("/e/cap.pcap", 10, 5)])     # dies building the index
    assert not FlowStore(path).matches([("/e/cap.pcap", 10, 5)])
    assert os.listdir(tmp_path) == []                                  # and leaves nothing


def test_a_build_that_fails_keeps_the_case_before_it(tmp_path, monkeypatch):
    path, evidence = str(tmp_path / "case.db"), [("/e/cap.pcap", 10, 5)]
    FlowStore(path).write(FLOWS, {}, evidence)
    monkeypatch.setattr(store_mod, "_INDEXES", "CREATE INDEX broken ON nowhere (x);")
    with pytest.raises(sqlite3.Error):
        FlowStore(path).write(FLOWS[:1], {}, [("/e/new.pcap", 1, 1)])
    assert FlowStore(path).matches(evidence) and FlowStore(path).stats()[0] == len(FLOWS)


KILLED = """
import os, sys
sys.path[:0] = {path!r}
from threatbridge import store
from threatbridge.model import Flow
def die(rows, stage):
    for n, row in enumerate(rows):
        if n == 5000:
            os._exit(9)
        yield row
store.counted = die
flows = [Flow("10.0.0.1", "10.0.0.2", 1, 445, "tcp", n, n, 1, 60, "x") for n in range(9000)]
store.FlowStore({db!r}).write(flows, {{}}, [])
"""


@pytest.mark.parametrize("before", [False, True])
def test_a_killed_build_stops_nothing(tmp_path, before):
    db, evidence = str(tmp_path / "case.db"), [("/e/cap.pcap", 10, 5)]
    if before:
        FlowStore(db).write(FLOWS, {}, evidence)
    done = subprocess.run([sys.executable, "-c", KILLED.format(path=sys.path, db=db)], timeout=60)
    assert done.returncode == 9 and os.path.exists(db + ".new")
    assert FlowStore(db).matches(evidence) is before
    FlowStore(db).write(FLOWS[:2], {}, evidence)                       # the next start builds as ever
    assert FlowStore(db).matches(evidence) and os.listdir(tmp_path) == ["case.db"]


def test_a_second_start_leaves_a_running_case_alone(tmp_path):
    """Built anew under a server that has it open: that one goes on with the case it read."""
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", H, 50000, 445, SYN)), (T + 0.001, tcp(H, "10.0.0.5", 445, 50000, SYN | ACK))])
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"))
    running = CaseBackend(cfg)
    os.chmod(cfg.case_db, 0o640)
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.6", H, 50000, 445, SYN)), (T + 0.001, tcp(H, "10.0.0.6", 445, 50000, SYN | ACK))])
    second = CaseBackend(cfg)
    answers = {}

    def ask(name, backend):
        for _ in range(50):
            answers.setdefault(name, set()).add(tuple(
                backend.store.edge(client, H, [(0, 1e18)])[0] for client in ("10.0.0.5", "10.0.0.6")))

    def ask_in_threads(*asked):                                        # as each request may come in a new one
        threads = [threading.Thread(target=ask, args=args) for args in asked * 8]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    ask_in_threads(("running", running), ("second", second))
    assert answers == {"running": {(1, 0)}, "second": {(0, 1)}}
    assert os.stat(cfg.case_db).st_mode & 0o777 == 0o640               # who may read it stays
    os.remove(cfg.case_db)
    ask_in_threads(("gone", running))
    assert answers["gone"] == {(1, 0)} and not os.path.exists(cfg.case_db)


def test_a_link_to_the_case_database_stays_one(tmp_path):
    (tmp_path / "big").mkdir()
    os.symlink(tmp_path / "big" / "case.db", tmp_path / "case.db")
    FlowStore(str(tmp_path / "case.db")).write(FLOWS, {}, [])
    assert os.path.islink(tmp_path / "case.db") and os.listdir(tmp_path / "big") == ["case.db"]


# ---- case backend queries -----------------------------------------------------------------

def test_graph_keeps_every_flow():
    g = build_graph((f.src, f.dst, f.start, f.end) for f in FLOWS)
    assert g.number_of_edges() == 7                            # host pairs
    assert list(g["10.0.0.1"][H]["starts"]) == [T + 10, T + 20, T + 30]
    assert list(g["10.0.0.1"][H]["ends"]) == [T + 11, T + 21, T + 31]


def test_summary(backend):
    assert backend.summary() == {"flows": 9, "refused": 0, "denied": 0, "hosts": 7, "start": "2024-05-01T12:00:10.000Z",
                                 "end": "2024-05-01T13:23:21.000Z", "dns_names": 0, "leases": 0, "dhcp_read_as_utc": [], "logons": 0,
                                 "clocks": {"tolerance": 0.001, "corrected": 0, "groups": 0, "total": 0, "list": []},
                                 "unread": {"files": 0, "in_part": 0, "total": 0, "list": []}}


def test_neighbors_inbound(backend):
    res = backend.neighbors(H, "in", utc(T), utc(T + 3600), 10, "top", [])
    rows = {p["peer"]: p for p in res["peers"]}
    assert res["distinct_peers"] == 4 and not res["truncated"]
    assert res["peers"][0]["peer"] == "10.0.0.1"
    assert rows["10.0.0.1"]["count"] == 3 and rows["10.0.0.1"]["ports"] == [445, 3389]
    assert rows["10.0.0.1"]["first_seen"] == "2024-05-01T12:00:10.000Z"
    assert rows["10.0.0.1"]["last_seen"] == "2024-05-01T12:00:30.000Z"
    assert rows["10.0.0.3"]["ports"] == []                    # ICMP has no ports
    assert rows["10.0.0.1"]["protocols"] == ["rdp", "smb"] and rows["10.0.0.3"]["protocols"] == ["icmp"]
    assert "10.0.0.4" not in rows                              # outside the window


def test_neighbors_order_limit_exclude_and_self(backend):
    bottom = backend.neighbors(H, "in", utc(T), utc(T + 3600), 2, "bottom", ["10.1.0.0/16"])
    assert [p["peer"] for p in bottom["peers"]] == ["10.0.0.2", "10.0.0.3"]
    assert bottom["distinct_peers"] == 3
    out = backend.neighbors(H, "out", utc(T), utc(T + 3600), 10, "top", [])
    assert [p["peer"] for p in out["peers"]] == ["10.0.0.20"]  # self-connection skipped


def test_an_empty_answer_says_why(tmp_path):
    """D48: whether the address is in the evidence, and what else there is of it."""
    flows = [*FLOWS,
             replace(flow("10.0.0.6", "10.0.0.8", 22, T + 10), state="refused"),
             replace(flow("10.0.0.7", "10.0.0.8", 22, T + 20), state="refused"),
             replace(flow("10.0.0.7", "10.0.0.8", 23, T + 4000), state="refused"),
             replace(flow("10.0.0.3", "10.0.0.8", 23, T + 4000), state="refused"),         # in no window below
             replace(flow("10.0.0.8", "10.0.0.8", 23, T + 30), state="refused")]           # not a peer
    c = case_client(tmp_path, flows)

    def why(ip, direction, ts=T + 60, **more):
        r = c.get("/api/neighbors", query_string={"ip": ip, "direction": direction, "time": "before",
                                                  "ts": iso(ts), "window": "1m", **more}).json
        assert (r["nothing"] is None) == bool(r["peers"] or r["start"] > r["end"])
        return r["nothing"]

    def span(first, last):
        return {"first": iso(T + first), "last": iso(T + last)}
    none = {"hidden": 0, "stopped": 0, "other_way": 0, "this_way": None}
    assert why(H, "in") is None
    assert why("10.0.0.99", "in") == {**none, "seen": None}
    # It connected to others then; nobody ever connected to it.
    assert why("10.0.0.2", "in") == {**none, "seen": span(40, 41), "other_way": 1}
    assert why("10.0.0.20", "out", T + 90) == {**none, "seen": span(70, 71), "other_way": 1}
    # At another time.
    assert why(H, "in", T + 300) == {**none, "seen": span(10, 5001), "this_way": span(10, 5001)}
    assert why(H, "in", T + 300, window="1h", range_from=iso(T + 100), range_to=iso(T + 200))["this_way"] == span(10, 5001)
    assert why(H, "in", T, range_from=iso(T + 100)) is None                       # nothing was looked at
    # Hidden by a filter, or by the exclude list.
    assert why(H, "in", filter="sport 1") == {**none, "seen": span(10, 5001), "hidden": 4}
    assert c.post("/api/excludes", headers=WRITE, json={"entry": "10.0.0.20"}).status_code == 200
    assert why(H, "out", T + 90) == {**none, "seen": span(10, 5001), "hidden": 1, "other_way": 4}
    assert c.post("/api/excludes", headers=WRITE, json={"entry": H}).status_code == 200
    assert why("10.0.0.2", "in") == {**none, "seen": span(40, 41)}
    # Connections that never got through: how many tried.
    assert why("10.0.0.8", "in") == {**none, "seen": span(10, 4001), "stopped": 2}
    assert why("10.0.0.7", "out") == {**none, "seen": span(20, 4001), "stopped": 1}
    # The paths' own question: which of the hosts are not in the evidence.
    paths = lambda **q: c.get("/api/paths", query_string=q).json["absent"]                                  # noqa: E731
    assert paths(src=H, dst="10.0.0.99") == ["10.0.0.99"] and paths(src="10.0.0.8", dst=H) == []
    for ip in (H, "10.0.0.98", "10.0.0.97"):
        c.post("/api/compromised", headers=WRITE, json={"ip": ip})
    assert paths() == ["10.0.0.97", "10.0.0.98"]


def test_neighbor_ties_are_ordered_by_address():
    flows = [flow(p, H, 445, T + i) for i, p in enumerate(["10.0.0.30", "10.0.0.4", "fe80::1", "10.0.0.200"])]
    be = CaseBackend(Config(backend="case"), flows=flows)
    for order in ("top", "bottom"):
        res = be.neighbors(H, "in", utc(T), utc(T + 60), 10, order, [])
        assert [p["peer"] for p in res["peers"]] == sorted(p["peer"] for p in res["peers"])


def test_which_clients_are_ordinary(tmp_path):
    """D53: told of a host's clients with the most connections, by every port each used, not only those shown."""
    def client(i, ports=(445,), n=8, size=1000, at=0):
        return [replace(flow(f"10.0.1.{i}", H, ports[k % len(ports)], T + at + 10 * k), bytes=size) for k in range(n)]
    usual = (53, 88, 135, 389, 445)
    flows = [f for i in range(1, 31) for f in client(i, usual, 10)]
    flows += client(41, (*usual, 3389), 12) + client(42, usual, 2) + client(43, usual, 10, 50_000) + client(44, (22,))
    flows += [*client(45, usual, 10), *client(45, (3389,), 1, at=7200)]           # that one is not in the time searched
    be = CaseBackend(Config(backend="case"), flows=flows)
    ask = lambda way="in", order="top", n=100, **k: {p["peer"]: p for p in be.neighbors(H, way, utc(T), utc(T + 3600), n, order, [], **k)["peers"]}   # noqa: E731,E501
    found = ask()
    assert {ip for ip, p in found.items() if p["ordinary"] is not True} == {f"10.0.1.{i}" for i in (41, 42, 43, 44)}
    assert found["10.0.1.41"]["ports"] == [53, 88, 135, 389, 445] and found["10.0.1.41"]["ordinary"] is False
    # Asked for by another order, or the other way: nobody is.
    assert {p["ordinary"] for o in ("bottom", "bytes") for p in ask(order=o).values()} == {None}
    out = be.neighbors("10.0.1.1", "out", utc(T), utc(T + 3600), 5, "top", [])["peers"]
    assert [p["ordinary"] for p in out] == [None]
    r = case_client(tmp_path, flows).get("/api/neighbors", query_string={"ip": H, "ts": iso(T + 3000), "limit": 100}).json
    assert {p["peer"]: p["ordinary"] for p in r["peers"]} == {ip: p["ordinary"] for ip, p in found.items()}


def test_neighbors_by_volume(tmp_path):
    """D52: the one that read the most is first, however few its connections; those whose bytes the evidence
    doesn't give come last, and are counted."""
    def some(peer, n, size, at=0, **more):
        return [replace(flow(peer, H, 445, T + at + i), bytes=size, **more) for i in range(n)]
    flows = [*some("10.0.0.1", 10, 100), *some("10.0.0.2", 1, 4_700_000_000), *some("10.0.0.3", 3, 200),
             *some("10.0.0.4", 2, 0), *some("10.0.0.5", 5, 0), *some("10.0.0.6", 1, 0, bytes_sent=0, bytes_received=0),
             *some("10.0.0.7", 1, 9_000_000_000, at=7200), *some("10.0.0.3", 1, 8_000_000_000, state="refused"),
             *some("10.2.0.1", 1, 1000), *some("10.0.0.8", 1, 600)]
    be = CaseBackend(Config(backend="case"), flows=flows)
    ask = lambda n, **k: be.neighbors(H, "in", utc(T), utc(T + 3600), n, "bytes", ["10.2.0.0/16"], **k)     # noqa: E731
    every = ask(50)
    assert [(p["peer"], p["bytes"], p["count"]) for p in every["peers"]] == [
        ("10.0.0.2", 4_700_000_000, 1), ("10.0.0.1", 1000, 10), ("10.0.0.3", 600, 3), ("10.0.0.8", 600, 1), ("10.0.0.6", 0, 1),
        ("10.0.0.5", None, 5), ("10.0.0.4", None, 2)]
    assert (every["distinct_peers"], every["truncated"], every["unknown_bytes"]) == (7, False, 2)
    two = ask(2)
    assert ([p["peer"] for p in two["peers"]], two["distinct_peers"], two["unknown_bytes"]) == (["10.0.0.2", "10.0.0.1"], 7, 2)
    assert "10.0.0.2" not in [p["peer"] for p in be.neighbors(H, "in", utc(T), utc(T + 3600), 3, "top", ["10.2.0.0/16"])["peers"]]
    # Only what passes the filters counts.
    c = case_client(tmp_path, [*some("10.0.0.1", 1, 9000), *some("10.0.0.2", 1, 100), *some("10.0.0.2", 2, 300, at=60),
                               *some("10.0.0.1", 2, 200, at=60)])
    r = c.get("/api/neighbors", query_string={"ip": H, "ts": iso(T + 3000), "window": "1h", "order": "bytes", "filter": "bytes < 1000"}).json
    assert [(p["peer"], p["bytes"]) for p in r["peers"]] == [("10.0.0.2", 700), ("10.0.0.1", 400)] and r["order"] == "bytes"
    r = c.get("/api/neighbors", query_string={"ip": H, "ts": iso(T + 3000), "window": "1h", "order": "top"}).json
    assert r["unknown_bytes"] is None
    # The other way, too; and nobody at all.
    out = CaseBackend(Config(backend="case"), flows=[replace(flow(H, f"10.0.0.{i}", 445, T), bytes=i) for i in (3, 8, 5)])
    assert [p["bytes"] for p in out.neighbors(H, "out", utc(T), utc(T + 60), 2, "bytes", [])["peers"]] == [8, 5]
    assert out.neighbors(H, "in", utc(T), utc(T + 60), 2, "bytes", []) == {
        "peers": [], "distinct_peers": 0, "truncated": False, "unknown_bytes": 0}


def test_case_window_math_matches_flow_starts(backend):
    # A flow starting exactly at the window edge is included (same as the Elasticsearch range).
    res = backend.neighbors(H, "in", utc(T + 10), utc(T + 10), 10, "top", [])
    assert [p["peer"] for p in res["peers"]] == ["10.0.0.1"]


def test_ports_rank_by_use_then_number():
    flows = [flow("10.0.0.1", H, 3389, T + i) for i in range(3)] + [flow("10.0.0.1", H, 445, T + 5)] + \
            [flow("10.0.0.1", H, p, T + 6) for p in (8080, 22, 80, 53, 25)]
    be = CaseBackend(Config(backend="case"), flows=flows)
    [peer] = be.neighbors(H, "in", utc(T), utc(T + 60), 10, "top", [])["peers"]
    assert peer["ports"] == [3389, 22, 25, 53, 80]


def test_flow_durations_keep_microseconds():
    f = Flow("10.0.0.1", H, 50000, 445, "tcp", T, T + 1.2345678, 2, 120, "x")
    be = CaseBackend(Config(backend="case"), flows=[f])
    [row] = be.flows("10.0.0.1", H, utc(T), utc(T), 0, 10)["flows"]
    assert row["duration"] == 1.234568


def test_the_store_answers_from_other_threads(backend):
    out = []
    t = threading.Thread(target=lambda: out.append(backend.flows(
        "10.0.0.1", H, utc(T), utc(T + 100), 0, 10)["total"]))
    t.start()
    t.join()
    assert out == [3]


# ---- the API in case mode -----------------------------------------------------------------

@pytest.fixture
def client(tmp_path):
    return case_client(tmp_path, FLOWS)


def test_api_config_and_default_anchor(client, backend):
    cfg = client.get("/api/config").get_json()
    assert cfg["backend"] == "case" and cfg["soc_pivots"] is False
    assert cfg["case"]["flows"] == 9
    # No timestamp: look back from the end of the data, or forward from its start.
    r_in = client.get(f"/api/resolve?ip={H}&direction=in").get_json()
    r_out = client.get(f"/api/resolve?ip={H}&direction=out").get_json()
    assert r_in["anchor"] == backend.summary()["end"]
    assert r_out["anchor"] == backend.summary()["start"]
    r_ts = client.get(f"/api/resolve?ip={H}&ts=2024-05-01T12:30:00Z").get_json()
    assert r_ts["anchor"] == "2024-05-01T12:30:00.000Z"


def test_flows_api_lists_a_connection_oldest_first(client):
    base = f"/api/flows?src=10.0.0.1&dst={H}&from=2024-05-01T12:00:10.000Z&to=2024-05-01T12:00:30.000Z"
    r = client.get(base + "&limit=2").get_json()
    assert (r["total"], r["offset"]) == (3, 0)
    cid = community_id("10.0.0.1", H, "tcp", 50000, 445)
    assert cid.startswith("1:")
    assert r["flows"] == [
        {"start": "2024-05-01T12:00:10.000Z", "duration": 1.0, "sport": 50000, "dport": 445,
         "proto": "tcp", "packets": 2, "bytes": 120, "bytes_sent": None, "bytes_received": None, "protocols": ["smb"],
         "state": None, "community_id": cid, "accounts": []},
        {"start": "2024-05-01T12:00:20.000Z", "duration": 1.0, "sport": 50000, "dport": 445,
         "proto": "tcp", "packets": 2, "bytes": 120, "bytes_sent": None, "bytes_received": None, "protocols": ["smb"],
         "state": None, "community_id": cid, "accounts": []}]
    r = client.get(base + "&limit=2&offset=2").get_json()
    assert [(f["start"], f["dport"]) for f in r["flows"]] == [("2024-05-01T12:00:30.000Z", 3389)]
    assert client.get(base + "&offset=3").get_json()["flows"] == []
    # The analyst's time range narrows the list; outside it there is nothing.
    r = client.get(base + "&range_from=2024-05-01T12:00:15Z").get_json()
    assert r["total"] == 2 and r["start"] == "2024-05-01T12:00:15.000Z"
    assert client.get(base + "&range_to=2024-05-01T12:00:05Z").get_json()["total"] == 0
    assert client.get(f"/api/flows?src=10.0.0.9&dst={H}&from=2024-05-01T12:00:10Z").get_json()["total"] == 0


@pytest.mark.parametrize("query", [
    f"src=10.0.0.1&dst={H}",                                        # no from
    f"src=nope&dst={H}&from=2024-05-01T12:00:10Z",
    f"src=10.0.0.1&dst={H}&from=2024-05-01T12:00:10Z&offset=x",
    f"src=10.0.0.1&dst={H}&from=2024-05-01T12:00:10Z&range_from=2024-05-02T00:00:00Z"
    "&range_to=2024-05-01T00:00:00Z",                                # range ends before it starts
])
def test_flows_api_validation(client, query):
    assert client.get(f"/api/flows?{query}").status_code == 400


def test_time_range_limits_neighbors_and_the_default_anchor(client, backend):
    base = f"/api/neighbors?ip={H}&direction=in&ts=2024-05-01T13:00:00Z&window=24h"

    def peers(extra):
        return {p["peer"]: p["count"] for p in client.get(base + extra).get_json()["peers"]}
    assert peers("")["10.0.0.1"] == 3
    assert peers("&range_from=2024-05-01T12:00:15Z&range_to=2024-05-01T12:00:45Z") == {
        "10.0.0.1": 2, "10.0.0.2": 1}
    assert peers("&range_from=2024-05-02T00:00:00Z") == {}               # window before the range
    # No timestamp: the range's end (inbound) or start (outbound), if inside the data.
    resolve = f"/api/resolve?ip={H}&direction="
    assert client.get(resolve + "in&range_to=2024-05-01T12:30:00Z").get_json()["anchor"] == \
        "2024-05-01T12:30:00.000Z"
    assert client.get(resolve + "out&range_from=2024-05-01T12:30:00Z").get_json()["anchor"] == \
        "2024-05-01T12:30:00.000Z"
    assert client.get(resolve + "in&range_to=2030-01-01T00:00:00Z").get_json()["anchor"] == \
        backend.summary()["end"]
    assert client.get(resolve + "out&range_from=2020-01-01T00:00:00Z").get_json()["anchor"] == \
        backend.summary()["start"]


def test_api_neighbors_from_pcap_directory(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [
        (T, tcp("10.0.0.5", H, 50000, 445, SYN)), (T + 0.001, tcp(H, "10.0.0.5", 445, 50000, SYN | ACK)),
        (T + 10, udp(H, "10.0.0.53", 40000, 53, b"q")),
    ])
    cfg = Config(backend="case", case_paths=[str(d)], exclude_file=str(tmp_path / "ex.json"),
                 compromised_file=str(tmp_path / "compromised.json"))
    client = create_app(cfg).test_client()
    res = client.get(f"/api/neighbors?ip={H}&direction=in&ts=2024-05-01T13:00:00Z&window=24h").get_json()
    assert [(p["peer"], p["count"], p["ports"]) for p in res["peers"]] == [("10.0.0.5", 1, [445])]
    res = client.get(f"/api/neighbors?ip={H}&direction=out&ts=2024-05-01T11:00:00Z&window=24h").get_json()
    assert [(p["peer"], p["ports"]) for p in res["peers"]] == [("10.0.0.53", [53])]


def test_an_empty_case_works_end_to_end(tmp_path):
    c = case_client(tmp_path, [])
    assert c.get("/api/config").get_json()["case"] == {
        "flows": 0, "refused": 0, "denied": 0, "hosts": 0, "start": None, "end": None, "dns_names": 0, "leases": 0, "dhcp_read_as_utc": [], "logons": 0,
                                 "clocks": {"tolerance": 0.001, "corrected": 0, "groups": 0, "total": 0, "list": []},
                                 "unread": {"files": 0, "in_part": 0, "total": 0, "list": []}}
    assert c.get(f"/api/resolve?ip={H}&direction=in").status_code == 200
    assert c.get(f"/api/neighbors?ip={H}&ts=2024-05-01T12:00:00Z").get_json()["peers"] == []
    assert c.get(f"/api/flows?src=10.0.0.1&dst={H}&from=2024-05-01T12:00:00Z").get_json()["total"] == 0
    assert c.get("/api/paths").get_json()["pairs"] == []
    assert c.get(f"/api/paths?src=10.0.0.1&dst={H}").get_json()["paths"] == []
    assert c.get(f"/api/threatline?a=10.0.0.1&b={H}&from=2024-05-01T12:00:00Z").status_code == 400


def test_analysis_needs_case_backend(tmp_path):
    cfg = Config(backend="demo", compromised_file=str(tmp_path / "c.json"))
    c = create_app(cfg, DemoBackend(cfg), ExcludeStore(str(tmp_path / "ex.json"))).test_client()
    assert c.get("/api/config").get_json()["analysis"] is False
    assert c.get("/api/paths").status_code == 501
    assert c.get(f"/api/paths?src=10.0.0.5&dst={H}").status_code == 501
    assert c.get(f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z").status_code == 501


# ---- threat lines -------------------------------------------------------------------------

CHAIN = [flow("203.0.113.66", "10.0.0.5", 443, T), flow("10.0.0.5", H, 445, T + 600),
         flow(H, "10.0.0.20", 3389, T + 1200), flow(H, "10.0.0.20", 3389, T + 1300),
         flow("10.0.0.20", "10.0.0.30", 22, T - 600)]   # before the chain: not on it


@pytest.fixture
def chain_client(tmp_path):
    return case_client(tmp_path, CHAIN)


def test_threatline_api(chain_client):
    r = chain_client.get(f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z").get_json()
    roles = {n["id"]: n["role"] for n in r["nodes"]}
    assert roles == {"10.0.0.5": "selected", H: "selected", "203.0.113.66": "up", "10.0.0.20": "down"}
    edges = {(e["source"], e["target"]): e for e in r["edges"]}
    assert set(edges) == {("10.0.0.5", H), ("203.0.113.66", "10.0.0.5"), (H, "10.0.0.20")}
    assert edges[(H, "10.0.0.20")]["count"] == 2 and edges[(H, "10.0.0.20")]["ports"] == [3389]
    assert edges[(H, "10.0.0.20")]["protocols"] == ["rdp"]
    assert edges[(H, "10.0.0.20")]["role"] == "down" and not r["truncated"]
    # Excluded hosts are not traversed.
    chain_client.post("/api/excludes", json={"entry": "10.0.0.20"}, headers=WRITE)
    r = chain_client.get(f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z").get_json()
    assert "10.0.0.20" not in {n["id"] for n in r["nodes"]}


@pytest.mark.parametrize("query,status", [
    (f"a=10.0.0.5&b={H}", 400),                                       # no from
    (f"a=10.0.0.5&b={H}&from=2024-05-01T15:00:00Z", 400),             # no flows then
    (f"a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z&hops=0", 400),
    (f"a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z&window=90d", 400),
])
def test_threatline_validation(chain_client, query, status):
    assert chain_client.get(f"/api/threatline?{query}").status_code == status


def test_threatline_to_before_from(chain_client):
    r = chain_client.get(f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z&to=2024-05-01T12:00:00Z")
    assert r.status_code == 400 and r.get_json()["error"] == "to is before from"


def test_a_threat_line_needs_flows_in_its_time_range(backend):
    with pytest.raises(ValidationError, match=f"no flows from 10.0.0.1 to {H} in that time range"):
        backend.threat_line("10.0.0.1", H, utc(T + 1000), utc(T + 1000), timedelta(days=1), 6, [], 300)


def test_threat_line_nodes_and_edges_in_detail():
    # X reaches A before the selected hop and B reaches X after it: X is on both sides.
    A, B, X = "10.0.0.1", "10.0.0.2", "10.0.0.3"
    flows = [flow(X, A, 1, T), flow(A, B, 2, T + 10), flow(A, B, 2, T + 20), flow(B, X, 3, T + 30)]
    be = CaseBackend(Config(backend="case"), flows=flows)
    r = be.threat_line(A, B, utc(T + 10), utc(T + 20), timedelta(days=1), 6, [], 300)
    nodes = {n["id"]: n for n in r["nodes"]}
    assert nodes[A] == {"id": A, "role": "selected", "time": "2024-05-01T12:00:20.000Z", "hops": 0}
    assert nodes[B] == {"id": B, "role": "selected", "time": "2024-05-01T12:00:10.000Z", "hops": 0}
    assert nodes[X]["role"] == "both"
    edges = {(e["source"], e["target"]): e for e in r["edges"]}
    assert (edges[(A, B)]["role"], edges[(A, B)]["count"]) == ("selected", 2)
    assert not r["truncated"]


def test_threat_line_truncated_on_one_side_only():
    A, B = "10.0.0.1", "10.0.0.2"
    flows = [flow("10.0.0.11", A, 1, T), flow("10.0.0.12", A, 1, T), flow(A, B, 2, T + 10),
             flow(B, "10.0.0.21", 3, T + 20)]
    be = CaseBackend(Config(backend="case"), flows=flows)
    r = be.threat_line(A, B, utc(T + 10), utc(T + 10), timedelta(days=1), 6, [], 2)
    assert r["truncated"] is True            # up hit the cap; down did not


def test_threat_line_cap_from_the_config(tmp_path):
    flows = [flow("10.0.0.11", "10.0.0.1", 1, T), flow("10.0.0.12", "10.0.0.1", 1, T),
             flow("10.0.0.1", "10.0.0.2", 2, T + 10)]
    c = case_client(tmp_path, flows, threat_max_hosts=2)
    r = c.get("/api/threatline?a=10.0.0.1&b=10.0.0.2&from=2024-05-01T12:00:10Z").get_json()
    assert r["truncated"] is True and len([n for n in r["nodes"] if n["role"] == "up"]) == 1


# ---- compromised hosts and attack paths ---------------------------------------------------

def test_compromised_hosts_crud(chain_client):
    c = chain_client
    r = c.get("/api/compromised").get_json()
    assert (r["hosts"], r["marked"], r["flows"]) == ([], [], [])
    assert c.post("/api/compromised", json={"ip": H}).status_code == 403      # CSRF header
    r = c.post("/api/compromised", json={"ip": H, "time": "2024-05-01T12:10:00Z", "note": "EDR"},
               headers=WRITE).get_json()
    assert r["hosts"] == [{"ip": H, "time": "2024-05-01T12:10:00.000Z", "since": None, "note": "EDR", "direct": True, "count": 1}]
    assert [told(m) for m in r["marked"]] == [{"ip": H, "time": "2024-05-01T12:10:00.000Z", "since": None, "note": "EDR"}]
    r = c.post("/api/compromised", json={"ip": H, "time": "2024-05-01T12:10:00Z", "since": "2024-05-01T11:00:00Z"},
               headers=WRITE).get_json()
    since = {"since": "2024-05-01T11:00:00.000Z"}
    assert [told(m) for m in r["marked"]] == [{"ip": H, "time": "2024-05-01T12:10:00.000Z", "note": "EDR", **since}]
    r = c.post("/api/compromised", json={"ip": H, "time": ""}, headers=WRITE).get_json()
    assert [told(m) for m in r["marked"]] == [{"ip": H, "time": None, "note": "EDR", **since}]   # re-mark replaces, keeps the rest
    r = c.post("/api/compromised", json={"ip": H, "time": "", "since": "", "note": ""}, headers=WRITE).get_json()
    assert [told(m) for m in r["marked"]] == [{"ip": H, "time": None, "since": None, "note": ""}]    # unless given it
    assert c.post("/api/compromised", json={"ip": H, "since": "soon"}, headers=WRITE).status_code == 400
    assert c.post("/api/compromised", json={"ip": "nope"}, headers=WRITE).status_code == 400
    assert c.post("/api/compromised", json={"ip": H, "time": "soon"}, headers=WRITE).status_code == 400
    r = c.delete("/api/compromised", json={"ip": H}, headers=WRITE).get_json()
    assert r["hosts"] == []


def test_attack_paths_update_with_marked_hosts(chain_client):
    c = chain_client
    assert c.get("/api/paths").get_json()["pairs"] == []
    c.post("/api/compromised", json={"ip": "203.0.113.66"}, headers=WRITE)
    c.post("/api/compromised", json={"ip": "10.0.0.20", "time": "2024-05-01T13:00:00Z"}, headers=WRITE)
    [pair] = c.get("/api/paths").get_json()["pairs"]
    assert (pair["from"], pair["to"], pair["truncated"]) == ("203.0.113.66", "10.0.0.20", False)
    [p] = pair["paths"]
    assert [(h["source"], h["target"], h["dport"]) for h in p["hops"]] == [
        ("203.0.113.66", "10.0.0.5", 443), ("10.0.0.5", H, 445), (H, "10.0.0.20", 3389)]
    assert [h["protocols"] for h in p["hops"]] == [["ssl"], ["smb"], ["rdp"]]
    assert p["hops"][2]["start"] == "2024-05-01T12:20:00.000Z"     # earliest arrival
    # Marked compromised before the chain reached it: no path any more.
    c.post("/api/compromised", json={"ip": "10.0.0.20", "time": "2024-05-01T12:15:00Z"}, headers=WRITE)
    assert c.get("/api/paths").get_json()["pairs"] == []


def test_attack_paths_preview_ten_per_pair(tmp_path):
    flows = [flow("10.4.0.2", f"10.4.1.{i}", 445, T + i) for i in range(12)] + \
            [flow(f"10.4.1.{i}", "10.5.0.3", 3389, T + 100 + i) for i in range(12)]
    c = case_client(tmp_path, flows)
    c.post("/api/compromised", json={"ip": "10.4.0.2"}, headers=WRITE)
    c.post("/api/compromised", json={"ip": "10.5.0.3"}, headers=WRITE)
    [pair] = c.get("/api/paths").get_json()["pairs"]
    assert len(pair["paths"]) == 10 and pair["truncated"] is True
    r = c.get("/api/paths?src=10.4.0.2&dst=10.5.0.3").get_json()
    assert len(r["paths"]) == 12 and r["truncated"] is False


def test_time_range_limits_threat_lines_and_attack_paths(chain_client):
    c = chain_client
    line = f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:10:00Z"
    r = c.get(line + "&range_from=2024-05-01T12:05:00Z").get_json()
    roles = {n["id"]: n["role"] for n in r["nodes"]}
    assert "203.0.113.66" not in roles and roles["10.0.0.20"] == "down"     # 12:00 hop cut off
    r = c.get(line + "&range_to=2024-05-01T12:20:30Z").get_json()
    counts = {(e["source"], e["target"]): e["count"] for e in r["edges"]}
    assert counts[(H, "10.0.0.20")] == 1                                     # 12:21:40 flow cut off
    assert c.get(line + "&range_from=2024-05-01T12:15:00Z").status_code == 400  # hop itself outside

    c.post("/api/compromised", json={"ip": "203.0.113.66"}, headers=WRITE)
    c.post("/api/compromised", json={"ip": "10.0.0.20", "time": "2024-05-01T13:00:00Z"}, headers=WRITE)
    assert len(c.get("/api/paths").get_json()["pairs"]) == 1
    assert c.get("/api/paths?range_from=2024-05-01T12:05:00Z").get_json()["pairs"] == []
    assert len(c.get("/api/paths?range_to=2024-05-01T12:20:00Z").get_json()["pairs"]) == 1


def test_hop_limits_accepted_by_the_api(chain_client):
    for hops, status in ((1, 200), (20, 200), (0, 400), (21, 400)):
        r = chain_client.get(f"/api/paths?hops={hops}")
        assert r.status_code == status, hops
    assert chain_client.get("/api/paths?hops=21").get_json()["error"] == "hops must be between 1 and 20"


# ---- paths between two hosts --------------------------------------------------------------

# 10.4.0.2 is compromised; 10.5.0.3, on another subnet, matches a different IOC. Ways across:
# through the jump host 10.9.0.1, through the file server 10.4.0.9, or through both.
A, B, JUMP, FS = "10.4.0.2", "10.5.0.3", "10.9.0.1", "10.4.0.9"


LATERAL = [flow(A, JUMP, 445, T + 100), flow(JUMP, B, 3389, T + 200), flow(A, FS, 445, T + 50),
           flow(FS, JUMP, 22, T + 80), flow(FS, B, 445, T + 5000),
           flow(B, A, 445, T + 10),                     # B connecting to A: no hop A -> B
           flow(JUMP, B, 3389, T - 100)]                # before A was reached


@pytest.fixture
def lateral(tmp_path):
    return lambda **cfg_args: case_client(tmp_path, LATERAL, **cfg_args)


def route(path):
    return [path["hops"][0]["source"]] + [h["target"] for h in path["hops"]]


def test_the_hop_limit_comes_from_the_config(lateral):
    c = lateral(threat_hops=1)
    assert c.get("/api/config").get_json()["threat_hops"] == 1
    assert c.get(f"/api/paths?src={A}&dst={B}").get_json()["paths"] == []         # every way takes 2+ hops
    assert c.get(f"/api/paths?src={A}&dst={B}&hops=2").get_json()["paths"]


def test_every_path_between_two_hosts(lateral):
    c = lateral()
    r = c.get(f"/api/paths?src={A}&dst={B}").get_json()
    assert (r["src"], r["dst"], r["truncated"]) == (A, B, False)
    assert [route(p) for p in r["paths"]] == [[A, JUMP, B], [A, FS, B], [A, FS, JUMP, B]]
    assert [(h["start"], h["dport"]) for h in r["paths"][2]["hops"]] == [
        ("2024-05-01T12:00:50.000Z", 445), ("2024-05-01T12:01:20.000Z", 22),
        ("2024-05-01T12:03:20.000Z", 3389)]
    # B's IOC time: the path must reach it by then. A's: the first hop leaves after it.
    r = c.get(f"/api/paths?src={A}&dst={B}&dst_time=2024-05-01T12:16:40Z").get_json()
    assert [route(p) for p in r["paths"]] == [[A, JUMP, B], [A, FS, JUMP, B]]
    r = c.get(f"/api/paths?src={A}&dst={B}&src_time=2024-05-01T12:01:00Z").get_json()
    assert [route(p) for p in r["paths"]] == [[A, JUMP, B]]
    # The other way round there is only B's own connection to A: hops follow who connected.
    assert [route(p) for p in c.get(f"/api/paths?src={B}&dst={A}").get_json()["paths"]] == [[B, A]]
    # Excluded hosts, the hop limit and the time range all apply.
    c.post("/api/excludes", json={"entry": JUMP}, headers=WRITE)
    assert [route(p) for p in c.get(f"/api/paths?src={A}&dst={B}").get_json()["paths"]] == [[A, FS, B]]
    c.delete("/api/excludes", json={"entry": JUMP}, headers=WRITE)
    assert len(c.get(f"/api/paths?src={A}&dst={B}&hops=2").get_json()["paths"]) == 2
    r = c.get(f"/api/paths?src={A}&dst={B}&range_to=2024-05-01T12:05:00Z").get_json()
    assert [route(p) for p in r["paths"]] == [[A, JUMP, B], [A, FS, JUMP, B]]


def test_path_list_is_capped_shortest_first(lateral):
    r = lateral(max_paths=1).get(f"/api/paths?src={A}&dst={B}").get_json()
    assert [route(p) for p in r["paths"]] == [[A, JUMP, B]] and r["truncated"] is True


def test_expanding_a_host_with_several_times(tmp_path):
    # A first reached at 12:00 and last at 14:00; Window 1 h.
    T1, hour = T + 3600, 3600
    flows = [flow("10.7.0.8", A, 445, T - 1.5 * hour), flow("10.7.0.9", A, 445, T - 0.5 * hour), flow(A, "10.7.0.1", 445, T + 0.5 * hour),
             flow(A, "10.7.0.2", 445, T1 + 0.5 * hour), flow(A, "10.7.0.3", 445, T + 2.5 * hour), flow(A, "10.7.0.4", 445, T + 4 * hour),
             replace(flow(A, "10.7.0.5", 445, T - 2 * hour), end=T + 5 * hour)]
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False)
    c = create_app(cfg, CaseBackend(cfg, flows=flows), ExcludeStore(str(tmp_path / "ex.json"))).test_client()

    def peers(direction, q=""):
        r = c.get(f"/api/neighbors?ip={A}&direction={direction}&ts=2024-05-01T12:00:00Z&window=1h{q}").get_json()
        return {p["peer"][-1]: (p["open_from"][11:16], p["open_to"][11:16]) for p in r["peers"]}
    last = "&ts_last=2024-05-01T14:00:00Z"
    assert set(peers("out")) == {"1", "5"} and set(peers("out", last)) == {"1", "2", "3", "5"}
    assert set(peers("in")) == {"9"} and set(peers("in", last)) == {"9"}            # to an hour before the first
    # When each was open, within the time looked at: what a map takes the peer to have been reached at.
    assert peers("out", last)["5"] == ("12:00", "15:00") and peers("out", last)["1"] == ("12:30", "12:30")
    # Marked, it can be left at any time after: the Window no longer ends it.
    c.post("/api/compromised", json={"ip": A}, headers=WRITE)
    assert set(peers("out")) == {"1", "2", "3", "4", "5"} and peers("out")["5"] == ("12:00", "17:00")
    assert set(peers("in")) == {"9"}
    assert set(peers("out", "&range_to=2024-05-01T13:00:00Z")) == {"1", "5"}
    assert c.get(f"/api/neighbors?ip={A}&direction=out&ts=2024-05-01T12:00:00Z&ts_last=soon").status_code == 400


def test_a_connection_first_seen_with_the_data_is_found(tmp_path):
    # Fix plan, item 30: a start in nanoseconds, rounded up in the API's milliseconds, and the
    # first flow of the case: a host marked with no time reaches back to it.
    first = T + 0.123456789
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False)
    c = create_app(cfg, CaseBackend(cfg, flows=[flow(A, B, 445, first), flow(B, FS, 445, T + 60)]),
                   ExcludeStore(str(tmp_path / "ex.json"))).test_client()
    for ip in (A, FS):
        c.post("/api/compromised", json={"ip": ip}, headers=WRITE)
    [pair] = c.get("/api/paths").get_json()["pairs"]
    assert [route(p) for p in pair["paths"]] == [[A, B, FS]]


@pytest.mark.parametrize("query", [f"src={A}&dst={A}", f"src={A}&dst=nope", f"src={A}",
                                   f"src={A}&dst={B}&src_time=soon"])
def test_paths_between_validation(lateral, query):
    assert lateral().get(f"/api/paths?{query}").status_code == 400


# ---- times the UI rounds to the millisecond -----------------------------------------------

def test_submillisecond_times_survive_the_round_trip(tmp_path):
    # The UI only ever sees times rounded down to the millisecond.
    t = T + 0.000731
    flows = [flow("10.0.0.5", H, 445, t), flow(H, "10.0.0.20", 3389, t + 0.25)]
    c = case_client(tmp_path, flows)
    r = c.get(f"/api/threatline?a=10.0.0.5&b={H}&from=2024-05-01T12:00:00.000Z"
              "&to=2024-05-01T12:00:00.000Z")
    assert r.status_code == 200 and {n["id"] for n in r.get_json()["nodes"]} == {"10.0.0.5", H, "10.0.0.20"}
    c.post("/api/compromised", json={"ip": "10.0.0.5", "time": "2024-05-01T12:00:00.000Z"}, headers=WRITE)
    c.post("/api/compromised", json={"ip": "10.0.0.20", "time": "2024-05-01T12:00:00.250Z"}, headers=WRITE)
    assert len(c.get("/api/paths").get_json()["pairs"]) == 1


def test_the_time_range_allows_the_ui_rounding_at_its_start(client):
    # Flows last from one whole second to the next; a range starting at the millisecond one ends
    # keeps it, and one two later doesn't (UI times are rounded down to the millisecond).
    base = f"/api/neighbors?ip={H}&direction=in&ts=2024-05-01T13:00:00Z&window=24h"
    peers = lambda q: {p["peer"] for p in client.get(base + q).get_json()["peers"]}  # noqa: E731
    assert "10.0.0.2" in peers("&range_from=2024-05-01T12:00:41.001Z")
    assert "10.0.0.2" not in peers("&range_from=2024-05-01T12:00:41.002Z")


def test_search_bounds_allow_the_ui_rounding(tmp_path):
    # The second hop starts 0.4 ms into a millisecond; a range starting at that millisecond
    # (as the UI writes it) must keep it.
    flows = [flow("10.0.0.1", "10.0.0.2", 445, T), flow("10.0.0.2", "10.0.0.3", 445, T + 60.0004)]
    c = case_client(tmp_path, flows)
    r = c.get("/api/paths?src=10.0.0.2&dst=10.0.0.3&range_from=2024-05-01T12:01:00.000Z").get_json()
    assert len(r["paths"]) == 1
    r = c.get("/api/threatline?a=10.0.0.1&b=10.0.0.2&from=2024-05-01T12:00:00Z"
              "&range_from=2024-05-01T12:00:00.000Z&range_to=2024-05-01T12:01:00.000Z").get_json()
    assert "10.0.0.3" in {n["id"] for n in r["nodes"]}


def test_every_answer_counts_a_flow_at_the_millisecond_it_starts_and_ends(tmp_path):
    """The UI knows a flow's times rounded down to the millisecond. Whatever is asked about that very millisecond has the
    flow in it, and a millisecond earlier or two later nothing has."""
    a, b, start, end = "10.0.0.5", "10.0.0.20", T + 60.0004, T + 7260.0004
    whole = {"from": iso(T), "to": iso(T + 9000)}
    one = Flow(a, b, 50000, 445, "tcp", start, end, 9, 900, "x.pcap", "smb", "", 600, 300)
    c = case_client(tmp_path, [one, flow(b, a, 445, T + 20000)])
    c.post("/api/compromised", json={"ip": a, "time": iso(T)}, headers=WRITE)

    def counts(lo, hi):
        """What each answer has of the flow in the time range from lo to hi."""
        ask = lambda path, **body: c.post(path, json={"range_from": lo, "range_to": hi, **body}, headers=WRITE).get_json()  # noqa: E731
        pair, drawn = {"src": a, "dst": b, **whole}, [{"source": a, "target": b, **whole}]
        near = {"ip": a, "direction": "out", "ts": iso(T), "window": "7d"}
        return {"neighbors": sum(p["count"] for p in ask("/api/neighbors", **near)["peers"]),
                "neighbors, bytes": sum(p["count"] for p in ask("/api/neighbors", order="bytes", **near)["peers"]),
                "protocols": sum(p["flows"] for p in ask("/api/protocols")["protocols"]),
                "contacts": sum(h["flows"] for h in ask("/api/contacts", target=b)["hosts"]),
                "flagged": sum(p["flows"] for p in ask("/api/flagged")["long"]),
                "flows": ask("/api/flows", **pair)["total"], "flows listed": len(ask("/api/flows", **pair)["flows"]),
                "edge": ask("/api/edge", **pair)["count"], "edges": ask("/api/edges", edges=drawn)["edges"][0]["count"],
                "suspect": ask("/api/suspect", edges=drawn)["edges"][0].get("suspect", 0),
                "export": len(ask("/api/export", edges=drawn)["flows"])}

    for lo, hi, n in ((T + 60, T + 60, 1), (T, T + 60, 1), (T, T + 59.999, 0), (T + 7260, T + 7260, 1), (T + 7260, T + 9000, 1),
                      (T + 7260.001, T + 9000, 1), (T + 7260.002, T + 9000, 0), (T + 3600, T + 3601, 1)):
        found = counts(iso(lo), iso(hi))
        assert found == dict.fromkeys(found, n), (lo - T, hi - T)


# ---- the case database (--db, TB_CASE_DB) -------------------------------------------------

def test_case_db_is_reused_until_the_evidence_changes(tmp_path, monkeypatch):
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", H, 50000, 445, SYN)),
                                (T + 0.001, tcp(H, "10.0.0.5", 445, 50000, SYN | ACK))])
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"))
    assert CaseBackend(cfg).summary()["flows"] == 1

    real_read = sources.read
    monkeypatch.setattr(sources, "read", lambda *a, **k: pytest.fail("evidence re-read"))
    again = CaseBackend(cfg)                                   # unchanged: reuse the file
    assert again.summary()["flows"] == 1 and again.graph.has_edge("10.0.0.5", H)

    monkeypatch.setattr(sources, "read", real_read)
    write_pcap(d / "more.pcap", [(T + 5, udp(H, "10.0.0.53", 40000, 53, b"q"))])
    assert CaseBackend(cfg).summary()["flows"] == 2           # new file: rebuilt


def test_the_evidence_has_a_tag_that_follows_the_files(tmp_path):
    """What a map keeps of the evidence it was made from (D50): the same wherever the files are, and
    whatever else is set; another with any other file."""
    def tag(d, **settings):
        cfg = Config(backend="case", case_paths=[str(d)], live_dns=False, compromised_file=str(tmp_path / "c.json"), **settings)
        return create_app(cfg, CaseBackend(cfg)).test_client().get("/api/config").get_json()["evidence"]

    def capture(path, peer):
        write_pcap(path, [(T, tcp(peer, H, 50000, 445, SYN)), (T + 0.001, tcp(H, peer, 445, 50000, SYN | ACK))])

    one, moved, other = (tmp_path / d for d in ("one", "moved", "other"))
    for d in (one, moved, other):
        d.mkdir()
    capture(one / "a.pcap", "10.0.0.5")
    shutil.copy(one / "a.pcap", moved / "a.pcap")            # with another modification time
    capture(other / "b.pcap", "10.0.0.6")
    (tmp_path / "names.csv").write_text("10.0.0.5,ws-1\n")
    first = tag(one)
    assert first and tag(moved) == first == tag(one, hosts_file=str(tmp_path / "names.csv"), logon_tolerance="9s")
    assert tag(other) != first
    capture(one / "b.pcap", "10.0.0.6")
    assert tag(one) not in (first, tag(other))


def test_evidence_that_is_no_files_has_a_tag_too(tmp_path):
    def tag(backend, cfg=None):
        cfg = cfg or Config(backend="case", live_dns=False)
        return backend(cfg).evidence_tag()
    flows = lambda *peers: lambda cfg: CaseBackend(cfg, flows=[    # noqa: E731
        Flow(p, H, 50000, 445, "tcp", T, T + 1, 2, 120, "x.pcap", "smb") for p in peers])
    assert tag(flows("10.0.0.5")) != tag(flows("10.0.0.5", "10.0.0.6"))
    grid = lambda **k: tag(ElasticBackend, Config(**k))            # noqa: E731
    assert grid() == grid(es_url="https://localhost:9200/") != grid(es_url="https://other:9200")
    assert grid() != grid(es_index="*:so-*")
    assert tag(DemoBackend) == tag(DemoBackend)


def test_evidence_is_read_by_one_worker_per_cpu_unless_set(tmp_path, monkeypatch):
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", H, 50000, 445, SYN))])
    real_read, used = sources.read, []
    monkeypatch.setattr(sources, "read", lambda found, dns, workers, stage, *more: used.append(workers) or
                        real_read(found, dns, workers, stage, *more))
    monkeypatch.setattr(os, "cpu_count", lambda: 6)
    CaseBackend(Config(backend="case", case_paths=[str(d)]))
    CaseBackend(Config(backend="case", case_paths=[str(d)], read_workers=2))
    monkeypatch.setattr(os, "cpu_count", lambda: None)              # unknown: one
    CaseBackend(Config(backend="case", case_paths=[str(d)]))
    assert used == [6, 2, 1]


def test_two_loaders_sharing_a_db_read_the_evidence_once(tmp_path, monkeypatch):
    # gunicorn starts several workers; with TB_CASE_DB they share one file.
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", H, 50000, 445, SYN)),
                                (T + 0.001, tcp(H, "10.0.0.5", 445, 50000, SYN | ACK))])
    real_read, reads = sources.read, []

    def slow_read(*a, **k):
        reads.append(1)
        time.sleep(0.5)
        return real_read(*a, **k)
    monkeypatch.setattr(sources, "read", slow_read)
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"))
    results, errors = [], []

    def load():
        try:
            results.append(CaseBackend(cfg).summary()["flows"])
        except Exception as e:  # noqa: BLE001 - reported below
            errors.append(e)
    threads = [threading.Thread(target=load) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and results == [1, 1] and len(reads) == 1


def test_db_in_a_missing_directory_is_a_clear_error(tmp_path):
    cfg = Config(backend="case", case_db=str(tmp_path / "nowhere" / "case.db"))
    with pytest.raises(SourceError, match="nowhere"):
        CaseBackend(cfg, flows=FLOWS)


def test_database_errors_name_the_problem(tmp_path):
    with pytest.raises(SourceError, match="can't write the case database"):
        CaseBackend(Config(backend="case", case_db=str(tmp_path)), flows=FLOWS)     # a directory


def test_the_temporary_store_is_never_in_the_working_directory():
    be = CaseBackend(Config(backend="case"), flows=FLOWS)
    path = os.path.abspath(be.store.path)
    assert path.startswith(os.path.abspath(tempfile.gettempdir()) + os.sep)
    assert os.path.dirname(path) != os.getcwd()


def test_expansions_before_and_after_the_anchor_either_way(client):
    # H connected out to 10.0.0.20 at T+70 and was connected to by 10.0.0.1 at T+10..30. From an
    # anchor at T+100: outbound before finds 10.0.0.20, outbound after (the default) nothing;
    # from T+5: inbound after finds 10.0.0.1, 10.0.0.2, 10.1.0.7 and 10.0.0.3 within the window.
    base = f"/api/neighbors?ip={H}&window=1h"
    late, early = "&ts=2024-05-01T12:01:40Z", "&ts=2024-05-01T12:00:05Z"
    r = client.get(base + "&direction=out&time=before" + late).get_json()
    assert (r["time"], r["start"], r["end"]) == ("before", "2024-05-01T11:01:40.000Z", "2024-05-01T12:01:40.000Z")
    assert [p["peer"] for p in r["peers"]] == ["10.0.0.20"]
    assert client.get(base + "&direction=out" + late).get_json()["peers"] == []
    assert client.get(base + "&direction=out" + late).get_json()["time"] == "after"
    r = client.get(base + "&direction=in&time=after" + early).get_json()
    assert r["time"] == "after"
    assert sorted(p["peer"] for p in r["peers"]) == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.1.0.7"]
    assert client.get(base + "&direction=in" + early).get_json()["time"] == "before"
    r = client.get(base + "&direction=in&time=sideways" + early)
    assert r.status_code == 400 and r.get_json()["error"] == "time must be 'before' or 'after'"


# ---- who talked to it (ATK-11) ------------------------------------------------------------

OUT1, OUT2 = "203.0.113.66", "203.0.113.67"
CONTACTS = [
    flow(OUT1, "10.0.0.5", 443, T),                          # in: OUT1 opened it
    flow("10.0.0.6", OUT1, 443, T + 60), flow("10.0.0.6", OUT1, 443, T + 120),   # out, twice
    flow("10.0.0.7", OUT2, 8080, T + 30),                    # to the other address in the /24
    flow("8.8.8.8", OUT1, 53, T + 10),                       # an outside host: not listed
    flow(OUT1, OUT2, 22, T + 20),                            # the target's own addresses
    flow("10.0.0.6", "10.0.0.5", 445, T + 200),              # not with the target
]


def contacts_client(tmp_path, **cfg_args):
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False,
                 exclude_file=str(tmp_path / "ex.json"), **cfg_args)
    backend = CaseBackend(cfg, flows=CONTACTS, dns={"evil.example": {OUT1: [T, T]}, "cdn.evil.example": {OUT2: [T, T]}})
    return create_app(cfg, backend).test_client()


def test_inside_hosts_that_talked_to_an_address(tmp_path):
    c = contacts_client(tmp_path)
    r = c.get(f"/api/contacts?target={OUT1}").get_json()
    assert (r["target"], r["kind"], r["addresses"], r["start"], r["end"]) == (OUT1, "address", [OUT1], None, None)
    assert r["hosts"] == [
        {"ip": "10.0.0.5", "flows": 1, "out": 0, "in": 1, "first_seen": "2024-05-01T12:00:00.000Z",
         "last_seen": "2024-05-01T12:00:01.000Z", "peers": [OUT1]},
        {"ip": "10.0.0.6", "flows": 2, "out": 2, "in": 0, "first_seen": "2024-05-01T12:01:00.000Z",
         "last_seen": "2024-05-01T12:02:01.000Z", "peers": [OUT1]}]                       # earliest first
    assert (r["distinct_hosts"], r["truncated"]) == (2, False)
    # The connections as the map draws them, each the way it went.
    assert [(e["source"], e["target"], e["count"], e["ports"]) for e in r["connections"]] == [
        (OUT1, "10.0.0.5", 1, [443]), ("10.0.0.6", OUT1, 2, [443])]
    # Only the first `limit` hosts' connections; every host is still listed.
    r = c.get(f"/api/contacts?target={OUT1}&limit=1").get_json()
    assert len(r["hosts"]) == 2 and [e["target"] for e in r["connections"]] == ["10.0.0.5"]


def test_a_host_that_talked_to_an_address_at_another_time_hides_no_other(tmp_path):
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False, exclude_file=str(tmp_path / "ex.json"))
    c = create_app(cfg, CaseBackend(cfg, flows=[flow(f"10.0.0.{i}", OUT1, 443, T + 60 * i) for i in (5, 6, 7)])).test_client()
    for query, there in (("range_from=2024-05-01T12:05:30Z", [6, 7]), ("range_from=2024-05-01T12:06:30Z", [7]), ("range_to=2024-05-01T12:05:30Z", [5])):
        assert [h["ip"] for h in c.get(f"/api/contacts?target={OUT1}&{query}").get_json()["hosts"]] == [f"10.0.0.{i}" for i in there]


@pytest.mark.parametrize("filtered", [False, True])
@pytest.mark.parametrize("seed", range(4))
def test_who_talked_to_a_network_is_what_counting_the_flows_gives(tmp_path, seed, filtered):
    rng, by_ip = random.Random(seed), ipaddress.ip_address
    hosts, network = [f"10.0.0.{i}" for i in (9, 10, 100, 77)], [f"203.0.113.{i}" for i in (9, 10, 100)]
    flows = []
    for _ in range(300):
        a, b = rng.choice(hosts), rng.choice([*network, "8.8.8.8"])
        a, b = (b, a) if rng.random() < 0.4 else (a, b)
        flows.append(flow(a, b, rng.choice([443, 80]), T + rng.randrange(7200), sport=rng.randrange(1024, 65536)))
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False, exclude_file=str(tmp_path / "ex.json"))
    c = create_app(cfg, CaseBackend(cfg, flows=flows)).test_client()
    c.post("/api/excludes", json={"entry": "10.0.0.77"}, headers=WRITE)
    # From the last moment of a flow to the first of another: both are still in it, to the millisecond.
    lo, hi = sorted(f.end for f in flows)[60], sorted(f.start for f in flows)[-60]
    r = c.post("/api/contacts", json={"target": "203.0.113.0/24", "filters": ["dport 443"] if filtered else [],
                                      "range_from": fmt_time(utc(lo)), "range_to": fmt_time(utc(hi))}, headers=WRITE).get_json()
    seen = [f for f in flows if f.start <= hi and f.end >= lo and (f.dport == 443 or not filtered)
            and not {f.src, f.dst} & {"10.0.0.77", "8.8.8.8"}]
    by_host = {h: [f for f in seen if h in (f.src, f.dst)] for h in hosts if h != "10.0.0.77"}
    assert sorted((h["ip"], h["flows"], h["out"], h["in"], h["peers"]) for h in r["hosts"]) == sorted(
        (h, len(fs), sum(f.src == h for f in fs), sum(f.dst == h for f in fs),
         sorted({f.dst if f.src == h else f.src for f in fs}, key=by_ip)) for h, fs in by_host.items())
    first = {h["ip"]: h["first_seen"] for h in r["hosts"]}
    assert first == {h: fmt_time(utc(max(lo, min(f.start for f in fs)))) for h, fs in by_host.items()}
    assert {h["ip"]: h["last_seen"] for h in r["hosts"]} == {h: fmt_time(utc(min(hi, max(f.end for f in fs)))) for h, fs in by_host.items()}
    assert [h["ip"] for h in r["hosts"]] == sorted(by_host, key=lambda h: (first[h], by_ip(h)))
    assert r["addresses"] == sorted({ip for f in seen for ip in (f.src, f.dst)} & set(network), key=by_ip)
    pairs = {(f.src, f.dst) for f in seen}
    inside = lambda p: (by_ip(min(p, key=network.__contains__)), by_ip(max(p, key=network.__contains__)), p[0] in hosts)  # noqa: E731
    assert [(e["source"], e["target"]) for e in r["connections"]] == sorted(pairs, key=inside)
    assert all(e["count"] == sum((f.src, f.dst) == (e["source"], e["target"]) for f in seen) for e in r["connections"])


def test_a_search_for_a_large_network_draws_only_so_many_connections(tmp_path, monkeypatch):
    """One for a /8 drew 9,967. A host whose connections would be too many is listed, for the analyst to add."""
    monkeypatch.setattr("threatbridge.web.limits.MAX_CONTACT_CONNECTIONS", 3)
    cfg = Config(backend="case", compromised_file=str(tmp_path / "c.json"), live_dns=False, exclude_file=str(tmp_path / "ex.json"))
    # Two connections, both ways; then two more, which are one too many; then one.
    flows = [flow("10.0.0.5", OUT1, 443, T), flow(OUT1, "10.0.0.5", 443, T + 1), flow("10.0.0.6", OUT1, 443, T + 2),
             flow("10.0.0.6", OUT2, 443, T + 3), flow("10.0.0.7", OUT2, 443, T + 4), flow("10.0.0.8", OUT2, 443, T + 5)]
    c = create_app(cfg, CaseBackend(cfg, flows=flows)).test_client()
    drawn = lambda query: [(e["source"], e["target"]) for e in c.get(f"/api/contacts?target=203.0.113.0/24{query}").get_json()["connections"]]  # noqa: E731
    assert drawn("") == [(OUT1, "10.0.0.5"), ("10.0.0.5", OUT1), ("10.0.0.7", OUT2)]
    assert drawn("&limit=2") == [(OUT1, "10.0.0.5"), ("10.0.0.5", OUT1)]                  # of the first two hosts, still
    r = c.get("/api/contacts?target=203.0.113.0/24").get_json()
    assert ([h["ip"] for h in r["hosts"]], r["truncated"]) == (["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"], False)


def test_a_cut_list_of_hosts_that_talked_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr("threatbridge.web.limits.MAX_CONTACTS", 1)
    r = contacts_client(tmp_path).get(f"/api/contacts?target={OUT1}").get_json()
    assert ([h["ip"] for h in r["hosts"]], r["distinct_hosts"], r["truncated"]) == (["10.0.0.5"], 2, True)
    monkeypatch.setattr("threatbridge.web.limits.MAX_CONTACTS", 2)
    r = contacts_client(tmp_path).get(f"/api/contacts?target={OUT1}").get_json()
    assert (len(r["hosts"]), r["truncated"]) == (2, False)


def test_a_network_and_a_domain_stand_for_their_addresses(tmp_path):
    c = contacts_client(tmp_path)
    r = c.get("/api/contacts?target=203.0.113.0/24").get_json()
    assert (r["kind"], r["addresses"]) == ("network", [OUT1, OUT2])
    assert [(h["ip"], h["peers"]) for h in r["hosts"]] == [("10.0.0.5", [OUT1]), ("10.0.0.7", [OUT2]),
                                                           ("10.0.0.6", [OUT1])]
    r = c.get("/api/contacts?target=evil.example").get_json()          # the capture's DNS answers
    assert (r["kind"], r["addresses"], [h["ip"] for h in r["hosts"]]) == ("domain", [OUT1], ["10.0.0.5", "10.0.0.6"])
    r = c.get("/api/contacts?target=*.evil.example").get_json()
    assert (r["addresses"], [h["ip"] for h in r["hosts"]]) == ([OUT2], ["10.0.0.7"])
    r = c.get("/api/contacts?target=nothing.example").get_json()       # never answered: nobody
    assert (r["addresses"], r["hosts"], r["distinct_hosts"]) == ([], [], 0)


def test_contacts_follow_the_time_range_filters_and_excludes(tmp_path):
    c = contacts_client(tmp_path)
    r = c.get(f"/api/contacts?target={OUT1}&range_from=2024-05-01T12:01:30Z").get_json()
    assert r["start"] == "2024-05-01T12:01:30.000Z"
    assert [(h["ip"], h["flows"]) for h in r["hosts"]] == [("10.0.0.6", 1)]
    r = c.post("/api/contacts", json={"target": OUT1, "filters": ["NOT host 10.0.0.6"]}, headers=WRITE).get_json()
    assert [h["ip"] for h in r["hosts"]] == ["10.0.0.5"]
    c.post("/api/excludes", json={"entry": "10.0.0.5"}, headers=WRITE)
    assert [h["ip"] for h in c.get(f"/api/contacts?target={OUT1}").get_json()["hosts"]] == ["10.0.0.6"]


def test_inside_is_a_setting(tmp_path):
    c = contacts_client(tmp_path, internal_nets=["10.0.0.6/32", "8.8.8.0/24"])
    assert c.get("/api/config").get_json()["internal_nets"] == ["10.0.0.6", "8.8.8.0/24"]
    assert [h["ip"] for h in c.get(f"/api/contacts?target={OUT1}").get_json()["hosts"]] == ["8.8.8.8", "10.0.0.6"]
    outside = {(way, p["peer"]): p["outside"] for way in ("in", "out")
               for p in c.get(f"/api/neighbors?ip={OUT1}&direction={way}&time=before&window=30d").get_json()["peers"]}
    assert outside == {("out", "10.0.0.5"): True, ("out", OUT2): True, ("in", "10.0.0.6"): False, ("in", "8.8.8.8"): False}
    with pytest.raises(ValidationError, match="TB_INTERNAL_NETS: not an IP network: 'lan'"):
        contacts_client(tmp_path, internal_nets=["lan"])


def test_contacts_need_a_target_and_the_case_backend(tmp_path):
    c = contacts_client(tmp_path)
    assert c.get("/api/config").get_json()["contacts"] is True
    for bad in ("", "?target=", "?target=not a name!"):
        r = c.get("/api/contacts" + bad)
        assert r.status_code == 400 and "invalid IP, CIDR or domain name" in r.get_json()["error"]
    cfg = Config(backend="demo", live_dns=False, compromised_file=str(tmp_path / "d.json"))
    demo = create_app(cfg, DemoBackend(cfg)).test_client()
    assert demo.get("/api/config").get_json()["contacts"] is False
    assert demo.get(f"/api/contacts?target={OUT1}").status_code == 501
