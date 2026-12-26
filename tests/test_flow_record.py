"""What a flow says of its connection: whether it got through, the bytes each way, and every
protocol it carries (docs/history/FIX_PLAN.md items 8 to 10)."""
import json
from datetime import timedelta

import pytest

import evidence
from rawbytes import ACK, RST, SYN, ethernet, pcap, session, tcp, udp
from elastic import Says
from threatbridge import filters, sources
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, ElasticBackend, Scope
from threatbridge.config import Config
from threatbridge.model import Flow
from threatbridge.query import ValidationError, parse_time
from threatbridge.store import FlowStore

T = 1_714_564_800.0                 # 2024-05-01 12:00:00 UTC
A, B, X, OUTSIDE = "10.0.0.5", "10.0.0.9", "10.0.0.20", "198.51.100.66"
WRITE = {"X-ThreatBridge": "1"}


def read(*paths):
    return sources.read(sources.find([str(p) for p in paths]), None, 1)


def case(tmp_path, *paths, **settings):
    return create_app(Config(backend="case", case_paths=[str(p) for p in paths], live_dns=False, read_workers=1,
                             exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                             sessions_dir=str(tmp_path / "s"), **settings)).test_client()


def peers(client, ip, direction, *filter_):
    """[(peer, flows)] of a host in the 30 days from the first of May, with these filters."""
    r = client.get("/api/neighbors", query_string={"ip": ip, "direction": direction, "window": "30d",
                                                   "ts": "2024-05-01T00:00:00Z", "filter": list(filter_)})
    assert r.status_code == 200, r.get_json()
    return [(p["peer"], p["count"]) for p in r.get_json()["peers"]]


def refused(client, server, sport, dport, t, data=b""):
    return [(t, tcp(client, server, sport, dport, SYN, data)), (t + 0.001, tcp(server, client, dport, sport, RST | ACK))]


# ---- connections that never got through ------------------------------------------------------------

def capture(tmp_path):
    """A to B refused three times, once with data in the SYN; A to X, and X to B, got through."""
    packets = (refused(A, B, 50000, 3389, T) + refused(A, B, 50001, 3389, T + 1) +
               refused(A, B, 50002, 3389, T + 2, b"secret" * 100) +
               session(A, X, 50003, 445, T + 60) + session(X, B, 50004, 445, T + 120))
    pcap(tmp_path / "a.pcap", [(t, ethernet(p)) for t, p in packets])
    return tmp_path / "a.pcap"


def test_a_refused_connection_shows_only_when_a_filter_asks(tmp_path):
    c = case(tmp_path, capture(tmp_path))
    summary = c.get("/api/config").get_json()["case"]
    assert (summary["flows"], summary["refused"], summary["denied"], summary["hosts"]) == (2, 3, 0, 3)
    assert peers(c, A, "out") == [(X, 1)]
    assert peers(c, A, "out", "refused") == [(B, 3)]
    assert peers(c, A, "out", "dport 3389") == [] and peers(c, A, "out", "denied") == []
    assert peers(c, A, "out", "HTTP OR refused") == [(B, 3), (X, 1)]
    assert peers(c, A, "out", "NOT refused") == [(X, 1)]
    # What the refused connection carried is there to find.
    assert peers(c, A, "out", "refused AND bytes_sent > 500") == [(B, 1)]
    url = f"/api/flows?src={A}&dst={B}&from=2024-05-01T00:00:00Z&to=2024-05-02T00:00:00Z"
    assert c.get(url).get_json()["total"] == 0
    r = c.get(url + "&filter=refused").get_json()
    assert [(f["state"], f["bytes_sent"], f["bytes_received"]) for f in r["flows"]] == [
        ("refused", 40, 40), ("refused", 40, 40), ("refused", 640, 40)]


def test_nobody_moves_over_a_connection_that_never_got_through(tmp_path):
    # With the refused connections asked for, A still reaches B only through X.
    c = case(tmp_path, capture(tmp_path))
    for host, t in ((A, "2024-05-01T11:59:00Z"), (B, "2024-05-01T12:30:00Z")):
        c.post("/api/compromised", json={"ip": host, "time": t}, headers=WRITE)
    for asked in ([], ["refused OR HTTP"]):
        r = c.get("/api/paths", query_string={"window": "24h", "filter": asked}).get_json()
        assert [[(h["source"], h["target"]) for h in p["hops"]] for pair in r["pairs"] for p in pair["paths"]] == [
            [(A, X), (X, B)]]
    r = c.get("/api/paths?window=24h&filter=refused").get_json()
    assert [p for pair in r["pairs"] for p in pair["paths"]] == []


def test_a_threat_line_and_suspects_leave_out_what_never_got_through():
    flows = [Flow(A, X, 1, 445, "tcp", T, T + 1, 1, 1, "x"), Flow(X, B, 1, 445, "tcp", T + 60, T + 61, 1, 1, "x", "smb", "denied")]
    backend, scope = CaseBackend(Config(backend="case"), flows=flows), Scope(filters.parse("denied OR NOT denied"))
    at = parse_time("2024-05-01T12:00:00Z")
    line = backend.threat_line(A, X, at, at, timedelta(hours=1), 6, [], 300, scope=scope)
    assert {n["id"] for n in line["nodes"]} == {A, X}
    # Through the denied connection itself: the two hosts, and no hops. Hidden, it isn't there.
    later = at + timedelta(seconds=60)
    line = backend.threat_line(X, B, later, later, timedelta(hours=1), 6, [], 300, scope=scope)
    assert ([n["id"] for n in line["nodes"]], line["edges"], line["truncated"]) == ([X, B], [], False)
    with pytest.raises(ValidationError, match="no flows from"):
        backend.threat_line(X, B, later, later, timedelta(hours=1), 6, [], 300)
    r = backend.suspects([(A, X, T, T), (X, B, T + 60, T + 60)], [{"ip": A, "time": None, "note": ""}], [],
                         timedelta(hours=1), 6, [], scope=scope)
    assert [e["status"] for e in r["edges"]] == ["kept", "hidden"]
    assert [p["peer"] for p in backend.neighbors(X, "out", at, at + timedelta(hours=1), 9, "top", [], scope)["peers"]] == [B]


@pytest.mark.skipif(not evidence.have_nfdump(), reason="nfdump/nfcapd not installed")
def test_a_firewall_denied_connection_isnt_one(tmp_path):
    # What a Cisco ASA exports: a connection built and torn down, and four its rules denied.
    events = [(A, B, 50000, 445, 1, T, 0, 0), (A, B, 50000, 445, 2, T + 20, 900, 1500)]
    events += [(OUTSIDE, f"10.0.0.{20 + i}", 40000 + i, 3389, 3, T + 30 + i, 0, 0) for i in range(4)]
    (tmp_path / "nf").mkdir()
    path = evidence.make_nfcapd(tmp_path / "nf", None, int(T), evidence.firewall_events(events, int(T)))
    [built, *denied] = sorted(read(path), key=lambda f: f.start)
    assert (built.src, built.state, built.bytes_sent, built.bytes_received, built.end - built.start) == (A, "", 900, 1500, 20)
    assert [(f.src, f.dport, f.state, f.service) for f in denied] == [(OUTSIDE, 3389, "denied", "rdp")] * 4
    c = case(tmp_path, path)
    summary = c.get("/api/config").get_json()["case"]
    assert (summary["flows"], summary["denied"], summary["refused"]) == (1, 4, 0)
    assert peers(c, OUTSIDE, "out") == [] and len(peers(c, OUTSIDE, "out", "denied")) == 4


@pytest.mark.skipif(not evidence.have_nfdump(), reason="nfdump/nfcapd not installed")
def test_a_router_dropped_flow_is_denied(tmp_path):
    (tmp_path / "nf").mkdir()
    statuses = [0, 64, 127, 128, 191, 192]               # unknown, forwarded, dropped, consumed
    records = [(A, B, 50000 + s, 445, s, T - 5) for s in statuses]
    path = evidence.make_nfcapd(tmp_path / "nf", None, int(T), evidence.dropped_flows(records, int(T)))
    assert {f.sport - 50000: f.state for f in read(path)} == {
        0: "", 64: "", 127: "", 128: "denied", 191: "denied", 192: ""}


def test_a_refused_connection_in_a_zeek_log(tmp_path):
    base = {"id.orig_h": A, "id.orig_p": 50000, "id.resp_h": B, "id.resp_p": 3389, "proto": "tcp"}
    (tmp_path / "conn.log").write_text("".join(json.dumps(dict(base, ts=T + i, conn_state=s)) + "\n"
                                               for i, s in enumerate(["REJ", "SF", "S0"])))
    assert [f.state for f in read(tmp_path / "conn.log")] == ["refused", "", ""]


def test_security_onion_shows_refused_connections_when_asked(monkeypatch):
    backend, sent = ElasticBackend(Config()), []
    backend.session = Says()
    hit = {"fields": {"@timestamp": ["2024-05-01T12:00:00Z"], "connection.state": ["REJ"]}}
    monkeypatch.setattr(backend, "_post", lambda body: sent.append(body) or {"hits": {"hits": [hit], "total": {"value": 1}}})
    t = parse_time("2024-05-01T12:00:00Z")
    rejected = {"match": {"connection.state": "REJ"}}
    for text in (None, "SMB", "refused", "SMB OR NOT refused"):
        r = backend.flows(A, B, t, t, 0, 9, Scope(filters.parse(text)) if text else None)
        assert r["flows"][0]["state"] == "refused"
    assert [rejected in body["query"]["bool"]["must_not"] for body in sent] == [True, True, False, False]
    assert sent[2]["query"]["bool"]["filter"][-1] == rejected
    with pytest.raises(filters.FilterError, match="denied needs a firewall's or router's NetFlow"):
        filters.to_es(filters.parse("denied").core, Config())
    with pytest.raises(filters.FilterError, match="refused needs TB_FIELD_CONN_STATE"):
        filters.to_es(filters.parse("refused").core, Config(f_conn_state=""))


def test_beacons_and_logons_ignore_what_never_got_through(tmp_path):
    flows = [Flow(A, OUTSIDE, 50000 + i, 443, "tcp", T + 60 * i, T + 60 * i, 2, 80, "x", "ssl", "refused") for i in range(40)]
    store = FlowStore(str(tmp_path / "case.db"))
    store.write(flows, {}, [])
    assert store.beacons(0, 1e18, 1, 0) == [] and store.flows_between(A, OUTSIDE, 0, 1e18) == []
    assert store.stats() == (0, None, None) and store.stopped() == {"refused": 40, "denied": 0}


# ---- bytes each way --------------------------------------------------------------------------------

def test_an_upload_reads_the_same_from_every_source(tmp_path):
    # 3 kB out and little back: IP bytes, as Zeek and NetFlow count them.
    packets = session(A, OUTSIDE, 50000, 443, T, request=b"x" * 3000, reply=b"ok")
    pcap(tmp_path / "a.pcap", [(t, ethernet(p)) for t, p in packets])
    sent = sum(len(p) for _, p in packets if p[12:16] == bytes([10, 0, 0, 5]))
    back = sum(len(p) for _, p in packets) - sent
    assert sent > 3000 > 500 > back
    (tmp_path / "conn.log").write_text(json.dumps({
        "ts": T, "id.orig_h": A, "id.orig_p": 50000, "id.resp_h": OUTSIDE, "id.resp_p": 443, "proto": "tcp",
        "duration": 1, "conn_state": "SF", "orig_pkts": 5, "resp_pkts": 3, "orig_ip_bytes": sent, "resp_ip_bytes": back}) + "\n")
    paths = [tmp_path / "a.pcap", tmp_path / "conn.log"]
    if evidence.have_nfdump():
        (tmp_path / "nf").mkdir()
        paths.append(evidence.make_nfcapd(tmp_path / "nf", [
            (OUTSIDE, A, 443, 50000, 6, 3, back, T, T + 1), (A, OUTSIDE, 50000, 443, 6, 5, sent, T, T + 1)], int(T) + 5))
    for path in paths:
        [f] = read(path)
        assert (f.src, f.bytes_sent, f.bytes_received, f.bytes) == (A, sent, back, sent + back), path


@pytest.mark.skipif(not evidence.have_nfdump(), reason="nfdump/nfcapd not installed")
def test_one_half_of_a_netflow_connection_says_nothing_of_the_other(tmp_path):
    (tmp_path / "nf").mkdir()
    path = evidence.make_nfcapd(tmp_path / "nf", [(OUTSIDE, A, 443, 50000, 6, 3, 700, T, T + 1)], int(T) + 5)
    [f] = read(path)
    assert (f.src, f.bytes_sent, f.bytes_received, f.bytes) == (A, None, 700, 700)


def test_a_connection_recorded_both_ways_swaps_the_bytes(tmp_path):
    pcap(tmp_path / "a.pcap", [(T, ethernet(udp(A, B, 50000, 50001, b"x" * 100))), (T, ethernet(udp(B, A, 50001, 50000)))])
    assert {f.src: (f.bytes_sent, f.bytes_received) for f in read(tmp_path / "a.pcap")} == {A: (128, 28), B: (28, 128)}


# ---- every protocol --------------------------------------------------------------------------------

def test_a_zeek_connection_keeps_every_protocol(tmp_path):
    base = {"id.orig_h": A, "id.resp_h": B, "id.resp_p": 445, "proto": "tcp", "conn_state": "SF"}
    services = ["gssapi,ntlm,smb", "smb,dce_rpc,gssapi", "ntlm", "ssl"]
    (tmp_path / "conn.log").write_text("".join(json.dumps({**base, "ts": T + i, "id.orig_p": 50000 + i, "service": s}) + "\n"
                                               for i, s in enumerate(services)))
    assert [f.protocols for f in read(tmp_path / "conn.log")] == [
        ["smb", "gssapi", "ntlm"], ["smb", "dce_rpc", "gssapi"], ["ntlm"], ["ssl"]]
    c = case(tmp_path, tmp_path / "conn.log")
    assert peers(c, A, "out", "NOT SMB") == [(B, 2)]
    assert peers(c, A, "out", "DCE-RPC") == [(B, 1)] and peers(c, A, "out", "SMB AND NOT DCE-RPC") == [(B, 1)]
    counts = {p["protocol"]: p["flows"] for p in c.get("/api/protocols").get_json()["protocols"]}
    assert counts == {"smb": 2, "gssapi": 2, "ntlm": 2, "dce_rpc": 1, "ssl": 1}
