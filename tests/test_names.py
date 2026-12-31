"""Names for addresses (D47): which one an address is called by, at which time; and when each
connection was active (POST /api/activity), against counting the flows one by one."""
import random
from datetime import datetime, timezone

import pytest

from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, DemoBackend
from threatbridge.config import Config
from threatbridge.model import Flow
from threatbridge.names import MOST, HostNames
from threatbridge.query import fmt_time
from threatbridge.web import limits

T = 1_714_564_800.0                       # 2024-05-01T12:00:00Z
WRITE = {"X-ThreatBridge": "1"}
WS, WEB = "10.0.0.5", "203.0.113.66"


def utc(t):
    return fmt_time(datetime.fromtimestamp(t, timezone.utc))


def lease(ip, name, start, until):
    return (ip, "00:11:22:33:44:55", name, start, until, "dhcp.log")


def test_the_name_an_address_had_at_a_time():
    names = HostNames({"dc01.corp.example": ["10.0.0.20"], "dc01": ["10.0.0.20"]},
                      {WS: [lease(WS, "ws-042", T, T + 100), lease(WS, "laptop-7", T + 200, T + 300)],
                       "10.0.0.20": [lease("10.0.0.20", "old-dc", T, None)]},
                      {"www.shop.example": {WEB: [T, T + 10]}, "evil.example": {WEB: [T + 50, T + 60]},
                       "later.example": {WEB: [T + 500, T + 900]}, "ws-042.corp.example": {WS: [T, T]}})
    # The analyst's own word first, the short name before the long; then the machine's.
    assert names.of("10.0.0.20", T) == [("dc01", "hosts file"), ("dc01.corp.example", "hosts file"), ("old-dc", "DHCP")]
    # The machine that held the address then; what DNS says comes after.
    assert names.of(WS, T + 50) == [("ws-042", "DHCP"), ("ws-042.corp.example", "DNS")]
    assert names.of(WS, T + 250)[0] == ("laptop-7", "DHCP")
    assert names.of(WS, T + 150) == [("ws-042.corp.example", "DNS")]                    # nobody held it then
    assert names.of(WS)[0] == ("laptop-7", "DHCP")                                      # no time: the last one
    # The last answer before the time: what was looked up before connecting. Then those after it.
    def dns(t):
        return [name for name, source in names.of(WEB, t) if source == "DNS"]
    assert dns(T + 20) == ["www.shop.example", "evil.example", "later.example"]
    assert dns(T + 55) == ["evil.example", "www.shop.example", "later.example"]         # answered until after it
    assert dns(T + 70) == ["evil.example", "www.shop.example", "later.example"]
    assert dns(T - 5) == ["www.shop.example", "evil.example", "later.example"]
    assert dns(None) == ["later.example", "evil.example", "www.shop.example"]
    assert names.of("192.0.2.1", T) == []


def test_names_of_equal_worth_come_in_a_fixed_order():
    """The shorter first, then by the alphabet, whatever the order of the evidence."""
    same = ["bb.example", "aa.example", "c.example"]
    names = HostNames({n: [WS] for n in same}, {}, {n: {WEB: [T, T], "192.0.2.7": [T + 9, T + 9]} for n in same})
    ordered = ["c.example", "aa.example", "bb.example"]
    assert [n for n, _ in names.of(WS, T)] == [n for n, _ in names.of(WEB, T)] == [n for n, _ in names.of("192.0.2.7", T)] == ordered
    # Those looked up only later: the first to be, first.
    later = HostNames({}, {}, {"z.example": {WEB: [T + 1, T + 99]}, "aaaa.example": {WEB: [T + 2, T + 3]}, "at.example": {WEB: [T, T]}})
    assert [n for n, _ in later.of(WEB, T)] == ["at.example", "z.example", "aaaa.example"]


def test_a_machine_without_a_name_gives_none():
    names = HostNames({}, {WS: [lease(WS, None, T, T + 100)]}, {"ws.example": {WS: [T, T]}})
    assert names.of(WS, T) == names.of(WS) == [("ws.example", "DNS")]


def test_names_are_told_once_escaped_and_not_without_end():
    names = HostNames({}, {WS: [lease(WS, "WS-042", T, None)]},
                      {"Ws-042": {WS: [T, T]}, "gnp\u202e.exe\n.example": {WEB: [T, T]},
                       **{f"h{i:02}.example": {"192.0.2.9": [T, T]} for i in range(MOST + 5)}})
    assert names.of(WS, T) == [("WS-042", "DHCP")]
    assert names.of(WEB, T) == [("gnp\\u202e.exe\\u000a.example", "DNS")]               # can't turn text around
    assert [n for n, _ in names.of("192.0.2.9", T)] == [f"h{i:02}.example" for i in range(MOST)]


def client(tmp_path, backend, cfg):
    cfg.compromised_file, cfg.exclude_file = str(tmp_path / "c.json"), str(tmp_path / "x.json")
    return create_app(cfg, backend).test_client()


def test_names_with_the_machines(tmp_path):
    hosts = tmp_path / "hosts"
    hosts.write_text("10.0.0.20 dc01.corp.example\n")
    cfg = Config(backend="case", live_dns=False, hosts_file=str(hosts))
    flow = Flow(WS, WEB, 50000, 443, "tcp", T, T + 1, 2, 120, "x.pcap", "ssl")
    c = client(tmp_path, CaseBackend(cfg, flows=[flow], dns={"evil.example": {WEB: [T - 1, T - 1]}}), cfg)
    asked = [{"ip": WS, "time": utc(T)}, {"ip": WEB, "time": utc(T)}, {"ip": "10.0.0.20"}]
    r = c.post("/api/machines", json={"hosts": asked}, headers=WRITE).get_json()["hosts"]
    assert [(h["ip"], h["outside"], h["names"]) for h in r] == [
        (WS, False, []), (WEB, True, [{"name": "evil.example", "source": "DNS"}]),
        ("10.0.0.20", False, [{"name": "dc01.corp.example", "source": "hosts file"}])]


# ---- when connections were active --------------------------------------------------------------

@pytest.mark.parametrize("span,bins,seconds", [(50, 120, 1), (3600, 120, 60), (86400, 120, 1800), (40 * 86400, 120, 43200),
                                               (900 * 86400, 120, 8 * 86400), (3600, 2, 3600)])
def test_activity_is_what_counting_the_flows_gives(tmp_path, span, bins, seconds):
    rng, flows, start = random.Random(span + bins), [], T + 7.5
    pairs = [(WS, WEB), (WEB, WS), ("10.0.0.6", WEB)]
    for src, dst in pairs:
        for _ in range(60):
            t = start + rng.random() * span
            flows.append(Flow(src, dst, 50000, rng.choice([443, 80]), "tcp", t, t + rng.choice([0, 1, span / 7]), 2, 120, "x.pcap", "ssl"))
    flows.append(Flow(WS, WEB, 50001, 443, "tcp", start, start, 1, 60, "x.pcap", "ssl", state="refused"))
    cfg = Config(backend="case", live_dns=False)
    c = client(tmp_path, CaseBackend(cfg, flows=flows), cfg)
    # The second's own time is the middle half; the rest of its flows aren't on the map.
    edges = [{"source": s, "target": d, "from": utc(start + a * span), "to": utc(start + b * span)}
             for (s, d), (a, b) in zip(pairs, [(0, 1), (0.25, 0.75), (0, 1)])]
    for ports, filters in (((443, 80), []), ((80,), ["dport 80"])):
        r = c.post("/api/activity", json={"edges": edges, "bins": bins, "filters": filters}, headers=WRITE).get_json()
        first, last = (datetime.fromisoformat(r[k].replace("Z", "+00:00")).timestamp() for k in ("start", "end"))
        count = round((last - first) / seconds)
        assert r["seconds"] == seconds and count <= bins and first % seconds == 0
        assert first <= start and last > start + span - 1e-3
        for (s, d), (a, b), got in zip(pairs, [(0, 1), (0.25, 0.75), (0, 1)], r["connections"]):
            lo, hi = start + a * span, start + b * span
            shown = [f for f in flows if (f.src, f.dst) == (s, d) and not f.state and f.dport in ports
                     and f.start <= hi and f.end >= lo]
            want = [[i, n] for i in range(count) if (n := sum(
                max(f.start, lo) < first + (i + 1) * seconds and min(f.end, hi) >= first + i * seconds for f in shown))]
            assert (got["source"], got["target"], got["active"]) == (s, d, want)


def test_bytes_nobody_counted_are_not_none(tmp_path):
    def flow(dst, t, **sent):
        return Flow(WS, dst, 50000, 443, "tcp", t, t + 1, 0, sum(v or 0 for v in sent.values()), "conn.log", "ssl", **sent)
    c = client(tmp_path, CaseBackend(Config(backend="case"), flows=[
        flow(WEB, T), flow(WEB, T + 9), flow("203.0.113.67", T), flow("203.0.113.67", T + 9, bytes_sent=70, bytes_received=None),
        flow("203.0.113.68", T, bytes_sent=0, bytes_received=0)]), Config(backend="case"))
    peers = c.get(f"/api/neighbors?ip={WS}&direction=out&window=1h").json["peers"]
    want = {WEB: None, "203.0.113.67": 70, "203.0.113.68": 0}
    assert {p["peer"]: p["bytes"] for p in peers} == want
    assert {ip: c.get(f"/api/edge?src={WS}&dst={ip}&from={utc(T)}&to={utc(T + 9)}").json["bytes"] for ip in want} == want


def test_activity_of_a_connection_the_marks_narrowed(tmp_path):
    """Only the flows in the intervals /api/suspect gave are counted, as in its flow list."""
    flows = [Flow(WS, WEB, 50000 + i, 443, "tcp", T + 60 * i, T + 60 * i + d, 2, 120, "x.pcap", "ssl")
             for i, d in enumerate((1, 1, 200, 1, 1, 1, 1))]
    cfg = Config(backend="case", live_dns=False)
    c = client(tmp_path, CaseBackend(cfg, flows=flows), cfg)
    edge = {"source": WS, "target": WEB, "from": utc(T), "to": utc(T + 360)}
    def active(**more):
        r = c.post("/api/activity", json={"edges": [dict(edge, **more)], "bins": 10}, headers=WRITE)
        return r.get_json()["connections"][0]["active"] if r.status_code == 200 else r.status_code
    assert active() == [[0, 1], [1, 1], [2, 1], [3, 2], [4, 2], [5, 2], [6, 1]]
    within = [[utc(T), utc(T)], [utc(T + 290), utc(T + 300)]]
    assert active(within=within) == [[0, 1], [2, 1], [3, 1], [4, 1], [5, 2]]      # the third was open until 5:20
    listed = c.post("/api/flows", json={"src": WS, "dst": WEB, "from": edge["from"], "to": edge["to"], "within": within}, headers=WRITE)
    assert [f["sport"] for f in listed.get_json()["flows"]] == [50000, 50002, 50005]
    assert active(within=[]) == []
    assert active(within=[["x", "y"]]) == active(within="now") == 400


def test_activity_of_the_demo_and_of_nothing(tmp_path):
    cfg = Config(backend="demo", live_dns=False)
    c = client(tmp_path, DemoBackend(cfg), cfg)
    p = max(c.get(f"/api/neighbors?ip={WS}&direction=out&ts={utc(T)}").get_json()["peers"], key=lambda x: x["count"])
    edge = {"source": WS, "target": p["peer"], "from": p["first_seen"], "to": p["last_seen"]}
    r = c.post("/api/activity", json={"edges": [edge]}, headers=WRITE).get_json()
    assert sum(n for _, n in r["connections"][0]["active"]) >= p["count"] > 1      # one open across two stretches counts in both
    flows = c.get(f"/api/flows?src={WS}&dst={p['peer']}&from={p['first_seen']}&to={p['last_seen']}&limit=200").get_json()["flows"]
    assert p["count"] > 200 or p["bytes"] == sum(f["bytes"] for f in flows)
    assert c.post("/api/activity", json={"edges": []}, headers=WRITE).get_json() == {
        "incomplete": [], "start": None, "end": None, "seconds": None, "connections": []}
    many = c.post("/api/activity", json={"edges": [edge], "bins": 10 ** 9}, headers=WRITE).get_json()
    assert many["connections"][0]["active"][-1][0] < limits.MAX_BINS
    assert c.post("/api/activity", json={"edges": [edge], "bins": "x"}, headers=WRITE).status_code == 400
