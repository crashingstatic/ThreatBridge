"""Times at the edges (fix plan item 65): what a time may be, that no time asked for or in the evidence ends in an
internal error, and that a connection's count is the number of flows its times list."""
import random
from datetime import datetime, timezone

import pytest

from test_security_onion import EVERY
from elastic import Elastic
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, DemoBackend, ElasticBackend
from threatbridge.backends.spans import epoch_of, to_ms
from threatbridge.config import Config
from threatbridge.model import Flow
from threatbridge.query import ValidationError, fmt_time, parse_time

T, WRITE, HOSTS = 1_714_564_800.0, {"X-ThreatBridge": "1"}, [f"10.0.0.{i}" for i in range(6)]


def iso(t):
    return fmt_time(datetime.fromtimestamp(t, timezone.utc))


def client(tmp_path, backend, **settings):
    cfg = Config(backend=backend if isinstance(backend, str) else "case", live_dns=False, exclude_file=str(tmp_path / "ex.json"),
                 compromised_file=str(tmp_path / "c.json"), sessions_dir=str(tmp_path / "maps"), **settings)
    if backend == "elastic":
        be = ElasticBackend(cfg)
        be.session = Elastic(EVERY)
    else:
        be = DemoBackend(cfg) if backend == "demo" else CaseBackend(cfg, flows=sorted(backend, key=lambda f: f.start))
    return create_app(cfg, be).test_client()


@pytest.mark.parametrize("text", ["0900-01-01T00:00:00Z", "1969-12-31T23:59:59.999Z", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-10:00",
                                  "1970-01-01T00:00:00+00:01"])
def test_times_are_from_1970_to_9999(text):
    with pytest.raises(ValidationError, match=r"^times are from 1970 to 9999, not '"):
        parse_time(text)
    assert fmt_time(parse_time("1970-01-01")) == "1970-01-01T00:00:00.000Z"
    assert fmt_time(parse_time("9999-12-31T23:59:59.999Z")) == "9999-12-31T23:59:59.999Z"


def test_a_mark_s_times_are_from_1970_to_2100(tmp_path):
    """One of the year 900 was taken, and gone at the next look."""
    c = client(tmp_path, [Flow("10.0.0.1", "10.0.0.2", 1, 2, "tcp", T, T, 1, 1, "x", "http")])
    post = lambda **body: c.post("/api/compromised", json={"ip": "10.0.0.1", **body}, headers=WRITE)      # noqa: E731
    for when, said in (("0900-01-01T00:00:00Z", "times are from 1970 to 9999, not '0900-01-01T00:00:00Z'"),
                       ("2101-01-01T00:00:00Z", "a mark's times are from 1970 to 2100, not '2101-01-01T00:00:00Z'"),
                       (99999999999, "a mark's times are from 1970 to 2100, not 99999999999")):
        for field in ("time", "since"):
            r = post(**{field: when})
            assert (r.status_code, r.json["error"]) == (400, said)
    for when in ("1970-01-01T00:00:00.000Z", "2100-12-31T23:59:59.999Z"):
        assert post(time=when).status_code == 200
        assert [h["time"] for h in c.get("/api/compromised").json["marked"]] == [when]


ODD = ["1970-01-01T00:00:00Z", "9999-12-31T23:59:59.999Z", "9999-12-31T23:59:59.9999999Z", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-10:00",
       "0000-01-01", "10000-01-01T00:00:00Z", "253402300799999", "9999999999999", "99999999999", "0000000000", "1e300", "NaN", "-1", "Z", "2024-02-30", "٢٠٢٤-٠٥-٠١",
       "2024-05-01T12:00:00+23:59", "2024-05-01T12:00:00+99:99", "\x00", "2024-05-01T12:00:00Z' OR 1=1"]


@pytest.mark.parametrize("backend", ["demo", "elastic", "case"])
def test_no_time_asked_for_is_an_internal_error(tmp_path, backend):
    far = [Flow("10.0.0.5", "10.0.0.9", 1, 445, "tcp", s, e, 1, 1, "x", "smb") for s, e in ((0.0, 0.5), (T, T + 60), (253402300799.5, 253402300799.9))]
    c = client(tmp_path, far if backend == "case" else backend, max_window="3000000d")
    pair, wide = {"src": "10.0.0.5", "dst": "10.0.0.9"}, {"window": "3000000d"}
    for when in ODD:
        get = lambda path, **kw: c.get(f"/api/{path}", query_string=kw)                                    # noqa: E731
        post = lambda path, **kw: c.post(f"/api/{path}", json=kw, headers=WRITE)                          # noqa: E731
        edge = {"source": "10.0.0.5", "target": "10.0.0.9", "from": when, "to": "9999-12-31T23:59:59.999Z"}
        asked = [get("neighbors", ip="10.0.0.5", direction=d, time=side, ts=when, **wide) for d in ("in", "out") for side in ("before", "after")]
        asked += [get(path, **{end: when}, **more) for end in ("range_from", "range_to") for path, more in (
            ("resolve", {"ip": "10.0.0.5"}), ("protocols", {}), ("flagged", {}), ("contacts", {"target": "10.0.0.0/8"}))]
        asked += [get(path, **pair, **{"from": when, "to": to}) for path in ("flows", "edge", "accounts") for to in ("", "9999-12-31T23:59:59.999Z")]
        asked += [get("threatline", a="10.0.0.5", b="10.0.0.9", **{"from": when}, **wide), get("paths", **pair, **wide, src_time=when, dst_time=when),
                  get("flows", **pair, filter=f"time > {when}", **{"from": "1970-01-01"})]
        asked += [post(path, edges=[edge], **more) for path, more in (("edges", {}), ("activity", {"bins": 3}), ("suspect", wide), ("joining", wide), ("export", wide))]
        asked += [post("activity", edges=[{**edge, "within": [[when, when]]}]), post("machines", hosts=[{"ip": "10.0.0.5", "time": when}]),
                  post("compromised/flows", src="10.0.0.5", dst="10.0.0.9", sport=1, dport=2, proto="tcp", start=when)]
        for r in asked:
            assert r.status_code in (200, 400, 404, 501) and r.is_json, (when, r.request.url, r.status_code, r.get_data(as_text=True)[:200])


def test_times_as_they_are_written_and_read_again():
    rng = random.Random(1)
    for _ in range(5000):
        t = min(rng.choice([0, T, 951_782_400, 253_402_300_799]) + rng.random() * rng.choice([1, 1000]), 253_402_300_799.99)
        assert to_ms(t) == epoch_of(iso(t))
    for _ in range(5000):                                    # whole milliseconds, as most records have: often stored as a little less
        t = round(rng.choice([0, T, 4_102_444_799]) + rng.random() * 1000, 3)
        assert to_ms(t) == t == epoch_of(iso(t))


# ---- counts ----------------------------------------------------------------------------------------

@pytest.mark.parametrize("seed", range(12))
def test_a_connection_s_count_is_what_its_times_list(tmp_path, seed):
    """Times are told to the millisecond, and flows start and end between two: among flows this close, lists had more
    rows than the count for 1 threat line's connection in 125, and none for a few of a host's."""
    rng = random.Random(seed)
    span = 1e5 if seed % 2 else 2e6
    flows = [Flow(a, b, 1000 + i, 80, "tcp", s, s + rng.randrange(3000) / 1e6, 1, 1, "x", "http")
             for i in range(300) for a, b in [rng.sample(HOSTS, 2)] for s in [T + rng.randrange(int(span)) / 1e6]]
    c = client(tmp_path, flows)
    limits = {"range_from": iso(T + rng.random() * span / 3e6), "range_to": iso(T + span / 2e6 + rng.random() * span / 3e6)} if seed % 3 == 0 else {}
    seen = {"peers": 0, "line": 0, "kept": 0}

    def check(kind, e, within=None):
        ask = {"src": e["source"], "dst": e["target"], "from": e["open_from"], "to": e["open_to"], **limits}
        r = c.post("/api/flows", json={**ask, "within": within}, headers=WRITE) if within else c.get("/api/flows", query_string=ask)
        assert r.json["total"] == e["count"], (kind, e)
        seen[kind] += 1
    for _ in range(8):
        host, f = rng.choice(HOSTS), rng.choice(flows)
        for direction in ("in", "out"):
            for p in c.get("/api/neighbors", query_string={"ip": host, "direction": direction, "ts": iso(f.start), "window": "1h", **limits}).json["peers"]:
                check("peers", {**p, **({"source": p["peer"], "target": host} if direction == "in" else {"source": host, "target": p["peer"]})})
        line = c.get("/api/threatline", query_string={"a": f.src, "b": f.dst, "from": iso(f.start), "to": iso(f.end), "window": "1h", **limits})
        for e in line.json.get("edges", ()):
            check("line", e, e["within"])
            if len(e["within"]) == 1:
                check("line", e)
    for ip, at in ((HOSTS[0], 0.01), (HOSTS[1], 0.05)):
        c.post("/api/compromised", json={"ip": ip, "time": iso(T + at * span / 1e5)}, headers=WRITE)
    drawn = [{"source": a, "target": b, "from": iso(T), "to": iso(T + 3)} for a in HOSTS for b in HOSTS if a != b]
    for e in c.post("/api/suspect", json={"edges": drawn, **limits}, headers=WRITE).json["edges"]:
        if e["status"] == "kept":
            check("kept", e, e["within"])
    assert all(seen.values())


def test_a_threat_line_s_connection_lists_only_its_flows(tmp_path):
    """A connection's flows between the times the line fits aren't on it: they are neither counted nor listed."""
    hour = 3600.0
    flows = [Flow("10.0.0.1", "10.0.0.2", 1000 + i, 80, "tcp", T + t, T + t + 1, 1, 1, "x", "http") for i, t in enumerate((0, 100 * hour, 200 * hour))]
    flows += [Flow("10.0.0.2", "10.0.0.3", 2000 + i, 445, "tcp", T + t, T + t + 1, 1, 1, "x", "smb") for i, t in enumerate((hour, 50 * hour, 101 * hour, 201 * hour))]
    c = client(tmp_path, flows)
    line = c.get("/api/threatline", query_string={"a": "10.0.0.1", "b": "10.0.0.2", "from": iso(T), "to": iso(T + 201 * hour), "window": "2h"}).json
    [e] = [e for e in line["edges"] if e["target"] == "10.0.0.3"]
    assert (e["count"], len(e["within"])) == (3, 3)
    ask = {"src": "10.0.0.2", "dst": "10.0.0.3", "from": e["open_from"], "to": e["open_to"]}
    listed = lambda c: [f["sport"] for f in c.post("/api/flows", json={**ask, "within": e["within"]}, headers=WRITE).json["flows"]]    # noqa: E731
    assert (c.get("/api/flows", query_string=ask).json["total"], listed(c)) == (4, [2000, 2002, 2003])
    (tmp_path / "2").mkdir()
    before, after = epoch_of(e["within"][1][0]) - 0.0015, epoch_of(e["within"][1][1]) + 0.0015                          # just outside
    c = client(tmp_path / "2", flows + [Flow("10.0.0.2", "10.0.0.3", 3000, 445, "tcp", t, t, 1, 1, "x", "smb") for t in (before, after)])
    assert (c.get("/api/flows", query_string=ask).json["total"], listed(c)) == (6, [2000, 2002, 2003])


@pytest.mark.parametrize("first", [0.0, 253402300799.5 - 7200])
def test_a_line_s_times_are_within_the_evidence(tmp_path, first):
    """A line reaches a Window back and ahead of its flows: told so, times before 1970 were refused when sent back."""
    flows = [Flow(HOSTS[i], HOSTS[i + 1], 1000 + i, 80, "tcp", first + 3600 * i, first + 3600 * i, 1, 1, "x", "http") for i in range(3)]
    c = client(tmp_path, flows)
    line = c.get("/api/threatline", query_string={"a": HOSTS[1], "b": HOSTS[2], "from": iso(first), "to": iso(first + 7200), "window": "24h"}).json
    c.post("/api/compromised", json={"ip": HOSTS[2]}, headers=WRITE)
    drawn = [{"source": e["source"], "target": e["target"], "from": iso(first), "to": iso(first + 7200)} for e in line["edges"]]
    kept = c.post("/api/suspect", json={"edges": drawn}, headers=WRITE).json["edges"]
    assert (len(line["edges"]), [e["status"] for e in kept]) == (3, ["kept"] * 3)
    for e in line["edges"] + kept:
        assert all(iso(first) <= a <= b <= iso(first + 7200) for a, b in e["within"])
        r = c.post("/api/flows", json={"src": e["source"], "dst": e["target"], "from": e["open_from"], "to": e["open_to"], "within": e["within"]}, headers=WRITE)
        assert (r.status_code, r.json["total"]) == (200, 1)


@pytest.mark.parametrize("off", [-1, 0, 1])
def test_flows_a_millisecond_outside_the_time_asked_for(tmp_path, off):
    """They count, as times are told to the millisecond: `open_from` after `open_to` was refused when sent back."""
    c = client(tmp_path, [Flow("10.0.0.1", "10.0.0.2", 1, 80, "tcp", t, t, 1, 1, "x", "http") for t in (T + 60 + off / 1000,)])
    ask = {"src": "10.0.0.1", "dst": "10.0.0.2", "from": iso(T + 60 if off < 0 else T), "to": iso(T + 60 if off >= 0 else T + 90)}
    [e] = c.post("/api/edges", json={"edges": [{"source": ask["src"], "target": ask["dst"], "from": ask["from"], "to": ask["to"]}]}, headers=WRITE).json["edges"]
    [p] = c.get("/api/neighbors", query_string={"ip": "10.0.0.1", "direction": "out", "ts": ask["from"], "range_from": ask["from"], "range_to": ask["to"], "window": "1h"}).json["peers"]
    for e in (e, p):
        assert ask["from"] <= e["open_from"] <= e["open_to"] <= ask["to"]
        r = c.get("/api/flows", query_string={**ask, "from": e["open_from"], "to": e["open_to"]})
        assert (r.status_code, r.json["total"]) == (200, e["count"]) == (200, 1)


def test_a_marked_flow_outside_the_time_range_is_kept(tmp_path):
    """The range is for the suspects; a marked flow is on the map whatever it is (D15)."""
    c = client(tmp_path, [Flow("10.0.0.1", "10.0.0.2", 1, 80, "tcp", t, t + 1, 1, 1, "x", "http") for t in (T, T + 9000)])
    c.post("/api/compromised/flows", json={"src": "10.0.0.1", "dst": "10.0.0.2", "start": iso(T), "sport": 1, "dport": 80, "proto": "tcp"}, headers=WRITE)
    drawn = [{"source": "10.0.0.1", "target": "10.0.0.2", "from": iso(T), "to": iso(T + 9001)}]
    [e] = c.post("/api/suspect", json={"edges": drawn, "range_from": iso(T + 60), "range_to": iso(T + 120)}, headers=WRITE).json["edges"]
    assert (e["status"], e["marked"], e["count"], e["first_seen"]) == ("kept", 1, 1, iso(T))
