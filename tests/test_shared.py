"""What analysts share can't be wiped by a request nobody could read, or overwritten by one made before
someone else's change; every map learns what the exclude list covers (fix plan items 49 to 51)."""
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from rawbytes import T
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.domains import DomainResolver
from threatbridge.model import Flow

A, B, C = "10.0.0.5", "10.0.0.9", "10.0.0.20"
WRITE = {"X-ThreatBridge": "1"}
JSON = dict(WRITE, **{"Content-Type": "application/json"})
FLOW = {"src": A, "dst": B, "start": "2024-05-01T12:00:00.000Z", "sport": 50000, "dport": 445, "proto": "tcp"}


def flow(src, dst, dport, t):
    return Flow(src, dst, 50000, dport, "tcp", t, t + 1, 4, 500, "x.pcap", "smb")


@pytest.fixture
def client(tmp_path):
    cfg = Config(backend="case", live_dns=False, exclude_file=str(tmp_path / "x.json"),
                 compromised_file=str(tmp_path / "c.json"), sessions_dir=str(tmp_path / "s"))
    c = create_app(cfg, CaseBackend(cfg, flows=[flow(A, B, 445, T), flow(B, C, 445, T + 60)],
                                    dns={"update.example": {C: [T, T]}})).test_client()
    c.post("/api/compromised", json={"ip": A}, headers=WRITE)
    c.post("/api/compromised/flows", json=FLOW, headers=WRITE)
    c.post("/api/excludes", json={"entry": "10.9.9.9"}, headers=WRITE)
    c.post("/api/sessions", json={"name": "first", "map": {"version": 2}}, headers=WRITE)
    c.folder = tmp_path
    return c


def kept(client):
    """Every file of the shared work, as it is on disk."""
    return {p: open(os.path.join(d, p), "rb").read() for d, _, names in os.walk(client.folder) for p in names}


BODY_ROUTES = [(method, path) for path, methods in
               json.load(open(os.path.join(os.path.dirname(__file__), "../threatbridge/openapi.json")))["paths"].items()
               for method, op in methods.items() if "requestBody" in op]


@pytest.mark.parametrize("method,path", BODY_ROUTES)
def test_a_body_that_isnt_json_is_refused_and_changes_nothing(client, method, path):
    before = kept(client)
    whole = json.dumps({"hosts": [{"ip": B}], "flows": [], "entry": "10.1.1.1", "name": "first", "ip": A})
    for body in ("", " ", whole[:-1], whole[:20], "hosts=1", "null", "[]", "3", '"x"', '{"ip": NaN}', '{"time": Infinity}',
                 whole.encode("utf-16")[:-1], b"\xff\xfe\x00", "[" * 100_000, '{"a":' * 100_000):
        r = client.open(path, method=method, data=body, headers=JSON)
        if path == "/api/pcap":                                    # without a SOC client nothing is read
            assert r.status_code == 501
            continue
        assert r.status_code == 400, (method, path, body[:40])
        assert r.get_json()["error"] in ("the request body isn't valid JSON", "the request body must be a JSON object")
    assert kept(client) == before


def test_a_body_is_read_as_json_whatever_it_is_called(client):
    """A client that forgets the content type sent {} as far as the server could tell."""
    for headers in (WRITE, dict(WRITE, **{"Content-Type": "text/plain"})):
        r = client.post("/api/compromised", data=json.dumps({"ip": C}), headers=headers)
        assert r.status_code == 200 and C in [h["ip"] for h in r.get_json()["hosts"]]


def test_replacing_the_marks_needs_both_lists_and_what_was_seen(client):
    before, seen = kept(client), client.get("/api/compromised").get_json()["version"]
    for body in ({}, {"version": seen}, {"hosts": [], "version": seen}, {"flows": [], "version": seen},
                 {"hosts": None, "flows": [], "version": seen}, {"hosts": [{"ip": B}], "flows": []},
                 {"hosts": [], "flows": [], "version": None}, {"hosts": [], "flows": [], "version": 3}):
        r = client.put("/api/compromised", json=body, headers=WRITE)
        assert r.status_code == 400, body
    assert kept(client) == before
    r = client.put("/api/compromised", json={"hosts": [{"ip": B}], "flows": [], "version": seen}, headers=WRITE)
    assert r.status_code == 200 and [h["ip"] for h in r.get_json()["hosts"]] == [B]


def test_marks_made_since_they_were_seen_arent_overwritten(client):
    seen = client.get("/api/compromised").get_json()["version"]
    now = client.post("/api/compromised", json={"ip": C}, headers=WRITE).get_json()       # a teammate's
    before = kept(client)
    r = client.put("/api/compromised", json={"hosts": [{"ip": B}], "flows": [], "version": seen}, headers=WRITE)
    assert r.status_code == 409 and "changed" in r.get_json()["error"]
    assert kept(client) == before
    r = client.put("/api/compromised", json={"hosts": [{"ip": B}], "flows": [], "version": now["version"]}, headers=WRITE)
    assert r.status_code == 200
    # Changed and changed back, they are what was seen.
    seen = r.get_json()["version"]
    client.post("/api/compromised", json={"ip": C}, headers=WRITE)
    client.delete("/api/compromised", json={"ip": C}, headers=WRITE)
    assert client.put("/api/compromised", json={"hosts": [], "flows": [], "version": seen}, headers=WRITE).status_code == 200


def test_hosts_say_whether_the_shared_list_excludes_them(client):
    def excluded(*ips):
        r = client.post("/api/machines", json={"hosts": [{"ip": ip} for ip in ips]}, headers=WRITE).get_json()["hosts"]
        return [h["ip"] for h in r if h["excluded"]]
    asked = (A, B, C, "10.9.9.9", "2001:db8::1")
    assert excluded(*asked) == ["10.9.9.9"]
    for entry in ("10.0.0.4/30", "Update.Example", "2001:db8::/32"):
        client.post("/api/excludes", json={"entry": entry}, headers=WRITE)
    assert excluded(*asked) == [A, C, "10.9.9.9", "2001:db8::1"]
    client.delete("/api/excludes", json={"entry": "10.0.0.4/30"}, headers=WRITE)
    assert excluded(*asked) == [C, "10.9.9.9", "2001:db8::1"]


def test_a_lookup_that_fails_leaves_what_the_name_stood_for():
    """An update server must not come back to every map for five minutes because one lookup failed."""
    now, answers = [0.0], [["192.0.2.1"], OSError("no answer"), ["192.0.2.2"], []]

    def lookup(name):
        a = answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    r = DomainResolver(ttl=300, lookup=lookup, clock=lambda: now[0])
    seen = []
    for t in (0, 300, 600, 900):
        now[0] = t
        d = r.describe(["update.example"])["update.example"]
        seen.append((d["dns"], d["error"], r.expand(["update.example"])))
    assert seen == [(["192.0.2.1"], None, ["192.0.2.1"]),
                    (["192.0.2.1"], "DNS lookup failed: no answer", ["192.0.2.1"]),
                    (["192.0.2.2"], None, ["192.0.2.2"]), ([], None, [])]


def test_records_that_cant_be_asked_for_leave_what_the_name_stood_for():
    now, found = [0.0], [{"update.example": {"192.0.2.7": [1, 2]}}, RuntimeError("Elasticsearch returned HTTP 503"), {}]

    def answers(entries):
        a = found.pop(0)
        if isinstance(a, Exception):
            raise a
        return a
    r = DomainResolver(live=False, ttl=300, answers=answers, clock=lambda: now[0])
    seen = []
    for t in (0, 300, 600):
        now[0] = t
        d = r.describe(["update.example"])["update.example"]
        seen.append((d["capture"], d["error"]))
    assert seen == [(["192.0.2.7"], None), (["192.0.2.7"], "Elasticsearch returned HTTP 503"), ([], None)]


def test_one_request_asks_while_the_others_use_what_was_known():
    """Every map checks the exclude list every few seconds: a name server or Elasticsearch that hangs must not hold
    them all up. An entry nobody has asked for yet is waited for."""
    now, go, asked = [0.0], threading.Event(), []

    def answers(entries):
        asked.append(list(entries))
        if len(asked) == 2:
            assert go.wait(10)
        return {e: {f"192.0.2.{len(asked)}": [1, 2]} for e in entries}
    r = DomainResolver(live=False, ttl=300, answers=answers, clock=lambda: now[0])
    assert r.expand(["a.example"]) == ["192.0.2.1"]
    now[0] = 300
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(r.expand, ["a.example"])
        while len(asked) < 2:
            time.sleep(0.01)
        assert r.expand(["a.example"]) == ["192.0.2.1"]            # at once, with the first still waiting
        new = pool.submit(r.expand, ["b.example"])
        time.sleep(0.1)
        assert not new.done()
        go.set()
        assert first.result(10) == ["192.0.2.2"] and new.result(10) == ["192.0.2.3"]
    assert asked == [["a.example"], ["a.example"], ["b.example"]]
