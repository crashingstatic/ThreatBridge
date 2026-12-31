"""Security Onion mode over records in shards (D58): what a search lacks is said, the first peers are the true ones, networks
hold one family's addresses, and each flow is listed once. Elasticsearch is stood in for (elastic.py)."""
import itertools
import logging
import random
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

import elastic
from elastic import Elastic
from threatbridge import filters, work
from threatbridge.app import create_app
from threatbridge.backends import BackendError, CaseBackend, ElasticBackend, NotAll, Scope
from threatbridge.backends import elastic as elastic_backend
from threatbridge.config import Config
from threatbridge.domains import DomainResolver
from threatbridge.model import Flow
from threatbridge.query import es_flows_body, parse_time

HOST, WRITE = "10.0.0.5", {"X-ThreatBridge": "1"}
T0, T1 = parse_time("2024-05-01T12:00:00Z"), parse_time("2024-05-01T13:00:00Z")
PEER = "10.1.0.1"


def record(src, dst=HOST, second=0, **more):
    doc = {"event.dataset": "zeek.conn", "@timestamp": f"2024-05-01T12:{second // 60:02d}:{second % 60:02d}.000Z", "source.ip": src,
           "destination.ip": dst, "source.port": 50000, "destination.port": 445, "network.transport": "tcp", "network.protocol": "smb",
           "event.duration": 1.5, "client.packets": 3, "server.packets": 2, "client.ip_bytes": 100, "server.ip_bytes": 20,
           "connection.state": "SF", "observer.name": "so-1", "log.id.uid": "C1"}
    return {k: v for k, v in {**doc, **{k.replace("__", "."): v for k, v in more.items()}}.items() if v is not None}


def query(name, answers, **more):
    return {"event.dataset": "zeek.dns", "@timestamp": "2024-05-01T12:00:00.000Z", "dns.query.name": name, "dns.resolved_ip": answers, **more}


EVERY = [record(PEER), query("evil.test", ["192.0.2.66"])]         # each field the settings name


def onion(session, **settings):
    be = ElasticBackend(Config(backend="elastic", es_index="logs-zeek-so", **settings))
    be.session = session
    return be


def client(tmp_path, session, **settings):
    be = onion(session, live_dns=False, exclude_file=str(tmp_path / "ex.json"), compromised_file=str(tmp_path / "c.json"),
               sessions_dir=str(tmp_path / "maps"), **settings)
    return create_app(be.cfg, be).test_client()


# ---- partial answers (59) --------------------------------------------------------------------------

SPAN = "from=2024-05-01T12:00:00Z&to=2024-05-01T13:00:00Z"
DRAWN = {"edges": [{"source": PEER, "target": HOST, "from": "2024-05-01T12:00:00Z", "to": "2024-05-01T13:00:00Z"}]}
SEARCHES = [*(f"/api/neighbors?ip={HOST}&direction=in&ts=2024-05-01T13:00:00Z&window=1h&order={order}" for order in ("top", "bottom", "bytes")),
            "/api/neighbors?ip=10.77.0.1&direction=in&ts=2024-05-01T13:00:00Z&window=1h",
            f"/api/flows?src={PEER}&dst={HOST}&{SPAN}", f"/api/edge?src={PEER}&dst={HOST}&{SPAN}", "/api/edges", "/api/activity",
            "/api/protocols?range_from=2024-05-01T12:00:00Z&range_to=2024-05-01T13:00:00Z"]


@pytest.mark.parametrize("path", SEARCHES)
@pytest.mark.parametrize("wrong,said", [
    ({}, []),
    ({"shards": 5, "down": 2}, ["Elasticsearch could not search 2 of 5 shards (circuit_breaking_exception)"]),
    ({"extra": {"_shards": {"total": 5, "failed": 1}}}, ["Elasticsearch could not search 1 of 5 shards"]),
    ({"slow": True}, ["Elasticsearch stopped at its time limit before it had searched everything"]),
    ({"extra": {"_clusters": {"total": 3, "successful": 1, "skipped": 1, "partial": 1}}},
     ["2 of 3 Elasticsearch clusters were not searched, or only in part"]),
    ({"extra": {"_clusters": {"total": 3, "successful": 3, "skipped": 0}}}, []),
    ({"shards": 0}, ["no index in Elasticsearch matches logs-zeek-so (TB_ES_INDEX)"])])
def test_every_answer_says_what_it_lacks(tmp_path, path, wrong, said):
    c = client(tmp_path, Elastic(EVERY if wrong.get("shards") != 0 else [], **wrong))
    r = c.post(path, json=DRAWN, headers=WRITE) if path in ("/api/edges", "/api/activity") else c.get(path)
    assert r.status_code == 200 and r.json["incomplete"] == said


@pytest.mark.parametrize("path", SEARCHES)
def test_every_search_keeps_to_the_filters(tmp_path, path):
    """With a filter, the answer is that of an index that holds nothing else."""
    passes = record(PEER, second=9, source__port=53000, network__protocol="http")

    def answer(records):
        c = client(tmp_path, Elastic(records))
        if path in ("/api/edges", "/api/activity"):
            return c.post(path, json={**DRAWN, "filters": ["sport 53000"]}, headers=WRITE).json
        return c.get(f"{path}{'&' if '?' in path else '?'}filter=sport%2053000").json
    alone = answer([passes, EVERY[1]])
    assert "error" not in alone and answer([passes, *EVERY]) == alone


def test_why_nobody_was_found_is_what_a_case_of_the_same_flows_says():
    rng, hosts, said = random.Random(0), [HOST, PEER, "10.2.0.1", "10.3.0.1"], []
    for _ in range(5):
        records, flows = [record(PEER, second=1, event__dataset="other")], []             # not a connection
        for _ in range(14):
            (a, b), second = rng.sample(hosts, 2), rng.randrange(3000)
            port, refused = rng.choice([445, 80]), rng.random() < 0.4
            records.append(record(a, b, second, destination__port=port, connection__state="REJ" if refused else "SF"))
            start = T0.timestamp() + second
            flows.append(Flow(a, b, 50000, port, "tcp", start, start, 5, 120, "x", "smb", state="refused" if refused else ""))
        both = onion(Elastic(records)), CaseBackend(Config(backend="case"), flows=flows)
        for ip, direction, exclude, text in itertools.product([*hosts, "10.9.9.9"], ("in", "out"), ([], [PEER, "10.3.0.0/16"]), (None, "dport 80")):
            asked = (ip, direction, T0 + timedelta(seconds=900), T0 + timedelta(seconds=1500), exclude, text and Scope(filters.parse(text)))
            ours, theirs = (be.nothing(*asked) for be in both)
            assert ours == theirs, asked
            said.append(ours)
    assert all({bool(s[part]) for s in said} == {True, False} for part in said[0])


def test_one_answer_s_lack_is_not_the_next_one_s(tmp_path):
    session = Elastic(EVERY, shards=3, down=1)
    c = client(tmp_path, session)
    assert len(c.get(SEARCHES[0]).json["incomplete"]) == 1                 # said once, whatever the number of searches
    session.down = 0
    assert c.get(SEARCHES[0]).json["incomplete"] == []


def test_a_case_answers_in_full(tmp_path):
    c = create_app(Config(backend="demo", live_dns=False, exclude_file=str(tmp_path / "ex.json"), compromised_file=str(tmp_path / "c.json"),
                          sessions_dir=str(tmp_path / "maps"))).test_client()
    assert c.get(SEARCHES[0]).json["incomplete"] == []


@pytest.mark.parametrize("settings,said", [
    ({}, []),
    ({"f_bytes": ["client.ip_bytes", "server.bytes"]}, ["no index in Elasticsearch has the field server.bytes (TB_FIELD_BYTES)"]),
    ({"f_dst": "dest_ip", "f_service": "service"},
     ["no index in Elasticsearch has the fields dest_ip (TB_FIELD_DST), service (TB_FIELD_SERVICE)"]),
    ({"f_dataset": "dataset"}, ["no index in Elasticsearch has the field dataset (TB_FIELD_DATASET)"]),
    ({"f_dataset": "dataset", "datasets": [], "dns_datasets": []}, []),                      # nothing asks for it
    ({"f_service": "", "f_conn_state": ""}, []),
    ({"datasets": ["zeek.con", "conn"]}, ["no record in Elasticsearch has event.dataset zeek.con or conn (TB_DATASETS)"]),
    ({"dns_datasets": ["zeek.names"]}, []), ({"f_dns_ip": "dns.answers"}, []),               # of names only, see below
    ({"f_sensor": "sensor", "f_uid": "uid"}, [])])                                           # nice to have
def test_a_setting_that_names_nothing_is_said(tmp_path, caplog, settings, said):
    c = client(tmp_path, Elastic(EVERY), **settings)
    with caplog.at_level(logging.WARNING):
        assert c.get(SEARCHES[0]).json["incomplete"] == said
    assert all(text in caplog.text for text in said)


@pytest.mark.parametrize("settings,said", [
    ({"dns_datasets": ["zeek.names"]}, "no record in Elasticsearch has event.dataset zeek.names (TB_DNS_DATASETS)"),
    ({"f_dns_query": "dns.question", "f_dns_ip": "dns.answers"},
     "no index in Elasticsearch has the fields dns.question (TB_FIELD_DNS_QUERY), dns.answers (TB_FIELD_DNS_IP)")])
def test_a_name_on_the_exclude_list_says_so_too(tmp_path, settings, said):
    c = client(tmp_path, Elastic(EVERY), **settings)
    r = c.post("/api/excludes", json={"entry": "evil.test"}, headers=WRITE).json
    assert r["resolved"]["evil.test"] == {"capture": [], "dns": [], "error": said}


def test_a_name_keeps_what_part_of_the_records_say(tmp_path):
    docs = [query("evil.test", ["192.0.2.1"]), query("evil.test", ["192.0.2.2"]), record(PEER)]
    session = Elastic(docs, shards=3)
    be, clock = onion(session, live_dns=False), [0.0]
    resolver = DomainResolver(None, live=False, clock=lambda: clock[0], answers=be.dns_answers)
    session.down = 1                                        # the shard with 192.0.2.1
    assert resolver.describe(["evil.test"])["evil.test"] == {
        "capture": ["192.0.2.2"], "dns": [], "error": "Elasticsearch could not search 1 of 3 shards (circuit_breaking_exception)"}
    clock[0], session.down = 1000.0, 0
    assert resolver.describe(["evil.test"])["evil.test"] == {"capture": ["192.0.2.1", "192.0.2.2"], "dns": [], "error": None}
    clock[0], session.down = 2000.0, 2                      # what it stood for stands, and is still excluded
    assert resolver.describe(["evil.test"])["evil.test"]["capture"] == ["192.0.2.1", "192.0.2.2"]
    clock[0], session.down, session.shards = 3000.0, 0, session.shards[1:]
    assert resolver.describe(["evil.test"])["evil.test"] == {"capture": ["192.0.2.2"], "dns": [], "error": None}


def test_a_name_with_more_addresses_than_are_asked_for():
    be = onion(Elastic([query("cdn.test", [f"198.51.{i // 250}.{i % 250}" for i in range(1001)]), record(PEER)]))
    with pytest.raises(NotAll, match="^cdn.test has more than 1000 addresses in the DNS records$") as e:
        be.dns_answers(["cdn.test", "other.test"])
    assert len(e.value.found["cdn.test"]) == 1000 and e.value.found["other.test"] == {}


def test_the_settings_are_checked_once_in_a_while(monkeypatch):
    session, now = Elastic(EVERY), [0.0]
    monkeypatch.setattr(elastic_backend.time, "monotonic", lambda: now[0])
    be = onion(session, f_proto="proto")
    for now[0] in (0.0, 1.0, 599.0):
        be.neighbors(HOST, "in", T0, T1, 5, "top", [])
    assert [what for what, _ in session.sent if what != "_search"] == ["_field_caps", "_count", "_count"]
    assert be._settings().faults == ("no index in Elasticsearch has the field proto (TB_FIELD_PROTO)",)
    session.fields["proto"] = True                            # the first such record came in
    now[0] = 600.0
    assert be._settings().faults == ()


@pytest.mark.parametrize("known", [False, True])
def test_one_request_checks_the_settings_at_a_time(monkeypatch, known):
    """Two come while it's under way: the first time they wait for it, later they go by what was known."""
    session, now, asked, go = Elastic(EVERY), [0.0], threading.Event(), threading.Event()
    monkeypatch.setattr(elastic_backend.time, "monotonic", lambda: now[0])
    be = onion(session, f_proto="proto")
    if known:
        assert len(be._settings().faults) == 1
    now[0], session.fields["proto"] = 1000.0, True
    get, session.sent = session.get, []

    def slow(*args, **kw):
        asked.set()
        assert go.wait(20)
        return get(*args, **kw)
    session.get = slow
    with ThreadPoolExecutor(3) as ex:
        first = ex.submit(be._settings)
        assert asked.wait(20)
        others = [ex.submit(be._settings) for _ in range(2)]
        if known:
            assert [len(f.result(20).faults) for f in others] == [1, 1]
        go.set()
        assert first.result(20).faults == () and (known or [f.result(20).faults for f in others] == [(), ()])
    assert [what for what, _ in session.sent].count("_field_caps") == 1


@pytest.mark.parametrize("refuse", [{"_field_caps": 403}, {"_count": 403}])
def test_a_check_that_is_not_allowed_changes_nothing(tmp_path, caplog, refuse):
    session = Elastic(EVERY, refuse=refuse)
    c = client(tmp_path, session, f_proto="proto")
    r = c.get(SEARCHES[0]).json
    assert r["incomplete"] == [] and [p["peer"] for p in r["peers"]] == [PEER]
    assert "could not be checked: Elasticsearch returned HTTP 403 (security_exception: not allowed)" in caplog.text


def test_why_elasticsearch_refused_is_said(tmp_path):
    r = client(tmp_path, Elastic(EVERY, refuse={"_search": 400})).get(SEARCHES[0])
    assert (r.status_code, r.json["error"]) == (502, "Elasticsearch returned HTTP 400 (security_exception: not allowed)")
    for body, said in ((None, ""), ({"error": "no"}, ""), ({"error": {"type": "x", "reason": "r" * 999}}, f" (x: {'r' * 200})"),
                       ({"error": {"root_cause": [], "type": "y"}}, " (y)"), ([], ""), ({"error": {}}, "")):
        assert elastic_backend._es_reason(body) == said


# ---- the first peers (60) --------------------------------------------------------------------------

def busy(rng, peers=100, shards=5):
    """Records of which each shard has other favourites; the peer with the most of all is no shard's favourite."""
    docs = []
    for i in range(peers):
        home = i % shards
        for shard in range(shards):
            docs += [record(f"10.1.0.{i}", shard=shard)] * (rng.randint(6, 20) if shard == home else rng.randint(0, 2))
    return docs + [record("10.9.9.9", shard=shard) for shard in range(shards) for _ in range(6)]


@pytest.mark.parametrize("seed", range(6))
def test_the_first_peers_and_their_counts_are_exact(monkeypatch, seed):
    monkeypatch.setattr(elastic_backend, "TOP_CANDIDATES", 15)
    docs = busy(random.Random(seed))
    be = onion(Elastic(docs, shards=5, choose=lambda d: d["shard"]))
    truth = Counter(d["source.ip"] for d in docs)
    first = sorted(truth.items(), key=lambda kv: (-kv[1], kv[0]))
    assert first[0] == ("10.9.9.9", 30)
    for limit in (1, 5, 50):
        r = be.neighbors(HOST, "in", T0, T1, limit, "top", [])
        assert [(p["peer"], p["count"]) for p in r["peers"]] == first[:limit]
        assert (r["distinct_peers"], r["truncated"]) == (101, False)
    named = {b["key"] for b in elastic.es_aggs(be.session.calls[0]["aggs"], be.session.shards)["peers"]["buckets"]}
    assert "10.9.9.9" not in named and any("scan" in body["aggs"] for body in be.session.calls)
    # Too many peers to count each: those shown have their true counts, and it says that others may belong there.
    be = onion(Elastic(docs, shards=5, choose=lambda d: d["shard"]), rare_scan_cap=100)
    r = be.neighbors(HOST, "in", T0, T1, 5, "top", [])
    assert r["truncated"] is True and r["distinct_peers"] == 101 and all(p["count"] == truth[p["peer"]] for p in r["peers"])
    assert not any("scan" in body["aggs"] for body in be.session.calls)
    # With a filter, the counts are of what it lets through.
    docs = [{**d, "destination.port": 443 if i % 2 else 445} for i, d in enumerate(docs)]
    truth = Counter(d["source.ip"] for d in docs if d["destination.port"] == 443)
    be = onion(Elastic(docs, shards=5, choose=lambda d: d["shard"]), rare_scan_cap=90)
    r = be.neighbors(HOST, "in", T0, T1, 5, "top", [], Scope(filters.parse("dport 443")))
    assert r["truncated"] is True and all(p["count"] == truth[p["peer"]] for p in r["peers"])


def test_the_peers_named_are_counted_again_by_the_same_filter(monkeypatch):
    """10.1.0.9 has the most, 10 and 5 records, but one of the two shards doesn't name it."""
    monkeypatch.setattr(elastic_backend, "TOP_CANDIDATES", 4)
    lie = ({"10.1.0.1": 12, "10.1.0.9": 10, "10.1.0.2": 1, "10.1.0.3": 1}, {**{f"10.1.0.{i}": 5 for i in range(4, 8)}, "10.1.0.9": 5})
    docs = [record(ip, shard=s) for s, counts in enumerate(lie) for ip, n in counts.items() for _ in range(n)]
    docs += [record("10.1.0.1", shard=0, **{"destination.port": 3389}) for _ in range(9)]
    be = onion(Elastic(docs, shards=2, choose=lambda d: d["shard"]), rare_scan_cap=1)
    r = be.neighbors(HOST, "in", T0, T1, 1, "top", [], Scope(filters.parse("dport 445")))
    assert [(p["peer"], p["count"]) for p in r["peers"]] == [("10.1.0.9", 15)] and r["truncated"] is False


@pytest.mark.parametrize("seed", range(150))
def test_a_list_of_first_peers_that_may_be_wrong_says_so(monkeypatch, seed):
    """However the records lie in the shards, and with no scan to fall back on."""
    rng = random.Random(seed)
    monkeypatch.setattr(elastic_backend, "TOP_CANDIDATES", rng.randint(2, 6))
    docs = [record(f"10.1.0.{i}", shard=s) for i in range(rng.randint(3, 12)) for s in range(3) for _ in range(rng.choice((0, 0, 1, 2, 5)))]
    docs = docs or [record(PEER, shard=0)]
    counts = sorted(Counter(d["source.ip"] for d in docs).values(), reverse=True)
    limit = rng.randint(1, 8)
    r = onion(Elastic(docs, shards=3, choose=lambda d: d["shard"]), rare_scan_cap=1).neighbors(HOST, "in", T0, T1, limit, "top", [])
    assert r["truncated"] or [p["count"] for p in r["peers"]] == counts[:limit]


def test_an_estimate_below_the_most_that_are_counted(monkeypatch):
    """Elasticsearch said there were fewer peers than the scan then met: what the shards named stands, with the warning."""
    monkeypatch.setattr(elastic_backend, "TOP_CANDIDATES", 15)
    docs, about = busy(random.Random(1)), elastic.es_aggs

    def low(aggs, shards):
        out = about(aggs, shards)
        return {**out, "distinct": {"value": 40}} if "distinct" in out else out
    monkeypatch.setattr(elastic, "es_aggs", low)
    be = onion(Elastic(docs, shards=5, choose=lambda d: d["shard"]), rare_scan_cap=50)
    r = be.neighbors(HOST, "in", T0, T1, 5, "top", [])
    assert any("scan" in body["aggs"] for body in be.session.calls)
    assert r["truncated"] is True and r["distinct_peers"] == 40 and min(p["count"] for p in r["peers"]) > 15


def test_few_searches_find_the_first_peers(monkeypatch):
    monkeypatch.setattr(elastic_backend, "TOP_CANDIDATES", 40)
    kinds = lambda be: ["scan" if "scan" in b["aggs"] else "aggs" if "aggs" in b["aggs"]["peers"] else "count" for b in be.session.calls]   # noqa: E731,E501
    be = onion(Elastic([record(f"10.1.0.{i}") for i in range(30) for _ in range(i + 1)], shards=5))
    r = be.neighbors(HOST, "in", T0, T1, 3, "top", [])                       # every peer named: exact as it is
    assert [p["count"] for p in r["peers"]] == [30, 29, 28] and r["distinct_peers"] == 30 and kinds(be) == ["count", "aggs"]
    many = [record(f"10.1.0.{i}") for i in range(250) for _ in range(100 if i < 3 else 1)]
    be = onion(Elastic(many, shards=5))
    r = be.neighbors(HOST, "in", T0, T1, 3, "top", [])                       # clearly ahead of any that wasn't named
    assert [p["count"] for p in r["peers"]] == [100] * 3 and r["truncated"] is False and kinds(be) == ["count", "count", "aggs"]
    assert r["distinct_peers"] == 250
    be = onion(Elastic(many))                                                 # one shard: as many named as asked for, all exact
    r = be.neighbors(HOST, "in", T0, T1, 3, "top", [])
    assert [p["count"] for p in r["peers"]] == [100] * 3 and r["truncated"] is False and r["distinct_peers"] == 250


# ---- networks (61) ---------------------------------------------------------------------------------

@pytest.mark.parametrize("network,left", [
    ("::/0", ["10.1.0.1", "192.0.2.1"]), ("0.0.0.0/0", ["2001:db8::7", "::1"]), ("::/64", ["10.1.0.1", "192.0.2.1", "2001:db8::7"]),
    ("::ffff:0:0/96", ["10.1.0.1", "192.0.2.1", "2001:db8::7", "::1"]), ("::ffff:a00:0/104", ["10.1.0.1", "192.0.2.1", "2001:db8::7", "::1"]),
    ("2001:db8::/32", ["10.1.0.1", "192.0.2.1", "::1"]), ("10.0.0.0/8", ["192.0.2.1", "2001:db8::7", "::1"])])
def test_a_network_holds_one_family_s_addresses(tmp_path, network, left):
    c = client(tmp_path, Elastic([record(p) for p in ("10.1.0.1", "192.0.2.1", "2001:db8::7", "::1")]))
    kept = lambda **more: sorted(p["peer"] for p in c.get("/api/neighbors", query_string={**ASK, **more}).json["peers"])      # noqa: E731
    assert kept(filter=f"NOT src {network}") == sorted(left)
    assert set(kept(filter=f"src {network}")) == {"10.1.0.1", "192.0.2.1", "2001:db8::7", "::1"} - set(left)
    assert c.post("/api/excludes", json={"entry": network}, headers=WRITE).status_code == 200
    assert kept() == sorted(left)


ASK = {"ip": HOST, "direction": "in", "ts": "2024-05-01T13:00:00Z", "window": "1h"}


# ---- flows (61) ------------------------------------------------------------------------------------

@pytest.mark.parametrize("fields", [None, {"log.id.uid": False}, {"log.id.uid": "in some"}])
def test_pages_list_each_flow_once(fields):
    """Flows of the same time come in another order each time, unless something else orders them."""
    docs = [record(PEER, second=i // 30, log__id__uid=f"C{i:03d}", source__port=50000 + (i if fields else i % 3)) for i in range(75)]
    session = Elastic(docs, shards=3)
    session.fields.update(fields or {})
    be = onion(session)
    pages = [be.flows(PEER, HOST, T0, T1, at, 10) for at in range(0, 80, 10)]
    ids = [f["id"] for page in pages for f in page["flows"]]
    assert len(ids) == len(set(ids)) == 75 == pages[0]["total"]
    starts = [f["start"] for page in pages for f in page["flows"]]
    assert starts == sorted(starts)
    assert ("log.id.uid" in str(session.calls[0]["sort"])) == (fields is None)
    assert es_flows_body(Config(f_uid=""), PEER, HOST, T0, T1, 0, 1)["sort"] == [
        {"@timestamp": "asc"}, {"source.port": {"order": "asc", "unmapped_type": "long"}},
        {"destination.port": {"order": "asc", "unmapped_type": "long"}}]


def test_the_sensors_of_a_connection():
    docs = [record(PEER, observer__name=name, log__id__uid=f"C{name}") for name in ("so-2", "so-2", "so-1")] + [record("10.1.0.2")]
    be = onion(Elastic(docs))
    edge = be.edge(PEER, HOST, T0, T1)
    assert (edge["count"], edge["sensors"]) == (3, ["so-1", "so-2"])
    assert {p["peer"]: p["sensors"] for p in be.neighbors(HOST, "in", T0, T1, 5, "top", [])["peers"]} == {
        PEER: ["so-1", "so-2"], "10.1.0.2": ["so-1"]}
    assert sorted(f["sensor"] for f in be.flows(PEER, HOST, T0, T1, 0, 5)["flows"]) == ["so-1", "so-2", "so-2"]
    for settings, fields in (({"f_sensor": ""}, {}), ({}, {"observer.name": False}), ({"f_sensor": "sensor"}, {})):
        session = Elastic(docs)
        session.fields.update(fields)                         # a text field: grouping by it would fail the search
        be = onion(session, **settings)
        assert be.edge(PEER, HOST, T0, T1)["sensors"] == [] and "sensors" not in str(session.calls)
        assert "sensor" not in be.flows(PEER, HOST, T0, T1, 0, 5)["flows"][0]


def test_the_stand_in_counts_as_elasticsearch_does():
    """Its own claims: a shard names its first shard_size terms, so counts may be short, and the bound says by how much at most."""
    docs = [record(p) for p in ["10.1.0.1"] * 3 + ["10.1.0.2"] * 2 + ["10.1.0.3"]]
    found = elastic.es_terms({"field": "source.ip", "size": 2, "shard_size": 2}, [docs, docs[3:] + docs[5:] * 3], None)
    assert found == {"doc_count_error_upper_bound": 4, "sum_other_doc_count": 4, "buckets": [
        {"key": "10.1.0.2", "doc_count": 4}, {"key": "10.1.0.3", "doc_count": 4}]}                    # truly 5


def test_a_lack_outside_a_request_is_nobody_s():
    work.lacks("something")
    with work.doing(work.Work()) as mine:
        work.lacks("something")
        work.lacks("something")
    assert mine.missing == ["something"] and work.Work().missing == []


def test_an_answer_in_part_is_an_error_with_what_was_found():
    assert issubclass(NotAll, BackendError) and NotAll("m", {"a": 1}).found == {"a": 1}
