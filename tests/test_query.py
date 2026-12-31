"""Input validation, time handling and query builders (Elasticsearch and SOC OQL)."""
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import pytest

from threatbridge import query as q
from threatbridge.config import Config


T0 = datetime(2024, 5, 1, 12, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(hours=1)
RANGE = {"range": {"@timestamp": {"gte": "2024-05-01T12:00:00.000Z", "lte": "2024-05-01T13:00:00.000Z",
                                  "format": "strict_date_optional_time"}}}
DATASETS = {"terms": {"event.dataset": ["conn", "zeek.conn"]}}
REJ = {"match": {"connection.state": "REJ"}}        # refused connections are left out
DETAILS = {"first_seen": {"min": {"field": "@timestamp"}}, "last_seen": {"max": {"field": "@timestamp"}},
           "bytes0": {"sum": {"field": "client.ip_bytes"}}, "bytes1": {"sum": {"field": "server.ip_bytes"}},
           "ports": {"terms": {"field": "destination.port", "size": 5}},
           # Zeek's service; "" for records without one, then split by transport (ICMP or unknown).
           "protocols": {"terms": {"field": "network.protocol", "size": 20, "missing": ""},
                         "aggs": {"transports": {"terms": {"field": "network.transport", "size": 5}}}},
           "sensors": {"terms": {"field": "observer.name", "size": q.SENSORS_SHOWN}}}


# ---- a host's ordinary clients (D53) ------------------------------------------------------

def _clients(n=20, count=8, size=1000, used=(445, "smb"), **others):
    return {**{f"10.0.1.{i}": (count, size, used) for i in range(n)}, **others}


@pytest.mark.parametrize("other,alike", [
    ((8, 1000, (445, "smb")), True),
    ((2, 1000, (445, "smb")), True), ((1, 1000, (445, "smb")), False),              # under a quarter of the usual connections
    ((800, 1000, (445, "smb")), True),
    ((8, 10_000, (445, "smb")), True), ((8, 10_001, (445, "smb")), False),          # over ten times the usual bytes
    ((8, None, (445, "smb")), True), ((8, 0, (445, "smb")), True),
    ((8, 1000, (445, 3389, "smb")), False), ((8, 1000, (445, "smb", "rdp")), False),  # a port, a protocol nobody else used
    ((8, 1000, ()), True),
    ((8, 1000, (445, 445, "smb", "smb")), True),
])
def test_ordinary_clients_do_what_the_others_do(other, alike):
    found = q.ordinary(_clients(other=other))
    assert ("other" in found) == alike and len(found - {"other"}) == 20


def test_a_port_is_unusual_when_under_a_tenth_used_it():
    two = {"a": (8, 1000, (445, 135, "smb")), "b": (8, 1000, (445, 135, "smb"))}
    assert set(two) <= q.ordinary(_clients(18, **two)) and not set(two) & q.ordinary(_clients(19, **two))
    # A client on so many ports that they aren't all known.
    many = tuple(range(1000, 1000 + q.PORTS_JUDGED))
    assert q.ordinary({"a": (1, 1, many)}) == set() and q.ordinary({"a": (1, 1, many[1:])}) == {"a"}


def test_ordinary_clients_without_byte_counts():
    assert len(q.ordinary(_clients(size=None))) == 20 and q.ordinary({}) == set()
    # Usually none: any bytes are more than that.
    assert "a" not in q.ordinary(_clients(size=0, a=(8, 1, (445, "smb"))))


# ---- validation and times -----------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("2024-05-01T12:00:00Z", T0),
    ("2024-05-01T12:00:00.123456789Z", T0 + timedelta(microseconds=123456)),
    ("2024-05-01T14:00:00+02:00", T0),
    ("1714564800", T0),
    ("1714564800000", T0),
])
def test_parse_time(raw, expected):
    assert q.parse_time(raw) == expected


def test_times_are_utc_whatever_the_local_zone():
    assert time.localtime(T0.timestamp()).tm_hour == 8                    # the tests' own: see conftest.py
    assert q.parse_time("2024-05-01T12:00:00") == T0                      # no zone given: UTC
    assert q.parse_time("2024-05-01T12:00:00").tzinfo == timezone.utc
    assert q.fmt_time(datetime(2024, 5, 1, 14, 0, tzinfo=timezone(timedelta(hours=2)))) == \
        "2024-05-01T12:00:00.000Z"
    now = q.parse_time("  ")                                               # blank: now
    assert now.tzinfo == timezone.utc and abs((now - datetime.now(timezone.utc)).total_seconds()) < 5


def test_time_range_direction():
    w = timedelta(hours=24)
    assert q.time_range(T0, "in", w) == (T0 - w, T0)
    assert q.time_range(T0, "out", w) == (T0, T0 + w)


@pytest.mark.parametrize("bad", ["", "1.2.3", "10.0.0.1 OR *", "::g"])
def test_parse_ip_rejects(bad):
    with pytest.raises(q.ValidationError):
        q.parse_ip(bad)


def test_parse_network_canonicalises():
    assert q.parse_network("10.0.0.7/24") == "10.0.0.0/24"
    assert q.parse_network("10.0.0.7") == "10.0.0.7"
    with pytest.raises(q.ValidationError):
        q.parse_network("10.0.0.0/33")


def test_domain_length_limit():
    ok = ".".join(["a" * 63] * 3 + ["b" * 61])                            # 253 characters
    assert len(ok) == 253 and q.parse_exclude(ok) == ok
    with pytest.raises(q.ValidationError):
        q.parse_exclude(ok + "b")


@pytest.mark.parametrize("call,match", [
    (lambda: q.parse_ip("nope"), "invalid IP address: 'nope'"),
    (lambda: q.parse_ip(5), "invalid IP address: 5"),
    (lambda: q.parse_ip("fe80::1%eth0"), "IPv6 scope not allowed"),
    (lambda: q.parse_direction("up"), "direction must be 'in' or 'out'"),
    (lambda: q.parse_order("middle"), "order must be 'top', 'bottom' or 'bytes'"),
    (lambda: q.parse_window("soon"), "invalid window 'soon'; use e.g. 30m, 24h, 7d"),
    (lambda: q.parse_window(None), "invalid window None"),
    (lambda: q.parse_window("99999999999d"), "window '99999999999d' is too large"),
    (lambda: q.parse_time("yesterday"), "invalid timestamp: 'yesterday'"),
    (lambda: q.parse_network("10.0.0.0/33"), "invalid IP/CIDR: '10.0.0.0/33'"),
    (lambda: q.parse_network(5), "invalid IP/CIDR: 5"),
    (lambda: q.parse_exclude(5), "invalid IP, CIDR or domain name: 5"),
    (lambda: q.parse_exclude("not valid!"), "invalid IP, CIDR or domain name: 'not valid!'"),
    (lambda: q.parse_exclude("*.com"), "a wildcard needs at least two labels"),
])
def test_validation_messages(call, match):
    with pytest.raises(q.ValidationError, match=match):
        call()


# ---- Elasticsearch queries ----------------------------------------------------------------

def test_es_filter_direction_and_excludes():
    cfg = Config()
    f = q.es_filter(cfg, "10.0.0.5", "in", T0, T0, ["10.9.0.0/16"])["bool"]
    assert {"term": {"destination.ip": "10.0.0.5"}} in f["filter"]
    assert {"terms": {"event.dataset": ["conn", "zeek.conn"]}} in f["filter"]
    assert f["must_not"] == [{"term": {"source.ip": "10.9.0.0/16"}}, REJ]
    # Any number of addresses is one clause: Elasticsearch may refuse more than 1,024 (D57).
    many = [f"10.1.{i // 256}.{i % 256}" for i in range(5000)]
    f = q.es_filter(Config(), "10.0.0.5", "in", T0, T0, [*many, "10.9.0.0/16", "2001:db8::/32", "2001:db8::1"])["bool"]
    assert f["must_not"] == [{"terms": {"source.ip": [*many, "2001:db8::1"]}}, {"term": {"source.ip": "10.9.0.0/16"}},
                             {"term": {"source.ip": "2001:db8::/32"}}, REJ]
    f = q.es_filter(cfg, "10.0.0.5", "out", T0, T0, [])["bool"]
    assert {"term": {"source.ip": "10.0.0.5"}} in f["filter"] and f["must_not"] == [REJ]
    # TB_FIELD_CONN_STATE= (empty): refused connections are kept.
    assert q.es_filter(Config(f_conn_state=""), "10.0.0.5", "out", T0, T0, [])["bool"]["must_not"] == []


def test_es_top_body_exactly():
    assert q.es_top_body(Config(), "10.0.0.5", "in", T0, T1, 7, ["10.9.0.0/16"]) == {
        "size": 0, "track_total_hits": False,
        "query": {"bool": {"filter": [{"term": {"destination.ip": "10.0.0.5"}}, RANGE, DATASETS],
                           "must_not": [{"term": {"source.ip": "10.9.0.0/16"}}, REJ]}},
        "aggs": {"peers": {"terms": {"field": "source.ip", "size": 7, "shard_size": 7, "order": {"_count": "desc"}}},
                 "distinct": {"cardinality": {"field": "source.ip", "precision_threshold": 40000}}}}
    # Counted again: those named only, and how many there are isn't asked again.
    again = q.es_top_body(Config(), "10.0.0.5", "in", T0, T1, 7, [], peers=["10.0.0.7"])
    assert list(again["aggs"]) == ["peers"] and {"terms": {"source.ip": ["10.0.0.7"]}} in again["query"]["bool"]["filter"]


def test_es_scan_and_details_bodies_exactly():
    out_filter = {"bool": {"filter": [{"term": {"source.ip": "10.0.0.5"}}, RANGE, DATASETS], "must_not": [REJ]}}
    assert q.es_scan_body(Config(), "10.0.0.5", "out", T0, T1, [], 1000, {"peer": "10.0.0.9"}) == {
        "size": 0, "track_total_hits": False, "query": out_filter,
        "aggs": {"scan": {"composite": {"size": 1000, "after": {"peer": "10.0.0.9"},
                                        "sources": [{"peer": {"terms": {"field": "destination.ip"}}}]}}}}
    body = q.es_details_body(Config(), "10.0.0.5", "out", T0, T1, ["10.0.0.7", "10.0.0.8"], [])
    assert body == {
        "size": 0, "track_total_hits": False,
        "query": {"bool": {"filter": out_filter["bool"]["filter"] +
                           [{"terms": {"destination.ip": ["10.0.0.7", "10.0.0.8"]}}], "must_not": [REJ]}},
        "aggs": {"peers": {"terms": {"field": "destination.ip", "size": 2}, "aggs": DETAILS}}}
    assert q.es_details_body(Config(), "10.0.0.5", "out", T0, T1, [], [])["aggs"]["peers"]["terms"]["size"] == 1


def test_es_bodies_for_inbound_peers():
    body = q.es_scan_body(Config(), "10.0.0.5", "in", T0, T1, ["10.9.0.0/16"], 10)
    assert body["aggs"]["scan"]["composite"]["sources"] == [{"peer": {"terms": {"field": "source.ip"}}}]
    assert body["query"]["bool"]["filter"][0] == {"term": {"destination.ip": "10.0.0.5"}}
    assert body["query"]["bool"]["must_not"] == [{"term": {"source.ip": "10.9.0.0/16"}}, REJ]
    body = q.es_details_body(Config(), "10.0.0.5", "in", T0, T1, ["10.0.0.7"], [])
    assert body["aggs"]["peers"]["terms"]["field"] == "source.ip"
    assert body["query"]["bool"]["filter"][0] == {"term": {"destination.ip": "10.0.0.5"}}
    assert {"terms": {"source.ip": ["10.0.0.7"]}} in body["query"]["bool"]["filter"]


def test_es_activity_body_exactly():
    t = T0.timestamp()
    got = q.es_activity_body(Config(), [("10.0.0.5", "10.0.0.7", t, t + 60), ("10.0.0.5", "10.0.0.8", t + 30, t + 3600)], 60)
    pair = lambda dst, lo, hi: {"bool": {"filter": [  # noqa: E731
        {"term": {"source.ip": "10.0.0.5"}}, {"term": {"destination.ip": dst}},
        {"range": {"@timestamp": {"gte": lo, "lte": hi, "format": "strict_date_optional_time"}}}]}}
    assert got["query"] == {"bool": {"filter": [RANGE, DATASETS, {"bool": {"minimum_should_match": 1, "should": [
        pair("10.0.0.7", "2024-05-01T12:00:00.000Z", "2024-05-01T12:01:00.000Z"),
        pair("10.0.0.8", "2024-05-01T12:00:30.000Z", "2024-05-01T13:00:00.000Z")]}}], "must_not": [REJ]}}
    assert got["aggs"] == {"src": {"terms": {"field": "source.ip", "size": 1}, "aggs": {
        "dst": {"terms": {"field": "destination.ip", "size": 2}, "aggs": {
            "times": {"date_histogram": {"field": "@timestamp", "fixed_interval": "60s", "min_doc_count": 1}}}}}}}


def test_es_flows_body():
    body = q.es_flows_body(Config(), "10.0.0.1", "10.0.0.2", T0, T0, 100, 50)
    then = lambda field, kind: {field: {"order": "asc", "unmapped_type": kind}}  # noqa: E731
    assert (body["from"], body["size"], body["sort"]) == (100, 50, [
        {"@timestamp": "asc"}, then("source.port", "long"), then("destination.port", "long"), then("log.id.uid", "keyword")])
    f = body["query"]["bool"]["filter"]
    assert {"term": {"source.ip": "10.0.0.1"}} in f and {"terms": {"destination.ip": ["10.0.0.2"]}} in f
    assert body["_source"] is False and body["track_total_hits"] is True
    assert {"source.port", "event.duration", "client.packets", "server.ip_bytes"} <= set(body["fields"][1:])


def test_es_dns_body_asks_about_every_entry_at_once():
    body = q.es_dns_body(Config(), ["evil.test", "*.cdn.test"])
    assert body["query"] == {"bool": {"filter": [{"exists": {"field": "dns.resolved_ip"}},
                                                 {"terms": {"event.dataset": ["dns", "zeek.dns"]}}]}}
    assert body["size"] == 0 and body["track_total_hits"] is False
    entries = body["aggs"]["entries"]
    assert entries["filters"]["filters"] == {
        "evil.test": {"term": {"dns.query.name": {"value": "evil.test", "case_insensitive": True}}},
        "*.cdn.test": {"wildcard": {"dns.query.name": {"value": "*.cdn.test", "case_insensitive": True}}}}
    assert entries["aggs"] == {"ips": {"terms": {"field": "dns.resolved_ip", "size": q.DNS_ADDRESSES},
                                       "aggs": {"first": {"min": {"field": "@timestamp"}},
                                                "last": {"max": {"field": "@timestamp"}}}}}
    cfg = Config(dns_datasets=[], f_dns_query="q", f_dns_ip="ip")
    body = q.es_dns_body(cfg, ["x.test"])
    assert body["query"]["bool"]["filter"] == [{"exists": {"field": "ip"}}]
    assert body["aggs"]["entries"]["filters"]["filters"]["x.test"] == {"term": {"q": {"value": "x.test", "case_insensitive": True}}}


def test_field_names_and_datasets_come_from_the_config():
    cfg = Config(f_src="src", f_dst="dst", f_ts="ts", f_dport="dport", f_dataset="ds", datasets=["c"],
                 f_sport="sport", f_proto="proto", f_duration="dur", f_packets=["p1", "p2"], f_bytes=["b1"],
                 f_conn_state="state", f_service="svc", f_community_id="cid", f_sensor="sensor", f_uid="uid")
    in_range = {"range": {"ts": {"gte": "2024-05-01T12:00:00.000Z", "lte": "2024-05-01T13:00:00.000Z",
                                 "format": "strict_date_optional_time"}}}
    top = q.es_top_body(cfg, "10.0.0.5", "in", T0, T1, 7, ["10.9.0.0/16"])
    assert top["query"] == {"bool": {"filter": [{"term": {"dst": "10.0.0.5"}}, in_range, {"terms": {"ds": ["c"]}}],
                                     "must_not": [{"term": {"src": "10.9.0.0/16"}}, {"match": {"state": "REJ"}}]}}
    assert top["aggs"]["peers"]["terms"]["field"] == "src"
    assert top["aggs"]["distinct"]["cardinality"]["field"] == "src"
    details = q.es_details_body(cfg, "10.0.0.5", "in", T0, T1, ["10.0.0.7"], [], ports=q.PORTS_JUDGED)
    assert details["aggs"]["peers"]["aggs"] == {
        "first_seen": {"min": {"field": "ts"}}, "last_seen": {"max": {"field": "ts"}},
        "ports": {"terms": {"field": "dport", "size": q.PORTS_JUDGED}}, "bytes0": {"sum": {"field": "b1"}},
        "protocols": {"terms": {"field": "svc", "size": 20, "missing": ""},
                      "aggs": {"transports": {"terms": {"field": "proto", "size": 5}}}},
        "sensors": {"terms": {"field": "sensor", "size": q.SENSORS_SHOWN}}}
    flows = q.es_flows_body(cfg, "10.0.0.5", "10.0.0.9", T0, T1, 0, 50)
    assert [next(iter(by)) for by in flows["sort"]] == ["ts", "sport", "dport", "uid"]
    assert flows["fields"] == [{"field": "ts", "format": "strict_date_optional_time"},
                               "sport", "dport", "proto", "dur", "p1", "p2", "b1", "svc", "state", "cid", "sensor"]
    # TB_FIELD_SERVICE= (empty): no protocols asked for.
    plain = Config(f_service="")
    assert "protocols" not in q.es_details_body(plain, "10.0.0.5", "in", T0, T1, ["10.0.0.7"], [])["aggs"]["peers"]["aggs"]
    assert "network.protocol" not in q.es_flows_body(plain, "10.0.0.5", "10.0.0.9", T0, T1, 0, 50)["fields"]
    # So for the sensor and Zeek's ID.
    plain = Config(f_sensor="", f_uid="")
    assert "sensors" not in q.es_details_body(plain, "10.0.0.5", "in", T0, T1, ["10.0.0.7"], [])["aggs"]["peers"]["aggs"]
    flows = q.es_flows_body(plain, "10.0.0.5", "10.0.0.9", T0, T1, 0, 50)
    assert "observer.name" not in flows["fields"] and len(flows["sort"]) == 3
    assert q.soc_pivot_query(cfg, "10.0.0.1", "10.0.0.2", T0) == (
        '((src:"10.0.0.1" AND dst:"10.0.0.2") OR (src:"10.0.0.2" AND dst:"10.0.0.1")) '
        'AND ts:[* TO "2024-05-01T12:00:00.000Z"] | groupby src dst dport')
    unfiltered = q.es_filter(Config(datasets=[]), "10.0.0.5", "in", T0, T1, [])["bool"]["filter"]
    assert unfiltered == [{"term": {"destination.ip": "10.0.0.5"}}, RANGE]       # TB_DATASETS= : no filter
    assert "event.dataset" not in str(q.es_nothing_body(Config(datasets=[]), "10.0.0.5", "in", T0, T1, []))
    assert "" not in q.es_flows_body(Config(f_conn_state="", f_community_id=""), "10.0.0.5", "10.0.0.9", T0, T1, 0, 50)["fields"]


def test_pcap_links_and_document_ids():
    cfg = Config(soc_url="https://so")
    assert q.soc_pcap_url(cfg, "P5mgnpEB0JpjNDZz1bIN", "2024-05-01T12:00:00.123Z") == \
        "https://so/joblookup?esid=P5mgnpEB0JpjNDZz1bIN&time=2024-05-01T12%3A00%3A00.123Z"
    assert q.parse_es_id("abc_-09XYZ") == "abc_-09XYZ" and q.parse_es_id("a" * 512) == "a" * 512
    for bad in ("", "a b", "x&time=1", "../x", "a" * 513, 5, None):
        with pytest.raises(q.ValidationError, match="invalid document ID"):
            q.parse_es_id(bad)


# ---- SOC pivots ---------------------------------------------------------------------------

def test_pivot_query_both_directions_up_to_ioc():
    cfg = Config(soc_url="https://so")
    query = q.soc_pivot_query(cfg, "10.0.0.1", "fe80::1", T0)
    assert '(source.ip:"10.0.0.1" AND destination.ip:"fe80::1")' in query
    assert '(source.ip:"fe80::1" AND destination.ip:"10.0.0.1")' in query
    assert '@timestamp:[* TO "2024-05-01T12:00:00.000Z"]' in query
    url = q.soc_url(cfg, query)
    assert url.startswith("https://so/#/dashboards?q=") and not set("/ \"&#") & set(url.split("q=", 1)[1])
    assert unquote(url.split("q=", 1)[1]) == query


def test_pivots_follow_the_pivot_settings():
    cfg = Config(soc_url="https://so", soc_path="/#/hunt?q={query}&t=1", pivot_time_clause=False)
    query = q.soc_pivot_query(cfg, "10.0.0.1", "10.0.0.2", T1, T0)
    assert query == ('((source.ip:"10.0.0.1" AND destination.ip:"10.0.0.2") OR '
                     '(source.ip:"10.0.0.2" AND destination.ip:"10.0.0.1")) '
                     '| groupby source.ip destination.ip destination.port')     # TB_PIVOT_TIME_CLAUSE=false
    assert q.soc_host_query(cfg, "10.0.0.1", T0, T1) == (
        '(source.ip:"10.0.0.1" OR destination.ip:"10.0.0.1") | groupby source.ip destination.ip destination.port')
    url = q.soc_url(cfg, query)                                                   # TB_SOC_PATH
    prefix, suffix = "https://so/#/hunt?q=", "&t=1"
    assert url.startswith(prefix) and url.endswith(suffix)
    assert unquote(url[len(prefix):-len(suffix)]) == query
