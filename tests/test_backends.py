"""The Elasticsearch (Security Onion) and demo backends. The case backend is in test_case.py."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
import requests

from elastic import Answer, Says
from threatbridge import backends, filters, protocols
from threatbridge import query as q
from threatbridge.app import create_app
from threatbridge.backends import BackendError, DemoBackend, ElasticBackend
from threatbridge.config import Config
from threatbridge.excludes import ExcludeStore


T0 = datetime(2024, 5, 1, 12, 0, tzinfo=timezone.utc)
T1 = T0 + timedelta(hours=1)
PLAIN = Config(f_sensor="", f_uid="")        # what is asked of an index that doesn't say which fields it has


# ---- fake Elasticsearch sessions ----------------------------------------------------------

class FakeES(Says):
    """Serves composite pages over `counts`, then a details terms agg."""

    def __init__(self, counts):
        self.counts = sorted(counts.items())
        self.calls = []

    def post(self, url, json, timeout, params):
        self.calls.append(json)
        aggs = json["aggs"]
        if "scan" in aggs:
            comp = aggs["scan"]["composite"]
            start = comp.get("after", {}).get("idx", 0)
            page = self.counts[start:start + comp["size"]]
            body = {"buckets": [{"key": {"peer": p}, "doc_count": c} for p, c in page]}
            if page:
                body["after_key"] = {"idx": start + len(page)}
            return Answer({"aggregations": {"scan": body}})
        wanted = next(f["terms"] for f in json["query"]["bool"]["filter"]
                      if "terms" in f and "source.ip" in f["terms"])["source.ip"]
        d = dict(self.counts)
        return Answer({"aggregations": {"peers": {"buckets": [
            {"key": p, "doc_count": d[p], "first_seen": {"value_as_string": "a"},
             "last_seen": {"value_as_string": "b"}, "ports": {"buckets": [{"key": 443}]}}
            for p in wanted]}}})


class EmptyES(Says):
    """Finds no peer; answers the question why (D48) with `found`."""

    def __init__(self, found=None):
        self.found, self.calls = found, []

    def post(self, url, json, timeout, params):
        self.calls.append(json)
        if "seen" not in json["aggs"]:
            return Answer({"aggregations": {"peers": {"buckets": []}, "distinct": {"value": 0}, "scan": {"buckets": []}}})
        return Answer({"aggregations": self.found} if self.found else {}, 200 if self.found else 503)


class FlowsES(Says):
    def __init__(self, hits, total):
        self.body = {"hits": {"total": {"value": total}, "hits": [{"fields": h} for h in hits]}}

    def post(self, url, json, timeout, params):
        return Answer(self.body)


class OddES(Says):
    """A session whose answer is not what Elasticsearch normally sends."""

    def __init__(self, body=None, text="<html>proxy login</html>"):
        self.body, self.text = body, text

    def post(self, url, json, timeout, params):
        resp = Answer(self.body)
        if self.body is None:
            def bad_json():
                raise ValueError("Expecting value: line 1 column 1 (char 0)")
            resp.json = bad_json
        return resp


class RecordingES(Says):
    """Records requests; answers with `body` (or raises `error`)."""

    def __init__(self, body=None, status=200, error=None):
        self.body, self.status, self.error, self.calls = body or {}, status, error, []

    def post(self, url, json, timeout, params):
        self.calls.append({"url": url, "json": json, "timeout": timeout, "params": params})
        if self.error:
            raise self.error
        resp = Answer(self.body)
        resp.status_code = self.status
        return resp


class SequenceES(RecordingES):
    def __init__(self, bodies):
        super().__init__()
        self.bodies = list(bodies)

    def post(self, url, json, timeout, params):
        self.body = self.bodies.pop(0)
        return super().post(url, json, timeout, params)


def _elastic(counts, cap=10000):
    be = ElasticBackend(Config(rare_scan_cap=cap))
    be.session = FakeES(counts)
    return be


# ---- Elasticsearch: peers -----------------------------------------------------------------

def test_elastic_top_peers():
    es = RecordingES({"aggregations": {
        "peers": {"buckets": [
            {"key": "10.0.0.7", "doc_count": 9, "first_seen": {"value": 1714564800000.0},
             "last_seen": {"value_as_string": "2024-05-01T12:30:00.000Z"},
             "ports": {"buckets": [{"key": 443}, {"key": 80}]}, "bytes0": {"value": 1200.0}, "bytes1": {"value": 34.0},
             # Zeek's service: lists, aliases, and records it named nothing for, by transport.
             "protocols": {"buckets": [
                 {"key": "smb,ntlm,gssapi"}, {"key": "krb_tcp"},
                 {"key": "", "transports": {"buckets": [{"key": "tcp"}, {"key": "icmp"}]}}]}},
            {"key": "10.0.0.8", "doc_count": 1, "first_seen": {"value": None}, "last_seen": {},
             "bytes0": {"value": 0.0}, "bytes1": {"value": 0.0},          # no record has the field
             "protocols": {"buckets": [{"key": "", "transports": {"buckets": [{"key": "icmp"}]}}]}}]},
        "distinct": {"value": 42}}})
    be = ElasticBackend(Config(es_url="https://es.example:9200/", es_index="logs-zeek-*", es_timeout=7))
    be.session = es
    res = be.neighbors("10.0.0.5", "in", T0, T1, 2, "top", [])
    assert res == {"peers": [
        {"peer": "10.0.0.7", "count": 9, "first_seen": "2024-05-01T12:00:00.000Z",
         "last_seen": "2024-05-01T12:30:00.000Z", "bytes": 1234, "ports": [443, 80],
         "protocols": ["gssapi", "icmp", "krb", "ntlm", "smb", "unknown"], "sensors": [], "ordinary": True},
        {"peer": "10.0.0.8", "count": 1, "first_seen": None, "last_seen": None, "bytes": None, "ports": [],
         "protocols": ["icmp"], "sensors": [], "ordinary": False}],
        "distinct_peers": 2, "truncated": False}
    first, details = es.calls
    assert {c["url"] for c in es.calls} == {"https://es.example:9200/logs-zeek-*/_search"}
    assert (first["timeout"], first["params"]) == (7, {"ignore_unavailable": "true"})
    assert first["json"] == q.es_top_body(PLAIN, "10.0.0.5", "in", T0, T1, 1000, [])
    assert details["json"] == q.es_details_body(PLAIN, "10.0.0.5", "in", T0, T1, ["10.0.0.7", "10.0.0.8"], [], None, 50)


def test_elastic_activity_asks_for_so_many_connections_at_a_time():
    sent = [("10.0.0.1", f"10.1.{i // 250}.{i % 250}", 1714564800.0, 1714564800.0 + i, None) for i in range(300)]
    edges = [e[:4] for e in sent]
    # A flow at the very end counts in the last part.
    es = RecordingES({"aggregations": {"src": {"buckets": [{"key": "10.0.0.1", "dst": {"buckets": [
        {"key": "10.1.0.7", "times": {"buckets": [{"key": 1714564800000, "doc_count": 2}, {"key": 1714564920000, "doc_count": 5},
                                                {"key": 1714565100000, "doc_count": 1}, {"key": 1714565160000, "doc_count": 1}]}},
        {"key": "10.9.9.9", "times": {"buckets": [{"key": 1714564800000, "doc_count": 9}]}}]}}]}}})     # not asked about
    be = ElasticBackend(Config(es_url="https://es.example:9200/"))
    be.session = es
    found = be.activity(sent, 1714564800, 60, 6)
    assert [k for k, got in enumerate(found) if got] == [7] and found[7] == {0: 4, 2: 10, 5: 4}   # both searches said so
    assert [c["json"] for c in es.calls] == [q.es_activity_body(be.cfg, edges[:250], 60), q.es_activity_body(be.cfg, edges[250:], 60)]
    es.calls.clear()
    be.activity(sent, 1714564800, 1, 500)                     # 60,000 numbers in an answer at most
    assert len(es.calls) == 3


def test_rarest_is_exact_across_pages():
    counts = {f"10.0.{i // 250}.{i % 250}": 2500 - i for i in range(2500)}
    res = _elastic(counts).neighbors("10.9.9.9", "in", T0, T0, 3, "bottom", [])
    assert [p["count"] for p in res["peers"]] == [1, 2, 3]
    assert res["distinct_peers"] == 2500 and res["truncated"] is False


def test_rarest_truncates_at_cap():
    counts = {f"10.0.{i // 250}.{i % 250}": 5 for i in range(2500)}
    res = _elastic(counts, cap=1500).neighbors("10.9.9.9", "in", T0, T0, 5, "bottom", [])
    assert res["truncated"] is True and res["distinct_peers"] == 1500


def test_elastic_judges_clients_by_more_ports_than_it_shows():
    """D53: of a host's clients only, and by up to PORTS_JUDGED ports of each."""
    ports = lambda *found: {"buckets": [{"key": p, "doc_count": 1} for p in found]}                             # noqa: E731
    usual = (53, 88, 135, 389, 445)
    bucket = lambda i, *found: {"key": f"10.0.1.{i}", "doc_count": 9, "bytes0": {"value": 10.0}, "ports": ports(*found),   # noqa: E731
                                "protocols": {"buckets": [{"key": "smb"}]}}
    buckets = [*(bucket(i, *usual) for i in range(20)), bucket(30, *usual, 3389), bucket(31, *range(1, q.PORTS_JUDGED + 1))]
    es = RecordingES({"aggregations": {"peers": {"buckets": buckets}, "distinct": {"value": 22}}})
    be = ElasticBackend(Config())
    be.session = es
    r = be.neighbors("10.9.9.9", "in", T0, T1, 50, "top", [])
    assert [p["peer"] for p in r["peers"] if not p["ordinary"]] == ["10.0.1.30", "10.0.1.31"]
    assert r["peers"][20]["ports"] == [53, 88, 135, 389, 445]
    assert {p["ordinary"] for p in be.neighbors("10.9.9.9", "out", T0, T1, 50, "top", [])["peers"]} == {None}
    sizes = [c["json"]["aggs"]["peers"]["aggs"]["ports"]["terms"]["size"] for c in es.calls if "aggs" in c["json"]["aggs"]["peers"]]
    assert sizes == [50, 5]


def test_elastic_by_volume_sums_every_peer():
    """D52: Elasticsearch's own ranking by a sum is a guess when the index has several shards, so every peer is asked for."""
    page = lambda rows, after=None: {"aggregations": {"scan": {"buckets": [                                    # noqa: E731
        {"key": {"peer": p}, "doc_count": n, "bytes0": {"value": a}, "bytes1": {"value": b}} for p, n, a, b in rows],
        **({"after_key": {"peer": after}} if after else {})}}}
    detail = lambda p, n, a, b: {"key": p, "doc_count": n, "bytes0": {"value": a}, "bytes1": {"value": b}}    # noqa: E731
    be = ElasticBackend(Config())
    be.session = SequenceES([page([("10.0.0.7", 900, 10.0, 20.0), ("10.0.0.8", 1, 4e9, 7e8)], "10.0.0.8"),
                             page([("10.0.0.9", 5, 0.0, 0.0), ("10.0.0.5", 2, 0.0, 40.0)], "10.0.0.5"), page([]),
                             {"aggregations": {"peers": {"buckets": [detail("10.0.0.5", 2, 0.0, 40.0), detail("10.0.0.8", 1, 4e9, 7e8)]}}}])
    r = be.neighbors("10.9.9.9", "in", T0, T1, 2, "bytes", ["10.200.0.0/16"])
    assert [(p["peer"], p["bytes"]) for p in r["peers"]] == [("10.0.0.8", 4_700_000_000), ("10.0.0.5", 40)]
    assert (r["distinct_peers"], r["truncated"], r["unknown_bytes"]) == (4, False, 1)
    first, second, _, details = (c["json"] for c in be.session.calls)
    sums = {"bytes0": {"sum": {"field": "client.ip_bytes"}}, "bytes1": {"sum": {"field": "server.ip_bytes"}}}
    plain = q.es_scan_body(be.cfg, "10.9.9.9", "in", T0, T1, ["10.200.0.0/16"], 1000)
    assert first["aggs"]["scan"].pop("aggs") == sums and first == plain
    assert second["aggs"]["scan"]["composite"]["after"] == {"peer": "10.0.0.8"}
    assert details == q.es_details_body(PLAIN, "10.9.9.9", "in", T0, T1, ["10.0.0.8", "10.0.0.5"], ["10.200.0.0/16"])
    # At the cap it says so; without byte fields every peer's bytes are unknown, and the most connections come first.
    be = ElasticBackend(Config(rare_scan_cap=2, f_bytes=[]))
    be.session = SequenceES([page([("10.0.0.7", 3, None, None), ("10.0.0.8", 9, None, None)], "10.0.0.8"),
                             {"aggregations": {"peers": {"buckets": [detail("10.0.0.7", 3, None, None), detail("10.0.0.8", 9, None, None)]}}}])
    r = be.neighbors("10.9.9.9", "in", T0, T1, 2, "bytes", [])
    assert ([p["peer"] for p in r["peers"]], r["truncated"], r["unknown_bytes"]) == (["10.0.0.8", "10.0.0.7"], True, 2)


def test_the_demo_by_volume():
    be = DemoBackend(Config(backend="demo"))
    r = be.neighbors("10.0.0.5", "in", T0, T1, 50, "bytes", [])
    volumes = [p["bytes"] for p in r["peers"]]
    assert len(volumes) > 2 and volumes == sorted(volumes, reverse=True) and r["unknown_bytes"] == 0
    assert volumes != [p["bytes"] for p in be.neighbors("10.0.0.5", "in", T0, T1, 50, "top", [])["peers"]]


def test_rarest_asks_about_the_right_host_and_direction():
    be = _elastic({"10.0.0.7": 3, "10.0.0.8": 1})
    be.neighbors("10.9.9.9", "in", T0, T1, 1, "bottom", ["10.200.0.0/16"])
    first, more, details = be.session.calls            # two scan pages (the second is empty)
    assert first == q.es_scan_body(be.cfg, "10.9.9.9", "in", T0, T1, ["10.200.0.0/16"], 1000)
    assert more == q.es_scan_body(be.cfg, "10.9.9.9", "in", T0, T1, ["10.200.0.0/16"], 1000, {"idx": 2})
    assert details == q.es_details_body(PLAIN, "10.9.9.9", "in", T0, T1, ["10.0.0.8"], ["10.200.0.0/16"])


@pytest.mark.parametrize("order", ["top", "bottom", "bytes"])
def test_elastic_says_why_nobody_was_found(tmp_path, order):
    """D48: one more search, asked only when there is nobody to show; the answer stands without it."""
    at = lambda s: {"value": 1.0, "value_as_string": s}                                                     # noqa: E731
    first, last = "2024-04-01T00:00:00.000Z", "2024-05-02T00:00:00.000Z"
    cfg = Config(es_index="logs-zeek-*", datasets=["zeek.conn"], compromised_file=str(tmp_path / "c.json"))
    be = ElasticBackend(cfg)
    excludes = ExcludeStore(str(tmp_path / "ex.json"))
    excludes.add("10.9.0.0/16")
    c = create_app(cfg, be, excludes).test_client()
    ask = {"ip": "10.0.0.5", "direction": "in", "ts": "2024-05-01T13:00:00Z", "window": "1h", "order": order, "filter": "sport 1"}
    be.session = EmptyES({"seen": {"doc_count": 9, "first": at(first), "last": at(last)}, "hidden": {"peers": {"value": 3}},
                          "other_way": {"peers": {"value": 14}}, "stopped": {"peers": {"value": 2}},
                          "this_way": {"doc_count": 0, "first": {"value": None}, "last": {"value": None}}})
    r = c.get("/api/neighbors", query_string=ask).json
    assert (r["peers"], r["nothing"]) == ([], {"seen": {"first": first, "last": last}, "this_way": None,
                                               "hidden": 3, "stopped": 2, "other_way": 14})
    body = be.session.calls[-1]
    assert len(be.session.calls) == 2 and body["size"] == 0
    assert body["query"] == {"bool": {"minimum_should_match": 1, "filter": [{"terms": {"event.dataset": ["zeek.conn"]}}],
                                      "should": [{"term": {"source.ip": "10.0.0.5"}}, {"term": {"destination.ip": "10.0.0.5"}}]}}
    scope = q.Clause(filters.to_es(filters.parse("sport 1").core, cfg), False)
    span = (datetime(2024, 5, 1, 12, tzinfo=timezone.utc), datetime(2024, 5, 1, 13, tzinfo=timezone.utc))
    ways = {name: body["aggs"][name]["filter"] for name in ("hidden", "other_way", "stopped", "this_way")}
    assert ways["hidden"] == q.es_filter(cfg, "10.0.0.5", "in", *span, [])
    assert ways["other_way"] == q.es_filter(cfg, "10.0.0.5", "out", *span, ["10.9.0.0/16"], scope=scope)
    assert ways["stopped"] == q.es_filter(cfg, "10.0.0.5", "in", *span, [], scope=q.Clause(q.refused_records(cfg), True))
    ever = ways["this_way"]["bool"]["filter"].pop(1)["range"]["@timestamp"]
    assert ever["gte"] == "1970-01-01T00:00:00.000Z" and ever["lte"].startswith("9999-")
    assert {name: list(agg["aggs"]["peers"]["cardinality"].values()) for name, agg in body["aggs"].items() if "peers" in agg["aggs"]} == {
        "hidden": ["source.ip"], "other_way": ["destination.ip"], "stopped": ["source.ip"]}
    # An index that says nothing of refusals; an address no record has; no answer to this question.
    be.session = EmptyES({"seen": {"doc_count": 0, "first": {"value": None}, "last": {"value": None}}})
    assert be.nothing("10.0.0.5", "in", *span, []) == {"seen": None, "this_way": None, "hidden": 0, "stopped": 0, "other_way": 0}
    other = ElasticBackend(replace(cfg, f_conn_state=""))
    other.session = EmptyES({"seen": {}})
    other.nothing("10.0.0.5", "in", *span, [])
    assert "stopped" not in other.session.calls[0]["aggs"]
    be.session = EmptyES()
    r = c.get("/api/neighbors", query_string=ask).json
    assert (r["peers"], r["nothing"]) == ([], None)


def test_the_demo_says_why_nobody_was_found():
    be = DemoBackend(Config(backend="demo"))
    every = {p["peer"] for p in be.neighbors("10.0.0.5", "in", T0, T1, 50, "top", [])["peers"]}
    out = be.neighbors("10.0.0.5", "out", T0, T1, 50, "top", [])["distinct_peers"]
    assert be.nothing("10.0.0.5", "in", T0, T1, sorted(every)) == {
        "seen": {"first": q.fmt_time(T0), "last": q.fmt_time(T1)}, "this_way": None, "hidden": len(every), "stopped": 0,
        "other_way": len({p["peer"] for p in be.neighbors("10.0.0.5", "out", T0, T1, 50, "top", sorted(every))["peers"]})}
    assert out >= 3


def test_rarest_details_answer_without_peers():
    be = ElasticBackend(Config())
    be.session = SequenceES([{"aggregations": {"scan": {"buckets": [{"key": {"peer": "10.0.0.7"}, "doc_count": 1}],
                                                        "after_key": {"peer": "10.0.0.7"}}}},
                             {"aggregations": {"scan": {"buckets": []}}},
                             {"aggregations": {}}])                 # details: nothing came back
    assert be.neighbors("10.0.0.5", "in", T0, T1, 5, "bottom", []) == {
        "peers": [], "distinct_peers": 1, "truncated": False}


@pytest.mark.parametrize("order", ["top", "bottom", "bytes"])
def test_elastic_answers_with_parts_missing(order):
    be = ElasticBackend(Config())
    be.session = RecordingES({})                                  # no aggregations at all
    assert be.neighbors("10.0.0.5", "in", T0, T1, 5, order, [])["peers"] == []
    be.session = RecordingES({"aggregations": {"peers": {"buckets": [{"key": "10.0.0.7", "doc_count": 2}]},
                                               "scan": {"buckets": [{"key": {"peer": "10.0.0.7"}, "doc_count": 2}]}}})
    [p] = be.neighbors("10.0.0.5", "in", T0, T1, 5, order, [])["peers"]
    assert (p["first_seen"], p["last_seen"], p["ports"]) == (None, None, [])


# ---- Elasticsearch: a connection's flows --------------------------------------------------

def test_elastic_flows_read_fields_and_stop_at_the_result_window():
    be = ElasticBackend(Config())
    be.session = FlowsES([
        {"@timestamp": ["2024-05-01T12:00:00.123456Z"], "source.port": [50000],
         "destination.port": [445], "network.transport": ["tcp"], "event.duration": [1.5],
         "client.packets": [3], "server.packets": [4], "client.ip_bytes": [300],
         "network.protocol": ["smb,ntlm"]},
        {"@timestamp": ["2024-05-01T12:00:01Z"], "event.duration": ["n/a"]},
        {"@timestamp": ["2024-05-01T12:00:02Z"], "network.transport": ["icmp"]}], total=7)
    res = be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)
    assert res["total"] == 7
    assert res["flows"][0] == {"start": "2024-05-01T12:00:00.123Z", "duration": 1.5, "sport": 50000,
                               "dport": 445, "proto": "tcp", "packets": 7, "bytes": 300,
                               "bytes_sent": 300, "bytes_received": None, "protocols": ["smb", "ntlm"], "state": None}
    assert res["flows"][1]["packets"] is None and res["flows"][1]["sport"] is None
    assert [f["protocols"] for f in res["flows"][1:]] == [["unknown"], ["icmp"]]    # none named
    assert res["flows"][1]["duration"] is None                      # not a number: left out
    with pytest.raises(q.ValidationError, match="narrow the time range"):
        be.flows("10.0.0.1", "10.0.0.2", T0, T0, 9990, 50)


def test_elastic_flows_read_the_configured_fields():
    cfg = Config(f_ts="t", f_sport="sp", f_dport="dp", f_proto="pr", f_duration="du",
                 f_packets=["p1", "p2"], f_bytes=["b1", "b2"], f_service="sv")
    be = ElasticBackend(cfg)
    be.session = FlowsES([{"t": ["2024-05-01T12:00:00Z"], "sp": [53000], "dp": [53], "pr": ["udp"],
                           "du": [0.25], "p1": [1], "p2": [1], "b1": [70], "b2": [90], "sv": ["dns"]}],
                         total=1)
    assert be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)["flows"] == [
        {"start": "2024-05-01T12:00:00.000Z", "duration": 0.25, "sport": 53000, "dport": 53,
         "proto": "udp", "packets": 2, "bytes": 160, "bytes_sent": 70, "bytes_received": 90, "protocols": ["dns"],
         "state": None}]
    # One field for both directions: no telling which way.
    be.cfg.f_bytes = ["b1"]
    [f] = be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)["flows"]
    assert (f["bytes"], f["bytes_sent"], f["bytes_received"]) == (70, None, None)
    # TB_FIELD_SERVICE= (empty): not asked for, so unknown.
    be.cfg.f_service = ""
    assert be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)["flows"][0]["protocols"] == ["unknown"]


def test_elastic_flows_keep_the_community_id_zeek_recorded():
    be = ElasticBackend(Config())
    be.session = FlowsES([{"@timestamp": ["2024-05-01T12:00:00Z"], "network.community_id": ["1:zeek-recorded="]},
                          {"@timestamp": ["2024-05-01T12:00:01Z"]}], total=2)
    flows = be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)["flows"]
    assert flows[0]["community_id"] == "1:zeek-recorded=" and "community_id" not in flows[1]   # the API works it out
    be.cfg.f_community_id = ""                                     # TB_FIELD_COMMUNITY_ID= : not read
    assert "community_id" not in be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)["flows"][0]


def test_elastic_flows_request_and_limits():
    es = RecordingES({"hits": {}})
    be = ElasticBackend(Config())
    be.session = es
    assert be.flows("10.0.0.1", "10.0.0.2", T0, T1, 9950, 50) == {"total": 0, "flows": []}   # last allowed page
    assert es.calls[0]["json"] == q.es_flows_body(PLAIN, "10.0.0.1", "10.0.0.2", T0, T1, 9950, 50)


def test_elastic_flow_hits_with_parts_missing():
    # No @timestamp among the fields: the hit's sort value (epoch ms of @timestamp) places it.
    # With no time at all the hit is left out rather than shown at a made-up time.
    be = ElasticBackend(Config())
    be.session = RecordingES({"hits": {"total": {"relation": "gte"}, "hits": [
        {"sort": [1714564800000]}, {}, {"fields": {"@timestamp": ["2024-05-01T12:00:01Z"]}}]}})
    r = be.flows("10.0.0.1", "10.0.0.2", T0, T1, 0, 50)
    assert r["total"] == 0
    assert [f["start"] for f in r["flows"]] == ["2024-05-01T12:00:00.000Z", "2024-05-01T12:00:01.000Z"]


def test_flows_answer_without_hits():
    be = ElasticBackend(Config())
    be.session = RecordingES({"took": 3})
    assert be.flows("10.0.0.1", "10.0.0.2", T0, T1, 0, 50) == {"total": 0, "flows": []}


def test_elastic_flows_link_to_their_pcap():
    be = ElasticBackend(Config(soc_url="https://so"))
    be.session = RecordingES({"hits": {"total": {"value": 2}, "hits": [
        {"_id": "P5mgnpEB0JpjNDZz1bIN", "fields": {"@timestamp": ["2024-05-01T12:00:00.123Z"]}},
        {"fields": {"@timestamp": ["2024-05-01T12:00:01Z"]}}]}})
    first, second = be.flows("10.0.0.1", "10.0.0.2", T0, T1, 0, 50)["flows"]
    assert first["id"] == "P5mgnpEB0JpjNDZz1bIN"
    assert first["soc_pcap"] == q.soc_pcap_url(be.cfg, "P5mgnpEB0JpjNDZz1bIN", "2024-05-01T12:00:00.123Z")
    assert "id" not in second and "soc_pcap" not in second


def test_elastic_dns_answers():
    be = ElasticBackend(Config())
    be.session = RecordingES({"aggregations": {"entries": {"buckets": {
        "evil.test": {"doc_count": 3, "ips": {"buckets": [
            {"key": "192.0.2.7", "doc_count": 2, "first": {"value": 1714564800000.0},
             "last": {"value": 1714564860500.0}},
            {"key": "2001:db8::7", "doc_count": 1, "first": {"value": None}, "last": {}}]}},
        "*.cdn.test": {"doc_count": 0, "ips": {"buckets": []}}}}}})
    assert be.dns_answers(["evil.test", "*.cdn.test", "gone.test"]) == {
        "evil.test": {"192.0.2.7": [1714564800.0, 1714564860.5], "2001:db8::7": [None, None]},
        "*.cdn.test": {}, "gone.test": {}}
    [call] = be.session.calls
    assert call["json"] == q.es_dns_body(be.cfg, ["evil.test", "*.cdn.test", "gone.test"])
    be.session = RecordingES({})                                   # no aggregations at all
    assert be.dns_answers(["x.test"]) == {"x.test": {}}
    be.session = RecordingES(status=503)
    with pytest.raises(BackendError, match="HTTP 503"):
        be.dns_answers(["x.test"])


# ---- Elasticsearch: connection and errors -------------------------------------------------

def test_elastic_session_setup():
    be = ElasticBackend(Config(es_user="svc", es_pass=None, es_ca="/etc/pki/ca.crt"))
    assert be.session.auth == ("svc", "") and be.session.verify == "/etc/pki/ca.crt"
    assert be.session.headers["Content-Type"] == "application/json"
    be = ElasticBackend(Config(es_user="svc", es_pass="pw", es_verify=False))
    assert be.session.auth == ("svc", "pw") and be.session.verify is False
    assert ElasticBackend(Config()).session.auth is None


@pytest.mark.parametrize("es,message", [
    (RecordingES(error=requests.ConnectionError("down")), "Elasticsearch request failed: ConnectionError"),
    (RecordingES(status=401), "Elasticsearch returned HTTP 401"),
    (OddES(), "not JSON"),
    (OddES(["a", "list"]), "not a JSON object"),
])
def test_elastic_errors_say_what_went_wrong(es, message):
    be = ElasticBackend(Config())
    be.session = es
    with pytest.raises(BackendError, match=message):
        be.neighbors("10.0.0.5", "in", T0, T1, 5, "top", [])


def test_an_answer_that_is_not_json_is_a_backend_error():
    be = ElasticBackend(Config())
    be.session = OddES()
    with pytest.raises(BackendError):
        be.neighbors("10.0.0.5", "in", T0, T0, 5, "top", [])
    with pytest.raises(BackendError):
        be.flows("10.0.0.1", "10.0.0.2", T0, T0, 0, 50)


def test_backend_failures_reach_the_client_as_502(tmp_path):
    cfg = Config(backend="elastic", live_dns=False, exclude_file=str(tmp_path / "ex.json"),
                 compromised_file=str(tmp_path / "c.json"))
    be = ElasticBackend(cfg)
    be.session = RecordingES(status=503)
    c = create_app(cfg, be).test_client()
    r = c.get("/api/neighbors?ip=10.0.0.5&ts=2024-05-01T12:00:00Z")
    assert r.status_code == 502 and r.get_json() == {"error": "Elasticsearch returned HTTP 503"}
    assert c.get("/healthz").get_json() == {"status": "ok", "backend": "elastic", "api_version": 2}


# ---- demo backend, and choosing a backend -------------------------------------------------

@pytest.mark.parametrize("direction", ["in", "out"])
def test_demo_edges_match_their_flow_lists(direction):
    be = DemoBackend(Config())
    start, end = T0 - timedelta(hours=24), T0
    top = be.neighbors("10.0.0.5", direction, start, end, 50, "top", [])["peers"]
    bottom = be.neighbors("10.0.0.5", direction, start, end, 50, "bottom", [])["peers"]
    assert [p["count"] for p in top] == sorted((p["count"] for p in top), reverse=True)
    assert [p["count"] for p in bottom] == sorted(p["count"] for p in bottom)
    peers = [p["peer"] for p in top]
    assert len(peers) == len(set(peers)) and "10.0.0.5" not in peers
    for p in top:
        src, dst = (p["peer"], "10.0.0.5") if direction == "in" else ("10.0.0.5", p["peer"])
        first, last = q.parse_time(p["first_seen"]), q.parse_time(p["last_seen"])
        assert start <= first <= last <= end
        r = be.flows(src, dst, first, last, 0, 1000)
        assert r["total"] == p["count"] == len(r["flows"])
        assert (r["flows"][0]["start"], r["flows"][-1]["start"]) == (p["first_seen"], p["last_seen"])
        assert all(p["first_seen"] <= f["start"] <= p["last_seen"] for f in r["flows"])
        assert all(f["soc_pcap"] == q.soc_pcap_url(be.cfg, f["id"], f["start"]) for f in r["flows"])
        assert len({f["id"] for f in r["flows"]}) == len(r["flows"])
        # Protocols by port, as case files without a payload have them.
        assert p["protocols"] == sorted({protocols.name("tcp", 0, port, 0) for port in p["ports"]})
        assert all(f["protocols"] == [protocols.name("tcp", 0, f["dport"], 0)] for f in r["flows"])


def test_make_backend():
    assert isinstance(backends.make_backend(Config(backend="demo")), DemoBackend)
    es = backends.make_backend(Config(backend="elastic", es_timeout=9))
    assert isinstance(es, ElasticBackend) and es.cfg.es_timeout == 9
    with pytest.raises(ValueError, match="unknown backend 'nope'"):
        backends.make_backend(Config(backend="nope"))


# ---- protocols in the data (D20) ----------------------------------------------------------

def test_elastic_counts_the_flows_of_each_protocol():
    be = ElasticBackend(Config())
    be.session = RecordingES({"aggregations": {"protocols": {"buckets": [
        {"key": "smb,ntlm", "doc_count": 5}, {"key": "smb", "doc_count": 2}, {"key": "krb_tcp", "doc_count": 1},
        {"key": "", "doc_count": 4, "transports": {"buckets": [{"key": "icmp", "doc_count": 3},
                                                               {"key": "tcp", "doc_count": 1}]}}]}}})
    start, end, counts = be.protocols(T0, T1)
    assert (start, end, counts) == (T0, T1, {"smb": 7, "ntlm": 5, "krb": 1, "icmp": 3, "unknown": 1})
    body = be.session.calls[0]["json"]
    assert body["size"] == 0 and body["aggs"]["protocols"]["terms"]["field"] == "network.protocol"
    filters = body["query"]["bool"]["filter"]
    assert {"range": {"@timestamp": {"gte": "2024-05-01T12:00:00.000Z", "lte": "2024-05-01T13:00:00.000Z",
                                     "format": "strict_date_optional_time"}}} in filters
    assert not any("term" in f for f in filters)                     # every host, not one
    assert body["query"]["bool"]["must_not"] == [{"match": {"connection.state": "REJ"}}]


def test_elastic_protocol_counts_default_to_the_last_max_window():
    be = ElasticBackend(Config(max_window="7d"))
    be.session = RecordingES({"aggregations": {}})
    start, end, counts = be.protocols(None, None)
    assert counts == {} and end - start == timedelta(days=7)
    assert abs((end - datetime.now(timezone.utc)).total_seconds()) < 60
    assert be.protocols(T0, None)[0] == T0                            # from then until now
    assert be.protocols(None, T1)[:2] == (T1 - timedelta(days=7), T1)


def test_elastic_protocol_counts_without_zeek_service_names():
    be = ElasticBackend(Config(f_service=""))
    be.session = RecordingES({"aggregations": {"protocols": {"buckets": [
        {"key": "icmp", "doc_count": 3}, {"key": "tcp", "doc_count": 4}, {"key": "udp", "doc_count": 1}]}}})
    assert be.protocols(T0, T1)[2] == {"icmp": 3, "unknown": 5}
    assert be.session.calls[0]["json"]["aggs"]["protocols"]["terms"]["field"] == "network.transport"


def test_how_long_a_long_connection_is_can_be_set(tmp_path):
    asked = "/api/flows?src=10.1.0.26&dst=10.0.0.5&from=2024-01-01T11:00:00Z&to=2024-01-01T12:00:00Z"
    for setting in (3600, 3):
        c = create_app(Config(backend="demo", work_dir=str(tmp_path), long_connection=f"{setting}s")).test_client()
        every, long = (c.get(asked + more).get_json()["flows"] for more in ("", "&filter=long"))
        assert long == [f for f in every if f["duration"] >= setting] and len(every) == 2 and len(long) == 2 * (setting == 3)


def test_demo_protocol_counts_follow_the_filter():
    be = DemoBackend(Config(backend="demo"))
    start, end, counts = be.protocols(T0, T1)
    assert (start, end) == (T0, T1) and set(counts) == {protocols.name("tcp", 0, p, 0) for p in DemoBackend.PORTS}
    assert all(n > 0 for n in counts.values()) and be.protocols(T0, T1)[2] == counts       # deterministic
    from threatbridge import filters
    from threatbridge.backends import Scope
    assert set(be.protocols(T0, T1, Scope(filters.parse("SMB OR dport 22")))[2]) == {"smb", "ssh"}
