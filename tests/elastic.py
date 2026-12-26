"""A stand-in for Elasticsearch: records in shards, and the searches ThreatBridge makes of them, answered as Elasticsearch
documents it. Each shard names its own first terms, and an answer that lacks something still comes with HTTP 200."""
import fnmatch
import ipaddress
from collections import Counter
from datetime import datetime

from threatbridge import filters as F


# ---- query clauses: what to_es() and the queries write, over one record ------------------------

def seconds(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def as_ipv6(text):
    net = ipaddress.ip_network(text)
    return net if net.version == 6 else ipaddress.ip_network(f"::ffff:{net.network_address}/{96 + net.prefixlen}")


def es_values(doc, field):
    v = doc.get(field)
    return [] if v is None else (v if isinstance(v, list) else [v])


def es_bool(body, doc):
    assert set(body) <= {"filter", "should", "must_not", "minimum_should_match"}, body
    ok = all(es_eval(c, doc) for c in body.get("filter", []))
    if "should" in body:
        need = body.get("minimum_should_match", 0 if "filter" in body else 1)
        ok = ok and sum(es_eval(c, doc) for c in body["should"]) >= need
    return ok and not any(es_eval(c, doc) for c in body.get("must_not", []))


def es_script(body, doc):
    """The packets/bytes sum script, as its painless source says."""
    script, = body.values()
    assert set(body) == {"script"} and set(script) == {"source", "lang", "params"}, body
    assert script["lang"] == "painless" and script["source"] == F._SUM_SCRIPT
    p = script["params"]
    found = [v for f in p["fields"] for v in es_values(doc, f)]
    if not found:
        return False
    t = float(sum(found))
    above = p["lo"] is None or (t > p["lo"] if p["lo_open"] else t >= p["lo"])
    return above and (p["hi"] is None or (t < p["hi"] if p["hi_open"] else t <= p["hi"]))


def es_term(field, test, values):
    want, nocase = (test["value"], test.get("case_insensitive")) if isinstance(test, dict) else (test, False)
    if field in ("source.ip", "destination.ip"):         # an ip field: an address or a network, all kept as IPv6 ones
        net = as_ipv6(want)
        return any(as_ipv6(v).subnet_of(net) for v in values)
    return any((str(v).lower() == str(want).lower()) if nocase else v == want for v in values)


def es_wildcard(field, test, values):
    fold = str.lower if test.get("case_insensitive") else str
    return any(fnmatch.fnmatchcase(fold(str(v)), fold(test["value"])) for v in values)


def es_range(field, test, values):
    if test.get("format") == "epoch_millis":
        values = [seconds(v) * 1000 for v in values]
    elif "format" in test:
        assert test["format"] == "strict_date_optional_time", test
        values, test = [seconds(v) for v in values], {k: v if k == "format" else seconds(v) for k, v in test.items()}
    return any(all({"gt": v > b, "gte": v >= b, "lt": v < b, "lte": v <= b}[k] for k, b in test.items() if k != "format")
               for v in values)


ES_CLAUSES = {"bool": es_bool, "match_all": lambda body, doc: True, "match_none": lambda body, doc: False, "script": es_script,
              "exists": lambda body, doc: bool(es_values(doc, body["field"]))}
ES_FIELD_CLAUSES = {"terms": lambda field, test, values: any(v in test for v in values),
                    "term": es_term, "match": lambda field, test, values: test in values, "wildcard": es_wildcard, "range": es_range}


def es_eval(q, doc):
    """Whether `doc` matches the clause `q`. Like Elasticsearch, it refuses a clause with a key
    it doesn't know."""
    (kind, body), = q.items()
    if kind in ES_CLAUSES:
        return ES_CLAUSES[kind](body, doc)
    assert kind in ES_FIELD_CLAUSES, f"unexpected clause {kind}"
    (field, test), = body.items()
    if kind in ("term", "wildcard") and isinstance(test, dict):
        assert set(test) <= {"value", "case_insensitive"}, test
    return ES_FIELD_CLAUSES[kind](field, test, es_values(doc, field))


# ---- aggregations ----------------------------------------------------------------------------------

METRICS = {"min": min, "max": max, "sum": sum}


def _numbers(field, docs):
    return [seconds(v) * 1000 if isinstance(v, str) else v for d in docs for v in es_values(d, field)]


def _named(field, docs, missing=None):
    """{term: its records}."""
    found = {}
    for d in docs:
        for v in es_values(d, field) or ([] if missing is None else [missing]):
            found.setdefault(v, []).append(d)
    return found


def _first(counts, n):
    return sorted(counts, key=lambda k: (-counts[k], k))[:n]


def es_terms(body, shards, aggs):
    """The first terms of each shard's own first `shard_size`, with the counts of the shards that named them."""
    assert set(body) <= {"field", "size", "shard_size", "order", "missing"} and body.get("order") in (None, {"_count": "desc"}), body
    size = body.get("size", 10)
    shard_size = max(size, body.get("shard_size", size if len(shards) == 1 else int(size * 1.5 + 10)))
    total, docs, short, every = Counter(), {}, 0, 0
    for shard in shards:
        named = _named(body["field"], shard, body.get("missing"))
        counts = {k: len(v) for k, v in named.items()}
        top = _first(counts, shard_size)
        every += sum(counts.values())
        if len(top) == shard_size:
            short += counts[top[-1]]
        for k in top:
            total[k] += counts[k]
            docs.setdefault(k, []).append(named[k])
    first = _first(total, size)
    return {"doc_count_error_upper_bound": short, "sum_other_doc_count": every - sum(total[k] for k in first),
            "buckets": [{"key": k, "doc_count": total[k], **es_aggs(aggs, docs[k])} for k in first]}


def es_composite(body, docs, aggs):
    [(name, source)] = body["sources"][0].items()
    named = _named(source["terms"]["field"], docs)
    after = body.get("after", {}).get(name)
    keys = [k for k in sorted(named) if after is None or k > after][:body["size"]]
    return {"buckets": [{"key": {name: k}, "doc_count": len(named[k]), **es_aggs(aggs, [named[k]])} for k in keys],
            **({"after_key": {name: keys[-1]}} if keys else {})}


def es_histogram(body, docs):
    width = int(body["fixed_interval"][:-1]) * 1000
    counts = Counter(int(t // width * width) for t in _numbers(body["field"], docs))
    return {"buckets": [{"key": k, "doc_count": n} for k, n in sorted(counts.items())]}


def es_aggs(aggs, shards):
    """The aggregations over `shards`, a list of records each."""
    out, docs = {}, [d for shard in shards for d in shard]
    for name, agg in (aggs or {}).items():
        agg = dict(agg)
        inner = agg.pop("aggs", None)
        [(kind, body)] = agg.items()
        if kind == "terms":
            out[name] = es_terms(body, shards, inner)
        elif kind == "composite":
            out[name] = es_composite(body, docs, inner)
        elif kind == "date_histogram":
            out[name] = es_histogram(body, docs)
        elif kind == "cardinality":
            out[name] = {"value": len(_named(body["field"], docs))}
        elif kind == "filter":
            kept = [[d for d in shard if es_eval(body, d)] for shard in shards]
            out[name] = {"doc_count": sum(map(len, kept)), **es_aggs(inner, kept)}
        elif kind == "filters":
            out[name] = {"buckets": {k: es_aggs({k: {"filter": f, "aggs": inner}}, shards)[k] for k, f in body["filters"].items()}}
        else:
            found = _numbers(body["field"], docs)
            out[name] = {"value": METRICS[kind](found) if found or kind == "sum" else None}
    return out


class Answer:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def json(self):
        return self.body


class Says:
    """A session that doesn't say which fields there are: the base of those that answer a test's own words."""
    def get(self, url, params, timeout):
        return Answer({})


# ---- the server --------------------------------------------------------------------------------------

class Elastic:
    """An index in shards, as a requests session reaches it. `down`: how many shards fail; `slow`: the time limit ends
    every search; `extra`: more parts of every answer; `fields`: {field: whether it can be sorted and grouped by}, by
    default those of the records ("in some": in some indices, others have it as text); `refuse`: {endpoint: status}."""

    def __init__(self, records=(), shards=1, down=0, slow=False, extra=None, fields=None, refuse=None, choose=None):
        self.shards = [[] for _ in range(shards)]
        for i, doc in enumerate(records):
            self.shards[choose(doc) if choose else i % shards].append({"_id": f"doc{i}", **doc})
        self.down, self.slow, self.extra, self.refuse = down, slow, extra or {}, refuse or {}
        self.fields = fields if fields is not None else {f: True for doc in records for f in doc}
        self.calls, self.sent = [], []         # the searches' bodies; every request

    def _answer(self, what, body):
        self.sent.append((what, body))
        if what in self.refuse:
            return Answer({"error": {"root_cause": [{"type": "security_exception", "reason": "not allowed"}]}}, self.refuse[what])
        return None

    def _found(self, query):
        up = self.shards[self.down:]
        kept = [[d for d in shard if es_eval(query, d)] for shard in up]
        failed = {"failed": self.down, "failures": [{"shard": 0, "reason": {"type": "circuit_breaking_exception"}}]} if self.down else {"failed": 0}
        return kept, {"timed_out": self.slow, "_shards": {"total": len(self.shards), "successful": len(up), "skipped": 0, **failed}, **self.extra}

    def get(self, url, params, timeout):
        assert url.endswith("/_field_caps") and params["ignore_unavailable"] == "true"
        refused = self._answer("_field_caps", params)
        return refused or Answer({"indices": ["logs-zeek-so"] if self.shards else [], "fields": {
            f: {"keyword": {"type": "keyword", "searchable": True, "aggregatable": bool(self.fields[f])},
                **({"text": {"type": "text", "searchable": True, "aggregatable": False}} if self.fields[f] == "in some" else {})}
            for f in params["fields"].split(",") if f in self.fields}})

    def post(self, url, json, timeout, params):
        what = url.rsplit("/", 1)[1]
        refused = self._answer(what, json)
        if refused:
            return refused
        kept, told = self._found(json["query"])
        if what == "_count":
            return Answer({"count": sum(map(len, kept)), "_shards": told["_shards"]})
        self.calls.append(json)
        if "aggs" in json:
            return Answer({**told, "aggregations": es_aggs(json["aggs"], kept)} if self.shards else told)
        return Answer({**told, "hits": self._hits(json, [d for shard in kept for d in shard])})

    def _hits(self, body, docs):
        """Records with the same sort values come in any order, another one each time."""
        docs = docs[::-1] if len(self.calls) % 2 else docs
        for clause in reversed(body["sort"]):
            [(field, how)] = clause.items()
            assert self.fields.get(field, True) is True, f"{field} can't be sorted by"
            docs = sorted(docs, key=lambda d: (field not in d, d.get(field, 0)))
        names = [f["field"] if isinstance(f, dict) else f for f in body["fields"]]
        page = docs[body["from"]:body["from"] + body["size"]]
        return {"total": {"value": len(docs)}, "hits": [{"_id": d["_id"], "fields": {f: es_values(d, f) for f in names if f in d}} for d in page]}
