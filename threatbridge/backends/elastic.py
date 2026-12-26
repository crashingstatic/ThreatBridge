"""Security Onion: the connections in its Elasticsearch, as Zeek logged them."""
import logging
import threading
import time
from collections import Counter
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

import requests

from .. import filters, protocols
from ..communityid import community_id
from ..config import env_name
from ..query import (ACTIVITY_PAIRS, DNS_ADDRESSES, LAST, PORTS_JUDGED, PORTS_SHOWN, TOP_CANDIDATES, Clause,
                     ValidationError, by_volume, bytes_each_way, es_activity_body, es_details_body, es_dns_body,
                     es_flows_body, es_nothing_body, es_protocols_body, es_scan_body, es_top_body, fmt_time,
                     parse_time, parse_window, soc_pcap_url, time_range)
from ..work import lacks
from .common import BackendError, NotAll, host_rows, tag_of, with_ordinary
from .spans import epoch_of, utc

log = logging.getLogger(__name__)
SCAN_PAGE = 1000

# Elasticsearch's default index.max_result_window: from + size may not go past it.
ES_MAX_BUCKETS = 60_000   # in one answer (Elasticsearch's search.max_buckets is 65,536)
ES_MAX_RESULTS = 10000


def es_scope(cfg, scope):
    """What a record must match in `scope` (query.Clause): the filter, or being a marked flow."""
    if scope is None:
        return None
    tests = [filters.to_es(scope.filter.core, cfg)]
    for m in scope.marked:
        ms = int(round(epoch_of(m["start"]) * 1000))
        tests.append({"bool": {"filter": [
            {"term": {cfg.f_src: m["src"]}}, {"term": {cfg.f_dst: m["dst"]}},
            {"term": {cfg.f_sport: m["sport"]}}, {"term": {cfg.f_dport: m["dport"]}},
            {"term": {cfg.f_proto: m["proto"]}},
            {"range": {cfg.f_ts: {"gte": ms, "lt": ms + 1, "format": "epoch_millis"}}}]}})
    query = tests[0] if len(tests) == 1 else {"bool": {"should": tests, "minimum_should_match": 1}}
    return Clause(query, "refused" in filters.shows(scope.filter.core))


def marked_flow_rows(backend, edges, flows, limit):
    """Export rows for the marked flows on drawn connections (`edges`: (src, dst, lo, hi)),
    with their details when the backend can find them."""
    drawn = {(src, dst) for src, dst, _, _ in edges}
    rows = []
    for m in flows:
        if (m["src"], m["dst"]) not in drawn or len(rows) >= limit:
            continue
        t = utc(epoch_of(m["start"]))
        row = {"start": m["start"], "end": None, "src": m["src"], "sport": m["sport"], "dst": m["dst"],
               "dport": m["dport"], "proto": m["proto"], "protocols": [], "packets": None, "bytes": None, "bytes_sent": None, "bytes_received": None,
               "community_id": community_id(m["src"], m["dst"], m["proto"], m["sport"], m["dport"]),
               "accounts": [], "status": "marked"}
        found = backend.flows(m["src"], m["dst"], t, t + timedelta(milliseconds=1), 0, 50)["flows"]
        for f in found:
            if (f["start"], f["sport"], f["dport"], str(f["proto"])) == (m["start"], m["sport"], m["dport"], m["proto"]):
                start, lasted = parse_time(f["start"]), f.get("duration")
                if lasted is not None:
                    row["end"] = fmt_time(start + timedelta(seconds=lasted) if lasted < (LAST - start).total_seconds() else LAST)
                row.update(protocols=f["protocols"], packets=f["packets"], bytes=f["bytes"],
                           bytes_sent=f["bytes_sent"], bytes_received=f["bytes_received"],
                           accounts=sorted({a["account"] for a in f.get("accounts", [])}))
                break
        rows.append(row)
    return rows


SETTINGS_CHECKED = 600      # seconds between two looks at whether the index has what the settings name

# A peer's place in each order, by its address, connections and bytes.
RANKED = {"top": lambda peer, count, _: (-count, peer), "bottom": lambda peer, count, _: (count, peer), "bytes": by_volume}


class _Settings(NamedTuple):
    """The settings, less the optional fields the index doesn't have, and what it lacks of the others, as text."""
    cfg: object
    faults: tuple = ()
    dns_faults: tuple = ()


def _es_reason(answer):
    """Why Elasticsearch refused a request, from its answer, if it says: " (type: reason)"."""
    error = answer.get("error") if isinstance(answer, dict) else None
    cause = ((error.get("root_cause") or [error])[0] or error) if isinstance(error, dict) else {}
    said = ": ".join(str(cause[k])[:200] for k in ("type", "reason") if cause.get(k))
    return f" ({said})" if said else ""


class ElasticBackend:
    def __init__(self, cfg):
        self.cfg = cfg
        self.session = requests.Session()
        if cfg.es_user:
            self.session.auth = (cfg.es_user, cfg.es_pass or "")
        self.session.verify = cfg.es_ca if cfg.es_ca else cfg.es_verify
        self.session.headers["Content-Type"] = "application/json"
        self._checking, self._checked = threading.Lock(), None          # when the settings were checked, what was found

    def evidence_tag(self):
        return tag_of([self.cfg.es_url.rstrip("/"), self.cfg.es_index])

    def _search(self, body):
        return self._post(body).get("aggregations", {})

    def _post(self, body):
        """The answer to a search. What it lacks is told with the answer to the request (D58)."""
        answer = self._ask("post", "_search", json=body)
        for what in (*self._shortfalls(answer), *self._settings().faults):
            lacks(what)
        return answer

    def _ask(self, method, what, params=None, **kw):
        url = f"{self.cfg.es_url.rstrip('/')}/{self.cfg.es_index}/{what}"
        try:
            resp = getattr(self.session, method)(url, timeout=self.cfg.es_timeout,
                                                 params={**(params or {}), "ignore_unavailable": "true"}, **kw)
        except requests.RequestException as e:
            raise BackendError(f"Elasticsearch request failed: {e.__class__.__name__}")
        try:
            answer = resp.json()
        except ValueError:   # e.g. a proxy's login page
            answer = None
        if resp.status_code != 200:
            raise BackendError(f"Elasticsearch returned HTTP {resp.status_code}{_es_reason(answer)}")
        if answer is None:
            raise BackendError("Elasticsearch's answer is not JSON")
        if not isinstance(answer, dict):
            raise BackendError("Elasticsearch's answer is not a JSON object")
        return answer

    def _shortfalls(self, answer):
        """What an answer lacks: it comes with HTTP 200, too, when only part of the records was searched."""
        shards, clusters = answer.get("_shards") or {}, answer.get("_clusters") or {}
        found = []
        if shards.get("total") == 0:
            found.append(f"no index in Elasticsearch matches {self.cfg.es_index} (TB_ES_INDEX)")
        if shards.get("failed"):
            why = sorted({(f.get("reason") or {}).get("type") or "no reason given" for f in shards.get("failures") or ()})
            found.append(f"Elasticsearch could not search {shards['failed']} of {shards.get('total')} shards"
                         + (f" ({', '.join(why)})" if why else ""))
        if answer.get("timed_out"):
            found.append("Elasticsearch stopped at its time limit before it had searched everything")
        away = sum(clusters.get(k) or 0 for k in ("skipped", "partial", "failed"))
        if away:
            found.append(f"{away} of {clusters.get('total')} Elasticsearch clusters were not searched, or only in part")
        return found

    def _settings(self):
        """Settings that name what the index doesn't have, asked for every SETTINGS_CHECKED seconds."""
        known = self._checked
        fresh = known and time.monotonic() - known[0] < SETTINGS_CHECKED
        if not fresh and self._checking.acquire(blocking=not known):      # one request asks; the others go by what was known
            try:
                if self._checked is known:
                    self._checked = time.monotonic(), self._check_settings()
            finally:
                self._checking.release()
        return self._checked[1]

    def _check_settings(self):
        """What the settings name that the index has none of: a wrong name gives short or empty answers, and no error."""
        cfg = self.cfg
        names = ["f_ts", "f_src", "f_dst", "f_sport", "f_dport", "f_proto", "f_service", "f_duration", "f_packets", "f_bytes", "f_conn_state"]
        dns = ["f_dns_query", "f_dns_ip"]
        if cfg.datasets:
            names.append("f_dataset")
        if cfg.dns_datasets:
            dns.append("f_dataset")
        extra = ["f_sensor", "f_uid"]               # nice to have; a field that can't be sorted or grouped by would fail every search
        used = {name: [f for f in ([value] if isinstance(value, str) else value) if f]
                for name in (*names, *dns, *extra) for value in [getattr(cfg, name)]}
        try:
            answer = self._ask("get", "_field_caps", {"fields": ",".join(sorted({f for fields in used.values() for f in fields}))})
            fields = answer.get("fields")
            if not isinstance(fields, dict) or answer.get("indices") == []:       # no index: every search says so
                return _Settings(replace(cfg, f_sensor="", f_uid=""))

            def faults(names, datasets, setting):
                missing = [f"{f} ({env_name(name)})" for name in names for f in used[name] if f not in fields]
                return (*([f"no index in Elasticsearch has the field{'s' * (len(missing) != 1)} {', '.join(missing)}"] if missing else []),
                        *(self._none_of(datasets, setting) if cfg.f_dataset in fields else []))
            unusable = {name: "" for name in extra if not fields.get(getattr(cfg, name)) or
                        not all(kind.get("aggregatable") for kind in fields[getattr(cfg, name)].values())}
            found = _Settings(replace(cfg, **unusable), faults(names, cfg.datasets, "TB_DATASETS"),
                              faults(dns, cfg.dns_datasets, "TB_DNS_DATASETS"))
        except BackendError as e:
            log.warning("what the index has could not be checked: %s", e)
            return _Settings(replace(cfg, f_sensor="", f_uid=""))
        for fault in {*found.faults, *found.dns_faults}:
            log.warning("%s", fault)
        return found

    def _none_of(self, datasets, setting):
        """What to say if no record is of these datasets."""
        if not datasets:
            return ()
        query = {"query": {"terms": {self.cfg.f_dataset: datasets}}}
        found = self._ask("post", "_count", {"terminate_after": 1}, json=query)
        if self._shortfalls(found) or found.get("count") != 0:
            return ()
        return (f"no record in Elasticsearch has {self.cfg.f_dataset} {' or '.join(datasets)} ({setting})",)

    def neighbors(self, ip, direction, start, end, limit, order, exclude, scope=None):
        what, clause = (self._settings().cfg, ip, direction, start, end), es_scope(self.cfg, scope)
        if order == "top":
            chosen, rest = self._most(what, limit, exclude, clause)
            if rest["truncated"] and (rest["distinct_peers"] or 0) <= self.cfg.rare_scan_cap:
                every = self._every(what, limit, order, exclude, clause)
                if not every[1]["truncated"]:
                    chosen, rest = every
        else:
            chosen, rest = self._every(what, limit, order, exclude, clause)
        peers, used = [], {}
        if chosen:
            judged = (direction, order) == ("in", "top")
            aggs = self._search(es_details_body(*what, chosen, exclude, clause, PORTS_JUDGED if judged else PORTS_SHOWN))
            for b in aggs.get("peers", {}).get("buckets", []):
                peers.append(self._bucket(b))
                used[b["key"]] = [*self._ports(b), *peers[-1]["protocols"]]
            peers.sort(key=lambda p: RANKED[order](p["peer"], p["count"], p["bytes"]))
        return {"peers": with_ordinary(peers, used, direction, order), **rest}

    def _most(self, what, limit, exclude, clause):
        """The N peers with the most records. Each shard names its first TOP_CANDIDATES (N, if that is more), and those
        named are counted again if that count may be short. "truncated": a peer that wasn't named may have more than the
        last of the N."""
        many = max(TOP_CANDIDATES, limit)
        aggs = self._search(es_top_body(*what, many, exclude, clause))
        named, about = aggs.get("peers", {}), aggs.get("distinct", {}).get("value")
        buckets, short = named.get("buckets", []), named.get("doc_count_error_upper_bound") or 0
        every = len(buckets) < many and not short
        most_left_out = 0 if every or not buckets else short + buckets[-1]["doc_count"]
        if short and buckets:
            again = self._search(es_top_body(*what, many, exclude, clause, [b["key"] for b in buckets]))
            buckets = again.get("peers", {}).get("buckets", [])
        ranked = sorted((-b["doc_count"], b["key"]) for b in buckets)[:limit]
        return [peer for _, peer in ranked], {
            "distinct_peers": len(buckets) if every else about,
            "truncated": bool(short and ranked) and -ranked[-1][0] < most_left_out}

    def _every(self, what, limit, order, exclude, clause):
        """The first N peers in any order, exactly: count every distinct peer (up to the cap), a page of a composite
        aggregation at a time, and sort them."""
        cap, volumes = self.cfg.rare_scan_cap, order == "bytes"
        counts, after, truncated = [], None, False
        while True:
            scan = self._search(es_scan_body(*what, exclude, min(SCAN_PAGE, cap - len(counts)), after, clause, volumes)).get("scan", {})
            buckets = scan.get("buckets", [])
            counts.extend((b["key"]["peer"], b["doc_count"], self._agg_bytes(b)) for b in buckets)
            after = scan.get("after_key")
            if not buckets or not after:
                break
            if len(counts) >= cap:
                truncated = True
                break
        counts.sort(key=lambda c: RANKED[order](*c))
        return [peer for peer, *_ in counts[:limit]], {
            "distinct_peers": len(counts), "truncated": truncated,
            **({"unknown_bytes": sum(c[2] is None for c in counts)} if volumes else {})}

    def nothing(self, ip, direction, start, end, exclude, scope=None):
        """Why neighbors() found nobody (D48), as CaseBackend.nothing says it; None if it can't be asked."""
        try:
            found = self._search(es_nothing_body(self.cfg, ip, direction, start, end, exclude, es_scope(self.cfg, scope)))
        except BackendError as e:
            log.warning("why nobody was found for %s: %s", ip, e)
            return None

        def span(name):
            first, last = (self._agg_time(found.get(name, {}).get(end, {})) for end in ("first", "last"))
            return {"first": first, "last": last} if first else None
        return {"seen": span("seen"), "this_way": span("this_way"),
                **{name: found.get(name, {}).get("peers", {}).get("value") or 0 for name in ("hidden", "stopped", "other_way")}}

    @staticmethod
    def _agg_time(agg):
        if agg.get("value_as_string"):
            return agg["value_as_string"]
        if agg.get("value") is not None:
            return fmt_time(datetime.fromtimestamp(agg["value"] / 1000.0, timezone.utc))
        return None

    def _agg_bytes(self, b):
        """The sum of the byte fields; None when no record has any (a sum of nothing is 0)."""
        return int(sum(b.get(f"bytes{i}", {}).get("value") or 0 for i in range(len(self.cfg.f_bytes)))) or None

    @staticmethod
    def _ports(b):
        return [p["key"] for p in b.get("ports", {}).get("buckets", [])]

    def _bucket(self, b):
        return {
            "peer": b["key"],
            "count": b["doc_count"],
            "first_seen": self._agg_time(b.get("first_seen", {})),
            "last_seen": self._agg_time(b.get("last_seen", {})),
            "bytes": self._agg_bytes(b),
            "ports": self._ports(b)[:PORTS_SHOWN],
            "protocols": (_es_protocols(b["protocols"]["buckets"]) if "protocols" in b
                          else [protocols.UNKNOWN]),           # TB_FIELD_SERVICE= (empty)
            "sensors": sorted(s["key"] for s in b.get("sensors", {}).get("buckets", [])),
        }

    def flows(self, src, dst, start, end, offset, limit, scope=None, within=None):
        if offset + limit > ES_MAX_RESULTS:
            raise ValidationError(f"Security Onion lists only the first {ES_MAX_RESULTS} flows of "
                                  "a connection; narrow the time range to see later ones")
        body = es_flows_body(self._settings().cfg, src, dst, start, end, offset, limit, es_scope(self.cfg, scope))
        hits = self._post(body).get("hits", {})
        flows = [self._flow(h) for h in hits.get("hits", [])]
        return {"total": hits.get("total", {}).get("value", 0), "flows": [f for f in flows if f]}

    def edge(self, src, dst, start, end, scope=None):
        aggs = self._search(es_details_body(self._settings().cfg, src, "out", start, end, [dst], [],
                                            es_scope(self.cfg, scope)))
        buckets = aggs.get("peers", {}).get("buckets", [])
        if not buckets:
            return {"source": src, "target": dst, "count": 0, "first_seen": None, "last_seen": None,
                    "bytes": None, "ports": [], "protocols": [], "sensors": []}
        b = self._bucket(buckets[0])
        return {"source": src, "target": dst, **{k: v for k, v in b.items() if k != "peer"}}

    def activity(self, edges, origin, width, count, scope=None):
        """For each connection (src, dst, first, last, _): {i: how many of its flows in [first, last] started in the
        i-th `width` seconds from `origin`}. There are `count` of them."""
        edges = [e[:4] for e in edges]
        found = {(src, dst): {} for src, dst, _, _ in edges}
        size = max(1, min(ACTIVITY_PAIRS, ES_MAX_BUCKETS // count))
        for k in range(0, len(edges), size):
            aggs = self._search(es_activity_body(self.cfg, edges[k:k + size], width, es_scope(self.cfg, scope)))
            for src in aggs.get("src", {}).get("buckets", []):
                for dst in src.get("dst", {}).get("buckets", []):
                    into = found.get((src["key"], dst["key"]), {})
                    for b in dst.get("times", {}).get("buckets", []):
                        i = min(max(0, int((b["key"] / 1000 - origin) // width)), count - 1)
                        into[i] = into.get(i, 0) + b["doc_count"]
        return [found[src, dst] for src, dst, _, _ in edges]

    def export(self, edges, hosts, flows, limit, **_):
        """Marked hosts, and the marked flows on drawn connections (no suspect flows: D16
        needs the case backend)."""
        return {"hosts": host_rows(hosts, flows), "flows": marked_flow_rows(self, edges, flows, limit),
                "truncated": False}

    def _flow(self, hit):
        """One hit as a flow, or None if it has no time: better left out than shown at a
        made-up one."""
        fields = hit.get("fields", {})

        def one(name):
            values = fields.get(name)
            return values[0] if values else None

        def number(name):  # None when missing or not numeric (e.g. mapped as a string)
            try:
                return float(one(name))
            except (TypeError, ValueError):
                return None

        def count(name):
            value = number(name)
            return None if value is None else int(value)

        def total(names):
            values = [v for v in map(number, names) if v is not None]
            return int(sum(values)) if values else None
        cfg = self.cfg
        if one(cfg.f_ts) is not None:
            start = parse_time(one(cfg.f_ts))
        elif hit.get("sort"):     # the sort key is @timestamp, in epoch milliseconds
            start = datetime.fromtimestamp(hit["sort"][0] / 1000.0, timezone.utc)
        else:
            return None
        proto = one(cfg.f_proto)
        named = protocols.split(one(cfg.f_service) or "") if cfg.f_service else []
        flow = {"start": fmt_time(start), "duration": number(cfg.f_duration),
                "sport": one(cfg.f_sport), "dport": one(cfg.f_dport), "proto": proto,
                "packets": total(cfg.f_packets), "bytes": total(cfg.f_bytes),
                "bytes_sent": count(bytes_each_way(cfg)[0]), "bytes_received": count(bytes_each_way(cfg)[1]),
                "protocols": named or ["icmp" if proto == "icmp" else protocols.UNKNOWN],
                "state": "refused" if cfg.f_conn_state and one(cfg.f_conn_state) == "REJ" else None}
        if cfg.f_community_id and one(cfg.f_community_id):
            flow["community_id"] = str(one(cfg.f_community_id))      # as Zeek recorded it
        if cfg.f_sensor and one(cfg.f_sensor):
            flow["sensor"] = str(one(cfg.f_sensor))
        if hit.get("_id"):
            flow.update(id=hit["_id"], soc_pcap=soc_pcap_url(cfg, hit["_id"], flow["start"]))
        return flow

    def protocols(self, start, end, scope=None):
        """(start, end, {protocol: records naming it}) in the time range; without one, the last
        TB_MAX_WINDOW (D20). A record naming several protocols counts for each."""
        end = end or datetime.now(timezone.utc)
        start = start or time_range(end, "in", parse_window(self.cfg.max_window))[0]
        buckets = self._search(es_protocols_body(self.cfg, start, end, es_scope(self.cfg, scope)))
        buckets = buckets.get("protocols", {}).get("buckets", [])
        if not self.cfg.f_service:          # TB_FIELD_SERVICE= : only the transport is known
            buckets = [{"key": "", "transports": {"buckets": buckets}}]
        return start, end, _es_protocol_counts(buckets)

    def dns_answers(self, entries):
        """{entry: {address: [first, last seen]}}; NotAll if the records could be searched only in part."""
        answer = self._ask("post", "_search", json=es_dns_body(self.cfg, entries))
        buckets = answer.get("aggregations", {}).get("entries", {}).get("buckets", {})
        out = {}
        for entry in entries:
            out[entry] = {b["key"]: [_seconds(b.get("first")), _seconds(b.get("last"))]
                          for b in buckets.get(entry, {}).get("ips", {}).get("buckets", [])}
        lacking = [*self._shortfalls(answer), *self._settings().dns_faults,
                   *(f"{entry} has more than {DNS_ADDRESSES} addresses in the DNS records" for entry in entries
                     if buckets.get(entry, {}).get("ips", {}).get("sum_other_doc_count"))]
        if lacking:
            raise NotAll("; ".join(lacking), out)
        return out


def _es_protocol_counts(buckets):
    """{protocol: records} from terms buckets on Zeek's service field ("smb,ntlm" counts for
    both). Records without one (the "" bucket) are ICMP or unknown, by their transport."""
    counts = Counter()
    for b in buckets:
        if b["key"]:
            for name in protocols.split(b["key"]):
                counts[name] += b.get("doc_count", 0)
        else:
            for t in b.get("transports", {}).get("buckets", []):
                counts["icmp" if t["key"] == "icmp" else protocols.UNKNOWN] += t.get("doc_count", 0)
    return counts


def _es_protocols(buckets):
    """A peer's protocols, from its terms buckets (see _es_protocol_counts)."""
    return sorted(_es_protocol_counts(buckets))


def _seconds(agg):
    """An Elasticsearch min/max of a date field (epoch milliseconds) in epoch seconds."""
    value = (agg or {}).get("value")
    return value / 1000.0 if value is not None else None
