"""Data backends.

neighbors() returns {"peers": [...], "distinct_peers": int|None, "truncated": bool}
where each peer is {"peer", "count", "first_seen", "last_seen", "ports", "protocols"}.
Protocols are named as Zeek names services (see protocols.py), plus "icmp" and "unknown".

flows() returns {"total": int, "flows": [...]}: one page of a connection's flows, oldest
first, each {"start", "duration", "sport", "dport", "proto", "packets", "bytes", "protocols"}
(duration in seconds; any but start and protocols may be None). Flows from Security Onion also have "id" (the connection
log's Elasticsearch ID) and "soc_pcap" (SOC's link to the flow's packets).

edge() returns one connection's {"source", "target", "count", "first_seen", "last_seen",
"ports", "protocols"} (count 0 and no times when it has no flows).

dns_answers([entry, ...]) (Security Onion) returns {entry: {ip: [first seen, last seen]}}:
what each domain entry resolved to in the sensors' DNS records.

Every query takes `scope`: None for every flow, or a Scope when the analyst applied filters.

Times are ISO-8601 UTC strings.
"""
import fcntl
import functools
import hashlib
import ipaddress
import inspect
import json
import logging
import math
import os
import random
import sqlite3
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

import requests

from .communityid import community_id
from .config import env_name
from . import analysis, filters, hashing, kept, protocols, sources
from .compromised import flow_key, marked_hosts, reached
from .graph import build_graph, count_open, first_open, last_open
from .model import STATES, Stopped
from .progress import Progress, _duration, counted
from .names import HostNames
from .query import (ACTIVITY_PAIRS, DNS_ADDRESSES, LAST, PORTS_JUDGED, PORTS_SHOWN, TOP_CANDIDATES, Clause, ValidationError, by_volume, bytes_each_way, es_activity_body, es_details_body, es_dns_body, es_flows_body, es_protocols_body,
                    es_nothing_body, es_scan_body, es_top_body, fmt_time, ordinary, parse_time, parse_window, soc_pcap_url, time_range)
from .sources import clocks, dhcp, logons, netflow
from .sources.unread import named
from .sources.values import shown
from .store import FlowStore, NotAStore
from .work import LONG, Answers, lacks

log = logging.getLogger(__name__)
SCAN_PAGE = 1000
# Elasticsearch's default index.max_result_window: from + size may not go past it.
ES_MAX_BUCKETS = 60_000   # in one answer (Elasticsearch's search.max_buckets is 65,536)
ES_MAX_RESULTS = 10000
# Times reach the browser rounded down to the millisecond (fmt_time) and come back that way,
# so case queries allow this much either side. The searches allow for the sources' clocks, too
# (CaseBackend.slack).
TIME_SLACK = 0.001

# A task projected to take longer than LONG_TASK seconds asks first, saying how long (owner,
# 2026-11-25; D37). Building a case is projected from its first CHECK_AFTER seconds of reading:
# the whole build takes up to BUILD_FACTOR times its reading (measured: 1.7 for a capture, 1.3
# for a Zeek conn log).
LONG_TASK = LONG
CHECK_AFTER = 10.0
BUILD_FACTOR = 1.7


MAX_CLOCKS = 200      # sources the API lists with what is known of their clocks
MAX_UNREAD = 200      # files, and reasons, the API lists of what wasn't read


class BackendError(RuntimeError):
    pass


class NotAll(BackendError):
    """Only part could be searched. `found`: what that part has."""
    def __init__(self, message, found):
        super().__init__(message)
        self.found = found


class Scope:
    """What a query may use when the analyst applied filters (D17): the flows that pass
    `filter` (a filters.Filter), plus the marked flows (compromised.parse_flow), which always
    do."""

    def __init__(self, filter, marked=(), flags=None):
        self.filter = filter
        self.marked = list(marked)
        self.flags = flags          # filters.flag_limits(), for "long" and "beacon"

    def passes(self, flow, src, dst):
        """Whether a flow (as matches() reads it, start in epoch seconds) between src and dst
        passes: it matches the filter, or it is marked."""
        if filters.matches(self.filter.core, flow, self.flags):
            return True
        key = (src, dst, fmt_time(_utc(flow["start"])), flow.get("sport"), flow.get("dport"),
               str(flow.get("proto")))
        return any(flow_key(m) == key for m in self.marked)


def _start(iso):
    """A marked flow's start, epoch seconds."""
    return parse_time(iso).timestamp()


def es_scope(cfg, scope):
    """What a record must match in `scope` (query.Clause): the filter, or being a marked flow."""
    if scope is None:
        return None
    tests = [filters.to_es(scope.filter.core, cfg)]
    for m in scope.marked:
        ms = int(round(_start(m["start"]) * 1000))
        tests.append({"bool": {"filter": [
            {"term": {cfg.f_src: m["src"]}}, {"term": {cfg.f_dst: m["dst"]}},
            {"term": {cfg.f_sport: m["sport"]}}, {"term": {cfg.f_dport: m["dport"]}},
            {"term": {cfg.f_proto: m["proto"]}},
            {"range": {cfg.f_ts: {"gte": ms, "lt": ms + 1, "format": "epoch_millis"}}}]}})
    query = tests[0] if len(tests) == 1 else {"bool": {"should": tests, "minimum_should_match": 1}}
    return Clause(query, "refused" in filters.shows(scope.filter.core))


def host_rows(hosts, flows):
    """The marked hosts for an export: ip, in by, active from, note, how marked, mark count."""
    return [{"ip": h["ip"], "time": h["time"], "since": h["since"], "note": h["note"], "count": h["count"],
             "marked": "both" if h["direct"] and h["count"] > 1 else "direct" if h["direct"] else "flows"}
            for h in marked_hosts(hosts, flows)]


def _flow_row(f, status):
    """A case flow (model.Flow) as an export row."""
    return {"start": fmt_time(_utc(f.start)), "end": fmt_time(_utc(f.end)), "src": f.src,
            "sport": f.sport, "dst": f.dst, "dport": f.dport, "proto": f.proto,
            "protocols": f.protocols, "packets": f.packets, "bytes": f.bytes, "bytes_sent": f.bytes_sent,
            "bytes_received": f.bytes_received,
            "community_id": community_id(f.src, f.dst, f.proto, f.sport, f.dport), "accounts": [], "status": status}


def marked_flow_rows(backend, edges, flows, limit):
    """Export rows for the marked flows on drawn connections (`edges`: (src, dst, lo, hi)),
    with their details when the backend can find them."""
    drawn = {(src, dst) for src, dst, _, _ in edges}
    rows = []
    for m in flows:
        if (m["src"], m["dst"]) not in drawn or len(rows) >= limit:
            continue
        t = _utc(_start(m["start"]))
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


def _tag(what):
    """A short tag of `what`, for a map to keep of the evidence it was made from (D50)."""
    return hashlib.sha256(json.dumps(what).encode()).hexdigest()[:16]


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
        return _tag([self.cfg.es_url.rstrip("/"), self.cfg.es_index])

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
        return {"peers": _judged(peers, used, direction, order), **rest}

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


class DemoBackend:
    """Deterministic fake data so the UI can be exercised without Security Onion."""

    PORTS = [22, 53, 80, 443, 445, 3389, 5985, 8080]

    def __init__(self, cfg):
        self.cfg = cfg

    def evidence_tag(self):
        return _tag("demo")

    @staticmethod
    def _rng(key):
        return random.Random(int(hashlib.sha256(key.encode()).hexdigest()[:12], 16))

    def _pair(self, src, dst):
        """A random generator for the host pair, and how many flows the pair has."""
        rng = self._rng(f"{src}>{dst}")
        return rng, rng.choice([1, 2, 3, rng.randint(4, 500)])

    def neighbors(self, ip, direction, start, end, limit, order, exclude, scope=None):
        """Made-up peers, 3 to 12 for each host and direction, the same every time."""
        rng = self._rng(f"{ip}|{direction}")
        span = (end - start).total_seconds()
        seen = {}
        for _ in range(rng.randint(3, 12)):
            peer = f"10.{rng.randint(0, 3)}.{rng.randint(0, 9)}.{rng.randint(2, 30)}"
            if peer != ip and peer not in seen:
                seen[peer] = self._made_up(rng, ip, peer, direction, start, span)
        excluded = Networks(exclude)
        peers = [p for p in seen.values() if p["peer"] not in excluded]
        if scope is not None:     # count only the flows that pass, as the other backends do
            peers = [p for p in (self._scoped(ip, p, direction, scope) for p in peers) if p]
        if order == "bytes":
            peers.sort(key=lambda p: by_volume(p["peer"], p["count"], p["bytes"]))
        else:
            peers.sort(key=lambda p: (-p["count"] if order == "top" else p["count"], p["peer"]))
        used = {p["peer"]: [*p["ports"], *p["protocols"]] for p in peers[:limit]}
        return {"peers": _judged(peers[:limit], used, direction, order), "distinct_peers": len(peers), "truncated": False,
                **({"unknown_bytes": 0} if order == "bytes" else {})}

    def nothing(self, ip, direction, start, end, exclude, scope=None):
        """Why neighbors() found nobody (D48): every made-up address has peers, so the filters or the
        exclude list hide them."""
        def peers(way, exclude, scope):
            return self.neighbors(ip, way, start, end, 0, "top", exclude, scope)["distinct_peers"]
        return {"seen": {"first": fmt_time(start), "last": fmt_time(end)}, "this_way": None, "stopped": 0,
                "hidden": peers(direction, [], None), "other_way": peers("out" if direction == "in" else "in", exclude, scope)}

    def _made_up(self, rng, ip, peer, direction, start, span):
        """A peer as neighbors() reports it, with as many flows as _pair says."""
        _, count = self._pair(*((peer, ip) if direction == "in" else (ip, peer)))
        a = start + timedelta(seconds=rng.uniform(0, span))
        b = a if count == 1 else start + timedelta(seconds=rng.uniform(0, span))
        ports = sorted(rng.sample(self.PORTS, rng.randint(1, 3)))
        rows = self._rows(*((peer, ip) if direction == "in" else (ip, peer)), min(a, b), max(a, b))
        return {"peer": peer, "count": count, "bytes": sum(r["bytes"] for r in rows), "first_seen": fmt_time(min(a, b)), "last_seen": fmt_time(max(a, b)),
                "ports": ports, "protocols": sorted({protocols.name("tcp", 0, p, 0) for p in ports})}

    def _scoped(self, ip, peer, direction, scope):
        """A peer as neighbors() reports it, counting only the flows that pass `scope`."""
        src, dst = (peer["peer"], ip) if direction == "in" else (ip, peer["peer"])
        rows = self._passing(src, dst, parse_time(peer["first_seen"]), parse_time(peer["last_seen"]), scope)
        return dict(peer, **_summary(rows)) if rows else None

    def _passing(self, src, dst, start, end, scope):
        rows = self._rows(src, dst, start, end)
        if scope is None:
            return rows
        return [r for r in rows if scope.passes(dict(r, src=src, dst=dst, start=_start(r["start"])), src, dst)]

    def flows(self, src, dst, start, end, offset, limit, scope=None, within=None):
        rows = self._passing(src, dst, start, end, scope)
        return {"total": len(rows), "flows": rows[offset:offset + limit]}

    def edge(self, src, dst, start, end, scope=None):
        return {"source": src, "target": dst, **_summary(self._passing(src, dst, start, end, scope))}

    def activity(self, edges, origin, width, count, scope=None):
        out = []
        for src, dst, first, last, _ in edges:
            found = Counter()
            for row in self._passing(src, dst, _utc(first), _utc(last), scope):
                t = _start(row["start"])
                a, b = (min(max(0, int((x - origin) // width)), count - 1) for x in (t, min(t + row["duration"], last)))
                found.update(range(a, b + 1))
            out.append(found)
        return out

    export = ElasticBackend.export      # the same: marks only, no suspect flows

    def protocols(self, start, end, scope=None):
        """(start, end, {protocol: flows}): a made-up count for each port's protocol, of those
        that pass the filters."""
        rng = self._rng(f"protocols|{start}|{end}")
        counts = {}
        for port in self.PORTS:
            name = protocols.name("tcp", 0, port, 0)
            flow = {"protocols": [name], "dport": port, "proto": "tcp"}
            if scope is None or filters.matches(scope.filter.core, flow, scope.flags):
                counts[name] = counts.get(name, 0) + rng.randint(1, 500)
        return start, end, counts

    def _rows(self, src, dst, start, end):
        # As many flows as neighbors() reports for the pair, the first and last at the ends
        # of [start, end] (the connection's first and last seen).
        rng, count = self._pair(src, dst)
        span = (end - start).total_seconds()
        starts = sorted([start, end][:count] +
                        [start + timedelta(seconds=rng.uniform(0, span)) for _ in range(count - 2)])
        rows = [{"start": fmt_time(t), "duration": round(rng.expovariate(0.2), 3),
                 "sport": rng.randint(1024, 65535), "dport": rng.choice(self.PORTS), "proto": "tcp",
                 "packets": rng.randint(2, 400), "bytes": rng.randint(120, 500000)} for t in starts]
        for row in rows:
            row.update(bytes_sent=row["bytes"] // 4, bytes_received=row["bytes"] - row["bytes"] // 4, state=None)
        for i, row in enumerate(rows):   # links as Security Onion's flows have them
            row["protocols"] = [protocols.name("tcp", 0, row["dport"], 0)]
            row["id"] = f"demo{hashlib.sha256(f'{src}>{dst}>{i}'.encode()).hexdigest()[:16]}"
            row["soc_pcap"] = soc_pcap_url(self.cfg, row["id"], row["start"])
        return rows


def _summary(rows):
    """The count, first and last start, ports and protocols of a connection's flow rows."""
    return {"count": len(rows), "first_seen": rows[0]["start"] if rows else None,
            "last_seen": rows[-1]["start"] if rows else None,
            "bytes": sum(r["bytes"] for r in rows) if rows else None,
            "ports": _top_ports(Counter(r["dport"] for r in rows)),
            "protocols": sorted({p for r in rows for p in r["protocols"]})}


def _between(g, a, b, lo, hi):
    """(flows, first moment, last moment) of the flows from a to b open in [lo, hi]; (0, None, None)
    if none."""
    n = count_open(g[a][b], lo, hi) if g.has_edge(a, b) else 0
    return (n, *_unslacked(first_open(g[a][b], lo, hi), last_open(g[a][b], lo, hi), lo, hi)) if n else (0, None, None)


def _unslacked(first, last, lo, hi):
    """The first and last moment at which flows were open that were in [lo, hi], a span widened by TIME_SLACK, back
    within that span: asked for with these times, the same flows are found."""
    lo, hi = lo + TIME_SLACK, hi - TIME_SLACK
    return min(max(first, lo), hi), max(min(last, hi), lo)


def _to_ms(epoch):
    """Epoch seconds as they are once written by fmt_time() and read again."""
    part, whole = math.modf(epoch)
    return (int(whole) * 1000 + round(part * 1e6) // 1000) / 1000


def _within(intervals):
    """Intervals widened by TIME_SLACK, as an answer tells them."""
    return [[fmt_time(_utc(a + TIME_SLACK)), fmt_time(_utc(b - TIME_SLACK))] for a, b in intervals]


def _open_span(first, end, intervals):
    """The first and last moment within `intervals` (sorted, disjoint) at which flows were open that
    were each open in one of them: the first of them started at `first`, the last ended at `end`."""
    return (next(max(lo, first) for lo, hi in intervals if hi >= first),
            next(min(hi, end) for lo, hi in reversed(intervals) if lo <= end))


def _line_nodes(a, b, start, end, up, down):
    """A threat line's hosts: the conversation's own ("selected", at its own first and last moment,
    not the rounding slack around them), then those up and down the line; one on both is "both"."""
    nodes = {a: {"id": a, "role": "selected", "time": fmt_time(_utc(end)), "hops": 0},
             b: {"id": b, "role": "selected", "time": fmt_time(_utc(start)), "hops": 0}}
    for reach, role in ((up, "up"), (down, "down")):
        for ip, hop in reach.via.items():
            node = nodes.setdefault(ip, {"id": ip, "role": role, "time": fmt_time(_utc(hop.time)),
                                         "hops": reach.hops[ip]})
            if node["role"] not in ("selected", role):
                node["role"] = "both"
    return list(nodes.values())


def _utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc)


def _seconds(agg):
    """An Elasticsearch min/max of a date field (epoch milliseconds) in epoch seconds."""
    value = (agg or {}).get("value")
    return value / 1000.0 if value is not None else None


def _once(search):
    """The same search asked for twice, also while it is being made, is made once (D43)."""
    @functools.wraps(search)
    def shared(self, *args, **kwargs):
        asked = inspect.signature(search).bind(self, *args, **kwargs)
        asked.apply_defaults()
        key = repr((search.__name__, [_named(v) for v in asked.args[1:]]))
        return self._searches.get(hashlib.blake2b(key.encode()).digest(), lambda: search(self, *args, **kwargs))
    return shared


def _named(value):
    """What a search was asked with, so that it reads the same when it is the same."""
    if isinstance(value, Scope):
        return value.filter.text, _named(value.marked), _named(value.flags)
    if isinstance(value, dict):
        return sorted((str(k), _named(v)) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return [_named(v) for v in value]
    if value is None or isinstance(value, (str, int, float, datetime, timedelta)):
        return value
    raise TypeError(f"a search asked with {type(value).__name__}")


class CaseBackend:
    """Post-mortem: flows read from tcpdump and nfdump files.

    The flows go into a SQLite store (store.py) and a DiGraph of host pairs and flow start
    times (graph.py). With `cfg.case_db` set, the store is kept in that file and reused when
    the evidence files are unchanged; otherwise it lives in a temporary directory.
    """

    GRAPHS_KEPT = 4   # filtered graphs kept for reuse (D17)
    ANSWERS_KEPT = 8  # the last searches' answers (D43)

    def __init__(self, cfg, flows=None, dns=None, progress=None, leases=None, events=None, confirm=None, go_on=None):
        """`confirm(seconds)`, if given, is asked whether to go on when building the case is
        projected to take more than LONG_TASK seconds more; without it, a warning says so.
        `go_on(text)`, if given, is asked whether to go on without the evidence `text` lists, which
        can't be read; without it, that is an error unless cfg.skip_unreadable."""
        self.cfg, self.flags = cfg, filters.flag_limits(cfg)
        self.confirm, self.go_on = confirm, go_on
        self.read_as_utc = []                      # DHCP logs in a local time nobody named
        self._tmp = None
        self._graphs, self._searches = Answers(self.GRAPHS_KEPT), Answers(self.ANSWERS_KEPT)      # D43
        self._hashing, self._hashing_lock = None, threading.Lock()
        path = cfg.case_db
        if not path:
            self._tmp = tempfile.TemporaryDirectory(prefix="threatbridge-")
            path = os.path.join(self._tmp.name, "case.db")
        self.store = FlowStore(path)
        self.progress = progress or Progress()
        t = time.monotonic()
        self.hosts = {}                            # the analyst's own names (D28)
        if cfg.hosts_file:
            try:
                self.hosts = logons.read_hosts(cfg.hosts_file)
            except OSError as e:
                raise sources.SourceError(f"TB_HOSTS_FILE: can't read {cfg.hosts_file} ({e.strerror})")
        with _build_lock(cfg.case_db):
            if flows is not None:   # given directly (tests, scripts)
                self.dns = dns or {}
                held = dhcp.holdings(leases or [])
                claims = [c for rec in (events or []) for c in logons.claims_of(rec, "events")]
                self._write(flows, [], held, self._labeller(claims, held))
                self.graph = build_graph((f.src, f.dst, f.start, f.end) for f in flows if not f.state)
            else:
                self._load(cfg.case_paths, cfg.read_workers or os.cpu_count() or 1)
        self.unread = self.store.unread()
        self.clocks = self.store.clocks()
        # How far the wrong way round two times on a path may be (D42).
        self.slack = max(TIME_SLACK, clocks.tolerance(self.clocks, parse_window(cfg.clock_tolerance).total_seconds()))
        self.leases = {}
        for h in self.store.leases():               # who held each address when (D27)
            self.leases.setdefault(h[0], []).append(h)
        self.names = HostNames(self.hosts, self.leases, self.dns)
        self.flow_count, first, last = self.store.stats()
        self.span = (_utc(first), _utc(last)) if self.flow_count else None
        log.info("case ready: %d flows, %d hosts, %d host pairs, %d names in DNS answers, in %.1fs",
                 self.flow_count, self.graph.number_of_nodes(), self.graph.number_of_edges(),
                 len(self.dns), time.monotonic() - t)

    def _labeller(self, claims, held):
        """What writes the logon labels (D28) once the flows are stored; None without claims."""
        if not claims:
            return None
        names = logons.Names(held, self.dns, self.hosts)
        tolerance = parse_window(self.cfg.logon_tolerance).total_seconds()
        return lambda *flows: logons.match(claims, names, *flows, tolerance)

    def _files(self, evidence):
        """(path, size) of the evidence files in a manifest, without the settings and the hosts file."""
        names = self.cfg.hosts_file and os.path.abspath(self.cfg.hosts_file)
        return [(p, size) for p, size, _ in evidence if not p.startswith(hashing.SETTING) and p != names]

    def _load(self, paths, workers):
        kept.check_place(self.cfg)
        unread = sources.Unread()
        found = sources.find(paths, unread, kept.own_files(self.cfg))
        files = sources.manifest(found)
        evidence = list(files)
        if self.cfg.hosts_file:                    # a changed hosts file rebuilds the case too
            try:
                st = os.stat(self.cfg.hosts_file)
            except OSError as e:
                raise sources.SourceError(f"TB_HOSTS_FILE: can't read {self.cfg.hosts_file} ({e.strerror})")
            evidence.append((os.path.abspath(self.cfg.hosts_file), st.st_size, st.st_mtime_ns))
        # The settings that change what is stored rebuild the case too.
        zone = self.cfg.dhcp_timezone or "UTC"
        if not self.cfg.dhcp_timezone:
            self.read_as_utc = [p for p in found["dhcp"] if dhcp.in_local_time(p)]
        if self.read_as_utc:
            log.warning("TB_DHCP_TIMEZONE isn't set: the server's local times in these DHCP logs are read as UTC:\n%s",
                        "\n".join(f"  {shown(p)}" for p in self.read_as_utc))
        evidence += [(f"setting TB_DHCP_TIMEZONE={zone}", 0, 0),
                     (f"setting TB_LOGON_TOLERANCE={self.cfg.logon_tolerance}", 0, 0)]
        if self.store.matches(evidence) and not netflow.now_readable(self.store.unread()):
            before = self.store.unread()
            self._ask([i for i in unread.to_ask() if i not in before])
            now = unread.items + [i for i in before if i.reading]
            if now != before:
                self.store.set_unread(now)
            log.info("reusing %s: the evidence files are unchanged", self.store.path)
            self.dns = self.store.dns()
        else:
            if self.cfg.case_db:
                kept.check_case(self.cfg, self._files(self.store.made_from()), self._files(evidence))
            self._ask(unread.to_ask())
            looked = len(unread.items)
            self.dns, observations, claims, found_clocks = {}, [], [], []
            tz = dhcp.timezone_named(zone)
            total = sum(size for _, size, _ in files)
            with self.progress.stage(f"Reading {len(files)} evidence file(s)", total) as stage:
                flows = sources.read(found, self.dns, workers, self._projected(stage, total), observations, tz, claims,
                                     unread, found_clocks)
            failed = [i for i in unread.items[looked:] if i.whole]
            if {i.file for i in failed}.issuperset(found["pcap"] + found["nfcapd"] + found["zeek"]):
                raise sources.SourceError(f"no captures, NetFlow or connection logs can be read:\n{named(failed)}")
            self._ask(unread.to_ask(looked))
            held = dhcp.holdings(dhcp.named(observations))
            self._write(flows, evidence, held, self._labeller(claims, held), unread.items, found_clocks)
            del flows
        n = self.store.stats()[0]
        with self.progress.stage("Building the graph", n) as stage:
            self.graph = build_graph(counted(self.store.pairs(), stage))

    def _ask(self, items):
        """Ask whether to go on without the evidence in `items` (unread.NotRead); Stopped if not."""
        if not items or self.cfg.skip_unreadable:
            return
        if self.go_on is None:
            raise sources.SourceError(f"evidence that can't be read:\n{named(items)}\n"
                                      "--skip-unreadable (TB_SKIP_UNREADABLE=1) goes on without it")
        if not self.go_on(named(items)):
            raise Stopped("evidence can't be read")

    def _projected(self, stage, total, clock=time.monotonic):
        """`stage`, telling it what is read, and once CHECK_AFTER seconds have gone by, asking
        (self.confirm) whether to go on if the whole build is projected to take more than
        LONG_TASK seconds; Stopped if not."""
        start, state = clock(), {"done": 0, "asked": False}

        def check(amount=0, note=None):
            nonlocal start, total
            stage(amount, note)
            if amount < 0:                          # that much is to be read again (progress.Stage)
                start, total, amount = clock(), -amount, 0
                state.update(done=0, asked=False)
            state["done"] += amount
            elapsed = clock() - start
            if state["asked"] or not total or not state["done"] or elapsed < CHECK_AFTER:
                return
            state["asked"] = True
            projected = elapsed * total / state["done"] * BUILD_FACTOR
            if projected <= LONG_TASK:
                return
            left = projected - elapsed
            if hasattr(stage, "clear"):
                stage.clear()                       # the progress line, before a question or warning
            if self.confirm is not None and not self.confirm(left):
                raise Stopped(f"building the case would have taken about {_duration(left)} more")
            log.warning("building the case will take about %s more", _duration(left))
        return check

    def _write(self, flows, evidence, leases=(), labeller=None, unread=(), found_clocks=()):
        try:
            self.store.write(flows, self.dns, evidence, self.progress, leases, labeller, unread, found_clocks)
        except NotAStore as e:
            raise sources.SourceError(str(e))
        except sqlite3.Error as e:
            raise sources.SourceError(f"{self.store.path}: can't write the case database ({e})")

    def evidence_estimate(self):
        """How long hashing the evidence files would take now: {"total": bytes, "seconds"},
        0 when their digests are known and the files unchanged (hashing.estimate)."""
        with self._hashing_lock:
            current = self._hashing
        if current is not None and not current.stale():
            report = current.report()
            if report["done"]:
                return {"total": report["total"], "seconds": 0.0}
            return {"total": report["total"], "seconds": report["left"] or 0.0}
        return hashing.estimate(self.store.evidence())

    def evidence(self):
        """The evidence files with their SHA-256, hashed in the background on the first ask
        (hashing.py): ask again until "done"."""
        with self._hashing_lock:
            if self._hashing is None or self._hashing.stale():
                self._hashing = hashing.Hashing(self.store.evidence()).start()
            return self._hashing.report()

    def evidence_tag(self):
        """Another for any other file, but the same wherever the files are: a map is of the case still when
        it is opened on another machine."""
        files = sorted((os.path.basename(p), size) for p, size in self._files(self.store.evidence()))
        return _tag(files or [self.flow_count, *map(fmt_time, self.span or ())])

    def summary(self):
        return {
            "flows": self.flow_count,
            **self.store.stopped(),
            "hosts": self.graph.number_of_nodes(),
            "start": fmt_time(self.span[0]) if self.span else None,
            "end": fmt_time(self.span[1]) if self.span else None,
            "dns_names": len(self.dns),
            "leases": sum(map(len, self.leases.values())),
            "dhcp_read_as_utc": self.read_as_utc,
            "logons": self.store.logon_count(),
            "clocks": {"tolerance": round(self.slack, 6), "corrected": sum(c.corrected for c in self.clocks),
                       "groups": len({c.group for c in self.clocks}), "total": len(self.clocks),
                       "list": [c._asdict() for c in clocks.by_group(self.clocks)[:MAX_CLOCKS]]},
            "unread": {"files": sum(i.whole for i in self.unread),
                       "in_part": len({i.file for i in self.unread if not i.whole}), "total": len(self.unread),
                       "list": [{"file": i.file, "reason": i.reason, "count": i.count, "whole": i.whole}
                                for i in self.unread[:MAX_UNREAD]]},
        }

    # ---- filters (D17): what a query may use ------------------------------------------------

    def _marked(self, marked):
        """{(src, dst): [(row id, start, end), ...]} of the marked flows found in the case."""
        out = {}
        for m in marked:
            found = self.store.find(m["src"], m["dst"], _start(m["start"]), m["sport"], m["dport"], m["proto"])
            if found:
                out.setdefault((m["src"], m["dst"]), []).extend(found)
        return out

    def _where(self, scope, moving=False):
        """The store's condition for `scope` (store._where): the flows that pass the filter,
        or are marked, and that weren't stopped (model.STATES) unless the filter names what
        stopped them. With `moving`, for paths and suspects, never those: nobody moved over a
        connection that didn't get through. None (every flow not stopped) without a scope."""
        if scope is None:
            return None
        sql, params = filters.to_sql(scope.filter.core, "f.", self.flags)
        rows = sorted({r for found in self._marked(scope.marked).values() for r, _, _ in found})
        if rows:
            sql, params = f"({sql}) OR f.rowid IN (SELECT value FROM json_each(?))", [*params, json.dumps(rows)]  # nosec B608
        shown = set() if moving else filters.shows(scope.filter.core)
        hidden = [state for state in STATES if state not in shown]
        if hidden:
            sql, params = f"({sql}) AND f.state NOT IN ({', '.join('?' * len(hidden))})", [*params, *hidden]
        return sql, params

    def _view(self, scope, moving=False):
        """(graph, store condition) for a query: the whole case, or a graph of only the flows
        `scope` lets through, built once and kept for the next queries with the same filters
        and marked flows. `moving`: see _where."""
        if scope is None:
            return self.graph, None
        where = self._where(scope, moving)

        def build():
            t = time.monotonic()
            g = build_graph(self.store.pairs(where), self.graph)
            log.info("graph for the filter %s: %d host pairs in %.1fs", scope.filter.text,
                     g.number_of_edges(), time.monotonic() - t)
            return g
        return self._graphs.get(json.dumps(where), build), where

    def searching(self):
        """How many searches are being made."""
        return self._searches.running()

    def waiting(self):
        """How many requests wait for one."""
        return self._searches.waiting()

    # ---- queries ------------------------------------------------------------------------

    @staticmethod
    def _peers(g, ip, direction, lo, hi, excluded=()):
        """{peer: how many flows were open in [lo, hi]} of a host in the graph `g`."""
        adjacency = {} if ip not in g else (g.pred[ip] if direction == "in" else g.succ[ip])
        counts = {peer: count_open(edge, lo, hi) for peer, edge in adjacency.items() if peer != ip and peer not in excluded}
        return {peer: n for peer, n in counts.items() if n}

    def neighbors(self, ip, direction, start, end, limit, order, exclude, scope=None):
        lo, hi = start.timestamp() - TIME_SLACK, end.timestamp() + TIME_SLACK
        g, where = self._view(scope)
        # Counts and spans come from the graph's times per pair; only the first and last start and the
        # ports of the peers shown need the flows themselves.
        peers = self._peers(g, ip, direction, lo, hi, Networks(exclude))
        if order == "bytes":
            volumes = self.store.volumes(ip, direction, peers, lo, hi, where)
            ranked = sorted(peers.items(), key=lambda kv: by_volume(*kv, volumes[kv[0]]))[:limit]
        else:
            sign = -1 if order == "top" else 1
            ranked = sorted(peers.items(), key=lambda kv: (sign * kv[1], kv[0]))[:limit]
        details = self.store.details(ip, direction, [peer for peer, _ in ranked], lo, hi, where)
        shown, used = [], {}
        for peer, n in ranked:
            first, last, volume, ports, found = details[peer]
            used[peer] = [*ports, *found]
            _, open_from, open_to = _between(g, *((peer, ip) if direction == "in" else (ip, peer)), lo, hi)
            shown.append({"peer": peer, "count": n, "first_seen": fmt_time(_utc(first)), "last_seen": fmt_time(_utc(last)),
                          "open_from": fmt_time(_utc(open_from)), "open_to": fmt_time(_utc(open_to)),
                          "bytes": volume, "ports": _top_ports(ports), "protocols": found})
        accounts = self.store.with_accounts(ip, used, lo, hi, where) if direction == "in" and order == "top" else ()
        return {
            "peers": _judged(shown, used, direction, order, accounts),
            "distinct_peers": len(peers),
            "truncated": False,
            **({"unknown_bytes": sum(v is None for v in volumes.values())} if order == "bytes" else {}),
        }

    def nothing(self, ip, direction, start, end, exclude, scope=None):
        """Why neighbors() found nobody (D48): "seen", when the host's flows were open, those that never
        got through too (None: it isn't in the evidence), "this_way", when it had peers this way, and how
        many peers it has in [start, end] without the filters and the exclude list ("hidden"), whose
        connections never got through ("stopped"), and the other way ("other_way")."""
        lo, hi = start.timestamp() - TIME_SLACK, end.timestamp() + TIME_SLACK
        g, _ = self._view(scope)
        excluded = Networks(exclude)

        def active(g, *ways, excluded=()):
            """When the host's flows with each peer were open: [(first moment, last moment)]."""
            return [(e["starts"][0], e["ends"][-1]) for way in ways
                    for peer in self._peers(g, ip, way, float("-inf"), float("inf"), excluded)
                    for e in [g.edges[(peer, ip) if way == "in" else (ip, peer)]]]

        def span(times):
            return {"first": fmt_time(_utc(min(t[0] for t in times))), "last": fmt_time(_utc(max(t[1] for t in times)))} if times else None
        stopped = [s for s in [self.store.stopped_span(ip)] if s[0] is not None]
        return {"seen": span(active(self.graph, "in", "out") + stopped), "this_way": span(active(g, direction, excluded=excluded)),
                "hidden": len(self._peers(self.graph, ip, direction, lo, hi)),
                "stopped": self.store.stopped_peers(ip, direction, lo, hi),
                "other_way": len(self._peers(g, ip, "out" if direction == "in" else "in", lo, hi, excluded))}

    def absent(self, hosts):
        """Those of `hosts` that no flow in the evidence names, sorted."""
        return sorted(ip for ip in hosts if ip not in self.graph and self.store.stopped_span(ip)[0] is None)

    def machines(self, hosts, start, end):
        """For each (ip, time or None) of `hosts`: the holding (D27) covering that time, and how
        many machines held the address in [start, end] (None: open)."""
        lo = start.timestamp() if start else float("-inf")
        hi = end.timestamp() if end else float("inf")
        out = []
        for ip, when in hosts:
            held = self.leases.get(ip, [])
            called = self.names.of(ip, when.timestamp() if when else None)
            here = dhcp.at(held, when.timestamp()) if when else None
            inside = {h[1] for h in held if h[3] <= hi and (h[4] is None or h[4] >= lo)}
            out.append({"ip": ip, "time": fmt_time(when) if when else None,
                        "machine": _holding(here) if here else None, "machines": len(inside),
                        "names": [{"name": name, "source": source} for name, source in called]})
        return out

    def holders(self, ip, start, end):
        """Every holding of `ip` (D27) overlapping [start, end] (None: open), oldest first."""
        lo = start.timestamp() if start else float("-inf")
        hi = end.timestamp() if end else float("inf")
        return [_holding(h) for h in self.leases.get(ip, []) if h[3] <= hi and (h[4] is None or h[4] >= lo)]

    def flagged(self, start, end, inside, exclude, limit, scope=None):
        """Beacons (beacons.py; active in [start, end], None: open) and host pairs with long flows
        (open in it, passing the filters), leaving out excluded hosts; those to addresses not
        `inside` first; each at most `limit`, with how many there are (D44).
        Beacon scores are of all the case's flows: filters don't change them."""
        lo = start.timestamp() - TIME_SLACK if start else float("-inf")
        hi = end.timestamp() + TIME_SLACK if end else float("inf")
        excluded, inside, f = Networks(exclude), Networks(inside), self.flags

        def kept(rows):
            return sorted((r for r in rows if r[0] not in excluded and r[1] not in excluded), key=lambda r: r[1] in inside)
        found = kept(self.store.beacons(lo, hi, f["beacon_min"], f["beacon_score"]))
        beacons = [{"src": src, "dst": dst, "outside": dst not in inside, "dport": dport, "proto": proto, "flows": n,
                    "first_seen": fmt_time(_utc(first)), "last_seen": fmt_time(_utc(last)),
                    "interval": round(interval, 3), "jitter": round(jitter, 4), "size_jitter": round(size_jitter, 4),
                    "score": score}
                   for src, dst, dport, proto, n, first, last, interval, jitter, size_jitter, score in found[:limit]]
        pairs = kept(self.store.long_connections(f["long"], lo, hi, self._where(scope)))
        long_ = [{"src": src, "dst": dst, "outside": dst not in inside, "flows": n, "longest": round(longest, 3),
                  "first_seen": fmt_time(_utc(first)), "last_seen": fmt_time(_utc(last))}
                 for src, dst, n, longest, first, last in pairs[:limit]]
        return {"beacons": beacons, "beacons_total": len(found), "long": long_, "long_total": len(pairs),
                "truncated": len(found) > limit or len(pairs) > limit}

    def contacts(self, addresses, network, start, end, inside, exclude, limit, cap, most, scope=None):
        """The inside hosts that exchanged flows with any of `addresses`, or with any host in
        `network`, in either direction, between start and end (None: open). Each host with its
        flows each way, first and last seen, and the addresses it talked to, earliest first,
        at most `cap`; for the first `limit`, the connections as the map draws them, at most `most` in all:
        a host whose connections would be more is only listed."""
        g, where = self._view(scope)
        lo = start.timestamp() - TIME_SLACK if start else float("-inf")
        hi = end.timestamp() + TIME_SLACK if end else float("inf")
        if network:
            net = ipaddress.ip_network(network)
            targets = sorted((n for n in g if ipaddress.ip_address(n) in net), key=_ip_order)
        else:
            targets = [a for a in addresses if a in g]
        named, excluded, inside = set(targets), Networks(exclude), Networks(inside)
        hosts, pairs = {}, []
        for t in targets:
            # host -> t is the host's outbound; t -> host its inbound.
            for direction, adjacency in (("out", g.pred[t]), ("in", g.succ[t])):
                for host, edge in adjacency.items():
                    if host in named or host in excluded or host not in inside:
                        continue
                    n, first, last = _between(g, *((host, t) if direction == "out" else (t, host)), lo, hi)
                    if not n:
                        continue
                    h = hosts.setdefault(host, {"ip": host, "flows": 0, "out": 0, "in": 0, "first": first,
                                                "last": last, "peers": set()})
                    h["flows"] += n
                    h[direction] += n
                    h["first"], h["last"] = min(h["first"], first), max(h["last"], last)
                    h["peers"].add(t)
                    pairs.append((host, t, direction))
        ranked = sorted(hosts.values(), key=lambda h: (h["first"], _ip_order(h["ip"])))
        each, drawn, left = Counter(host for host, _, _ in pairs), set(), most
        for h in ranked[:limit]:
            if each[h["ip"]] <= left:
                drawn.add(h["ip"])
                left -= each[h["ip"]]
        connections = [self._edge(host, t, [(lo, hi)], where) if direction == "out"
                       else self._edge(t, host, [(lo, hi)], where)
                       for host, t, direction in sorted(pairs, key=lambda p: (_ip_order(p[0]), _ip_order(p[1]), p[2]))
                       if host in drawn]
        return {
            "addresses": sorted({t for h in hosts.values() for t in h["peers"]}, key=_ip_order),
            "hosts": [{"ip": h["ip"], "flows": h["flows"], "out": h["out"], "in": h["in"],
                       "first_seen": fmt_time(_utc(h["first"])), "last_seen": fmt_time(_utc(h["last"])),
                       "peers": sorted(h["peers"], key=_ip_order)} for h in ranked[:cap]],
            "distinct_hosts": len(ranked),
            "truncated": len(ranked) > cap,
            "connections": connections,
        }

    def _told(self, intervals, bounds):
        """The intervals as answers tell them, to the millisecond and within the time range `bounds`, widened by
        TIME_SLACK as those of a request are: what is counted in them is what is listed by them."""
        first, last = (t.timestamp() for t in self.span)
        lo, hi = (t.timestamp() if t else end for t, end in zip(bounds, (-analysis.INF, analysis.INF)))
        told = (tuple(min(max(_to_ms(min(max(t, first), last)), lo), hi) for t in interval) for interval in intervals)
        return analysis.merge((a - TIME_SLACK, b + TIME_SLACK) for a, b in told)

    def _edge(self, src, dst, intervals, where=None):
        """The flows src -> dst that were open in the intervals (widened by TIME_SLACK), as the map draws them: how
        many, the first and last to start, the first and last moment in the intervals one was open, ..."""
        n, first, last, end, volume, ports, found = self.store.edge(src, dst, intervals, where)
        if n:
            open_from, open_to = _unslacked(*_open_span(first, end, intervals), intervals[0][0], intervals[-1][1])
        return {"source": src, "target": dst, "count": n,
                "first_seen": fmt_time(_utc(first)) if n else None,
                "last_seen": fmt_time(_utc(last)) if n else None,
                "open_from": fmt_time(_utc(open_from)) if n else None,
                "open_to": fmt_time(_utc(open_to)) if n else None,
                "bytes": volume, "ports": _top_ports(ports), "protocols": found}

    def edge(self, src, dst, start, end, scope=None):
        lo, hi = start.timestamp() - TIME_SLACK, end.timestamp() + TIME_SLACK
        return self._edge(src, dst, [(lo, hi)], self._where(scope))

    def activity(self, edges, origin, width, count, scope=None):
        """For each connection (src, dst, first, last, within): {i: how many of its flows in [first, last], and in the
        intervals `within` unless None (as flows() takes them), were open at some time in the i-th `width` seconds
        from `origin`}. There are `count` of them."""
        where, out = self._where(scope), []
        for src, dst, first, last, within in edges:
            lo, hi = first - TIME_SLACK, last + TIME_SLACK
            slacked = [(max(a - TIME_SLACK, lo), min(b + TIME_SLACK, hi)) for a, b in ([(first, last)] if within is None else within)]
            out.append(self.store.activity(src, dst, first, last, [(a, b) for a, b in slacked if a <= b], origin, width, where))
        return out

    def flows(self, src, dst, start, end, offset, limit, scope=None, within=None):
        """One page of the flows src -> dst that were open in [start, end]; with `within`
        ([(lo, hi)] in epoch seconds, from suspects()), only those open in it."""
        lo, hi = start.timestamp() - TIME_SLACK, end.timestamp() + TIME_SLACK
        g, where = self._view(scope)
        if within is not None:
            within = [(a - TIME_SLACK, b + TIME_SLACK) for a, b in within]
            clipped = [(max(a, lo), min(b, hi)) for a, b in within if max(a, lo) <= min(b, hi)]
            total = self.store.count(src, dst, clipped, where) if clipped else 0
        else:
            total = _between(g, src, dst, lo, hi)[0]
        page = self.store.flows(src, dst, lo, hi, offset, limit, where, within) if offset < total else []
        labels = self._labels(src, dst, page[0].start, page[-1].start) if page else {}
        return {"total": total, "flows": [{
            "start": fmt_time(_utc(f.start)), "duration": round(f.end - f.start, 6),
            "sport": f.sport, "dport": f.dport, "proto": f.proto, "packets": f.packets,
            "bytes": f.bytes, "bytes_sent": f.bytes_sent, "bytes_received": f.bytes_received,
            "protocols": f.protocols, "state": f.state or None,
            "accounts": labels.get((f.start, f.sport, f.dport, f.proto), [])} for f in page]}

    def _labels(self, src, dst, lo, hi):
        """{(start, sport, dport, proto): [account label, ...]} of the flows src -> dst that
        started in [lo, hi] (D28)."""
        out = {}
        for start, sport, dport, proto, account, event, logon_type, at, host, _ in self.store.logons(src, dst, lo, hi):
            out.setdefault((start, sport, dport, proto), []).append(
                {"account": account, "event": event, "logon_type": logon_type, "time": fmt_time(_utc(at)),
                 "host": host})
        return out

    def accounts(self, src, dst, start, end):
        """The accounts that made flows src -> dst that were open in [start, end] (D28): each with
        how many flows, the first and last of them, and the events that tell it, earliest first."""
        lo, hi = start.timestamp() - TIME_SLACK, end.timestamp() + TIME_SLACK
        found = {}
        for flow_start, sport, dport, proto, account, event in self.store.logons_open(src, dst, lo, hi):
            a = found.setdefault(account, {"account": account, "flows": set(), "events": set()})
            a["flows"].add((flow_start, sport, dport, proto))
            a["events"].add(event)
        return sorted(({"account": a["account"], "flows": len(a["flows"]),
                        "first_seen": fmt_time(_utc(min(f[0] for f in a["flows"]))),
                        "last_seen": fmt_time(_utc(max(f[0] for f in a["flows"]))), "events": sorted(a["events"])}
                       for a in found.values()), key=lambda a: (a["first_seen"], a["account"]))

    def protocols(self, start, end, scope=None):
        """(start, end, {protocol: flows}) of the flows open in the time range (the whole
        case without one) and pass the filters."""
        return start, end, self.store.protocols(*_epochs((start, end)), self._where(scope))

    @_once
    def threat_line(self, a, b, first, last, window, max_hops, exclude, max_hosts,
                    bounds=(None, None), scope=None, marks=None):
        """Hosts and hops time-consistent with the conversation a -> b (see analysis.py), using only
        what was open within the analyst's time range `bounds`. marks: the marked hosts
        (compromised.reached). No hops at all if it is on the map but never got through: nobody
        moved over it."""
        first = first.timestamp() - TIME_SLACK
        last = last.timestamp() + TIME_SLACK
        window = window.total_seconds()
        g, where = self._view(scope, moving=True)
        n, start, end = _between(g, a, b, first, last)
        if not n:
            n, start, end = _between(self._view(scope)[0], a, b, first, last)
            if n:
                none = analysis.Reach(True, {})
                return {"nodes": _line_nodes(a, b, start, end, none, none), "edges": [], "truncated": False}
            raise ValidationError(f"no flows from {a} to {b} in that time range")
        up, down = analysis.threat_line(g, a, b, first, last, window, max_hops,
                                        Networks(exclude), max_hosts, _epochs(bounds), marks, self.slack)
        found = [(a, b, [(first, last)], "selected")]
        for reach, role in ((up, "up"), (down, "down")):
            found += [(s, d, self._told(iv, bounds), role) for s, d, iv in analysis.tree_edges(reach)]
        labelled = self.store.logon_count() > 0       # accounts on each connection (D28)
        edges = []
        for s, d, iv, role in found:
            e = dict(self._edge(s, d, iv, where), role=role, within=_within(iv))
            if labelled:
                e["accounts"] = self.store.edge_accounts(s, d, iv, where)
            edges.append(e)
        return {"nodes": _line_nodes(a, b, start, end, up, down), "edges": edges,
                "truncated": up.truncated or down.truncated}

    @_once
    def attack_paths(self, marks, window, max_hops, exclude, bounds=(None, None),
                     max_paths=None, scope=None):
        """Time-respecting paths between each pair of marked hosts (compromised.reached; see
        analysis.attack_paths), using only what was open within the time range `bounds`: up to
        max_paths per pair, shortest first."""
        g, where = self._view(scope, moving=True)
        found = analysis.attack_paths(
            g, marks, window.total_seconds(), max_hops, Networks(exclude), self.slack, _epochs(bounds), max_paths)
        flows = {}
        return {"pairs": [{"from": a, "to": b, "paths": self._paths(paths, flows, marks, where), "truncated": cut}
                          for a, b, paths, cut in found]}

    @_once
    def paths_between(self, a, b, ta, tb, window, max_hops, exclude, bounds=(None, None),
                      max_paths=None, scope=None, marks=None):
        """Every time-respecting path from a to b (see analysis.paths_between): it leaves a at `ta` or
        later and reaches b by `tb` (datetimes, or None: any time). marks: the marked hosts
        (compromised.reached), for those on the way, and whether a's callers count (if it is one)."""
        g, where = self._view(scope, moving=True)
        blocked, calls = Networks(exclude), None
        if marks and a in marks and a in g:
            calls = analysis.called(g, marks, a, blocked, self.slack, _epochs(bounds))
        marks = {**(marks or {}), a: analysis.Mark(since=_epoch(ta)), b: analysis.Mark(by=_epoch(tb))}
        found, truncated = analysis.paths_between(
            g, a, b, marks, window.total_seconds(), max_hops, blocked, self.slack, _epochs(bounds), max_paths, calls=calls)
        return {"paths": self._paths(found, {}, marks, where), "truncated": truncated}

    # ---- marks: suspect flows (D16) and exports ------------------------------------------

    @_once
    def suspects(self, edges, hosts, flows, window, max_hops, exclude, bounds=(None, None),
                 scope=None):
        """What the marks keep of the drawn connections `edges` ([(src, dst, lo, hi)], each with
        the span drawn, epoch seconds): one entry per connection, with "status" "kept" (and,
        counting only its marked and suspect flows, "count", "first_seen", "last_seen",
        "ports", "protocols", "marked", "suspect", "within", the intervals to list them by, and
        "called_back", whether it is there only because its source called a marked host the attacker
        was on), "hidden", or "unaffected" (no marked host in its part of the map)."""
        where = self._where(scope, moving=True)
        g, marks, marked = self._drawn(edges, hosts, flows, where, bounds)
        found = analysis.suspects(g, marks, window.total_seconds(), max_hops, Networks(exclude), _epochs(bounds), self.slack)
        pairs = {(src, dst) for src, dst, _, _ in edges}
        part = _parts({h for pair in pairs for h in pair}, pairs)
        affected = {part[h] for h in marks}
        return {"edges": [self._kept(src, dst, found, marked.get((src, dst), []), where, bounds)
                          if part[src] in affected else {"source": src, "target": dst, "status": "unaffected"}
                          for src, dst, _, _ in edges]}

    @_once
    def joining(self, edges, hosts, flows, window, max_hops, exclude, bounds=(None, None), scope=None):
        """The drawn connections `edges` (as suspects() takes them) that are on an attack path between
        two of the marked hosts, over drawn connections only (D45)."""
        g, marks, _ = self._drawn(edges, hosts, flows, self._where(scope, moving=True), bounds)
        found = analysis.joining(g, marks, window.total_seconds(), max_hops, Networks(exclude), _epochs(bounds), self.slack)
        return {"connections": [{"source": src, "target": dst} for src, dst in sorted(found)]}

    def _drawn(self, edges, hosts, flows, where, bounds):
        """(A graph of the flows on the drawn connections: open within each one's span and the time
        range, and the marked ones on them; {marked host on the map: Mark}; {(src, dst): its marked
        flows' spans})."""
        lo_b, hi_b = _epochs(bounds)
        spans = {(src, dst, start, end) for src, dst, lo, hi in edges for start, end in
                 self.store.spans(src, dst, max(lo - TIME_SLACK, lo_b), min(hi + TIME_SLACK, hi_b), where)}
        drawn = {(src, dst) for src, dst, _, _ in edges}
        marked = {pair: [(start, end) for _, start, end in found]
                  for pair, found in self._marked(flows).items() if pair in drawn}
        spans.update((src, dst, start, end) for (src, dst), found in marked.items() for start, end in found)
        on_map = {h for pair in drawn for h in pair}
        return build_graph(spans), {h: t for h, t in reached(hosts, flows).items() if h in on_map}, marked

    def _kept(self, src, dst, suspects, locked, where, bounds):
        """A drawn connection in a part of the map with a marked host: "kept", counting its suspect
        flows (analysis.Suspects) and marked ones (`locked`), or "hidden" if none."""
        lines, back = (kind.get((src, dst), []) for kind in suspects)
        intervals = self._told(analysis.merge(lines + back), bounds) + self._told([(start, start) for start, _ in locked], (None, None))
        intervals = analysis.merge(intervals)
        e = self._edge(src, dst, intervals, where) if intervals else {"count": 0}
        if not e["count"]:
            return {"source": src, "target": dst, "status": "hidden"}
        return dict(e, status="kept", marked=len(locked), suspect=e["count"] - len(locked), called_back=bool(back and not lines),
                    within=_within(intervals))

    def export(self, edges, hosts, flows, limit, window=None, max_hops=None, exclude=(),
               bounds=(None, None), scope=None):
        """The marked hosts, and every marked or suspect flow on the drawn connections, up to
        `limit` flows."""
        kept = self.suspects(edges, hosts, flows, window, max_hops, exclude, bounds, scope)["edges"]
        keys = {flow_key(m) for m in flows}
        where, rows, truncated = self._where(scope, moving=True), [], False
        for e in kept:
            if e["status"] != "kept":
                continue
            intervals = [(_start(a) - TIME_SLACK, _start(b) + TIME_SLACK) for a, b in e["within"]]
            for f in self.store.edge_flows(e["source"], e["target"], intervals, where, limit - len(rows) + 1):
                if len(rows) == limit:
                    truncated = True
                    break
                row = _flow_row(f, "suspect")
                row["accounts"] = self._flow_accounts(f)
                if (f.src, f.dst, row["start"], f.sport, f.dport, f.proto) in keys:
                    row["status"] = "marked"
                rows.append(row)
        return {"hosts": host_rows(hosts, flows), "flows": rows, "truncated": truncated}

    def _paths(self, found, flows, marks, where=None):
        """[[Hop, ...], ...] -> JSON, each hop with its flow's details (`flows` caches them)."""
        for h in {h for hops in found for h in hops} - flows.keys():
            flows[h] = self.store.flow_at(*((h.dst, h.src) if h.back else (h.src, h.dst)), h.time, where)
        return [{"hops": self._hops(hops, [flows[h] for h in hops], marks)} for hops in found]

    def _hops(self, hops, flows, marks):
        """One path's hops with their flows. "time": the first moment the hop could be made at over
        that flow, given the ones before; later than the flow's start if it was open already."""
        out, t = [], -analysis.INF
        for h, f in zip(hops, flows):
            since = marks[h.src].since if h.src in marks else None
            t = min(h.time, max(t, f.start, -analysis.INF if since is None else since))
            out.append({"source": h.src, "target": h.dst, "time": fmt_time(_utc(t)), "start": fmt_time(_utc(f.start)),
                        "called_back": h.back, "sport": f.sport, "dport": f.dport, "proto": f.proto,
                        "packets": f.packets, "bytes": f.bytes, "bytes_sent": f.bytes_sent,
                        "bytes_received": f.bytes_received, "protocols": f.protocols, "accounts": self._flow_accounts(f)})
        return out

    def _flow_accounts(self, f):
        """The accounts that made one flow (D28), sorted."""
        return sorted({a["account"] for a in self._labels(f.src, f.dst, f.start, f.start).get(
            (f.start, f.sport, f.dport, f.proto), [])})


@contextmanager
def _build_lock(db_path):
    """With a shared case database (gunicorn starts several workers), one process builds it at
    a time; the others wait, then find it built and reuse it."""
    if not db_path:
        yield
        return
    try:
        fh = open(db_path + ".lock", "a")
    except OSError as e:
        raise sources.SourceError(f"{db_path}: can't use this case database ({e.strerror})")
    with fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _holding(h):
    _, mac, name, start, until, found_in = h
    return {"mac": mac, "name": name, "from": fmt_time(_utc(start)),
            "until": fmt_time(_utc(until)) if until is not None else None, "sources": found_in}


def _ip_order(ip):
    addr = ipaddress.ip_address(ip)
    return addr.version, int(addr)


class Networks:
    """Membership test against a list of IPs/CIDRs (the exclude list, the inside networks),
    cached per host."""

    def __init__(self, exclude):
        self.nets = [ipaddress.ip_network(e) for e in exclude]
        self.cache = {}

    def __contains__(self, ip):
        hit = self.cache.get(ip)
        if hit is None:
            addr = ipaddress.ip_address(ip)
            hit = self.cache[ip] = any(addr in n for n in self.nets)
        return hit


def _parts(hosts, pairs):
    """{host: its part of the map}: hosts joined by connections, either way, share a part."""
    parent = {h: h for h in hosts}

    def root(h):
        while parent[h] != h:
            parent[h] = parent[parent[h]]
            h = parent[h]
        return h

    for a, b in pairs:
        parent[root(a)] = root(b)
    return {h: root(h) for h in hosts}


def _epoch(t):
    return t.timestamp() if t else None


def _epochs(bounds):
    """The analyst's time range (datetimes, None = open) in epoch seconds, widened by
    TIME_SLACK."""
    lo, hi = bounds
    return (lo.timestamp() - TIME_SLACK if lo else -analysis.INF,
            hi.timestamp() + TIME_SLACK if hi else analysis.INF)


def _judged(peers, used, direction, order, accounts=()):
    """The peers (as neighbors() reports them), each with "ordinary" (D53): of a host's clients with most
    connections, whether it does what the others do (query.ordinary) and none of `accounts`, the peers whose
    connections carry an account; else None. `used`: {peer: its connections' ports and protocols}."""
    if (direction, order) != ("in", "top"):
        return [dict(p, ordinary=None) for p in peers]
    alike = ordinary({p["peer"]: (p["count"], p["bytes"], used[p["peer"]]) for p in peers}) - set(accounts)
    return [dict(p, ordinary=p["peer"] in alike) for p in peers]


def _top_ports(counts, n=PORTS_SHOWN):
    """The n most used ports from {port: count}."""
    return [port for port, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def make_backend(cfg):
    if cfg.backend == "case":
        return CaseBackend(cfg)
    if cfg.backend == "demo":
        return DemoBackend(cfg)
    if cfg.backend == "elastic":
        return ElasticBackend(cfg)
    raise ValueError(f"unknown backend {cfg.backend!r}")
