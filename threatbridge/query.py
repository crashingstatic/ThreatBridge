"""Input validation, time-window math and query builders (Elasticsearch + SOC OQL)."""
import ipaddress
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from statistics import median
from typing import NamedTuple
from urllib.parse import quote, urlencode

DIRECTIONS = {
    # "in":  who connected TO the host, looking back in time from the anchor
    # "out": who the host connected TO, looking forward in time from the anchor
    "in": "inbound-past",
    "out": "outbound-future",
}

_WINDOW_RE = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.IGNORECASE)
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


class ValidationError(ValueError):
    pass


def parse_ip(value):
    if not isinstance(value, str):
        raise ValidationError(f"invalid IP address: {value!r}")
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValidationError(f"invalid IP address: {value!r}")
    if getattr(addr, "scope_id", None):   # "%..." can hold any text, quotes included
        raise ValidationError(f"IPv6 scope not allowed: {value!r}")
    return str(addr)


def parse_direction(value):
    value = (value or "").strip().lower()
    if value not in DIRECTIONS:
        raise ValidationError("direction must be 'in' or 'out'")
    return value


def parse_window(value):
    m = _WINDOW_RE.match(value if isinstance(value, str) else "")
    if not m:
        raise ValidationError(f"invalid window {value!r}; use e.g. 30m, 24h, 7d")
    try:
        return timedelta(**{_UNITS[m.group(2).lower()]: int(m.group(1))})
    except OverflowError:
        raise ValidationError(f"window {value!r} is too large")


FIRST, LAST = datetime(1970, 1, 1, tzinfo=timezone.utc), datetime(9999, 12, 31, 23, 59, 59, 999000, timezone.utc)     # any time is within


def parse_time(value):
    """Parse an ISO-8601 timestamp or epoch (s/ms), from 1970 on. Empty means now. Returns aware UTC."""
    value = "" if value is None else str(value).strip()
    if not value:
        return datetime.now(timezone.utc)
    if re.fullmatch(r"\d{10,13}(\.\d+)?", value):      # epoch: 13 digits are milliseconds
        num = float(value)
        return datetime.fromtimestamp(num / 1000.0 if num > 1e11 else num, timezone.utc)
    iso = value.replace("Z", "+00:00").replace("z", "+00:00")
    # Trim sub-microsecond precision (Zeek/ES can emit nanoseconds).
    iso = re.sub(r"(\.\d{6})\d+", r"\1", iso)
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        raise ValidationError(f"invalid timestamp: {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    try:
        dt = dt.astimezone(timezone.utc)
    except OverflowError:                              # the year 0, or 10000, in UTC
        dt = datetime.min.replace(tzinfo=timezone.utc)
    if dt < FIRST:
        raise ValidationError(f"times are from 1970 to 9999, not {value!r}")
    return dt


def fmt_time(dt):
    """A datetime as answers write it; None for None."""
    return None if dt is None else dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


TIMES = ("before", "after")


def default_time(direction):
    """Inbound looks back from the anchor and outbound forward, unless told otherwise."""
    return "before" if direction == "in" else "after"


def parse_time_side(value, direction):
    """`time` of an expansion: "before" or "after" the anchor; blank: the direction's default."""
    value = (value or "").strip().lower() or default_time(direction)
    if value not in TIMES:
        raise ValidationError("time must be 'before' or 'after'")
    return value


def time_range(anchor, direction, window, time=None, last=None):
    """The window of an expansion: before the last time the host was reached, or after the first.
    `anchor` is the first; `last` the last, if the map reached the host more than once."""
    last = max(anchor, last or anchor)
    if (time or default_time(direction)) == "before":
        return (anchor - window if anchor - FIRST > window else FIRST), last
    return anchor, (last + window if LAST - last > window else LAST)


def clip(start, end, bounds):
    """[start, end] narrowed to the analyst's range `bounds` (lo, hi); None is an open end.
    The result is empty (start > end) when they don't overlap."""
    lo, hi = bounds
    return (max(start, lo) if lo else start), (min(end, hi) if hi else end)


ORDERS = ("top", "bottom", "bytes")


def by_volume(peer, count, volume):
    """The sort key of a peer in the "bytes" order (D52): the most bytes first, then those whose bytes the
    evidence doesn't give; the more connections first where that leaves it open."""
    return volume is None, -(volume or 0), -count, peer


PORTS_SHOWN = 5         # of each peer
SENSORS_SHOWN = 10
TOP_CANDIDATES = 1000   # peers each shard names for the most frequent ones, of which N are shown
PORTS_JUDGED = 50      # a client that used as many ports as this, or more, isn't an ordinary one


def ordinary(clients):
    """Those of a host's clients that do what the others do (D53), which a map may draw as one. `clients`:
    {address: (connections, bytes (None: not known), its connections' ports and protocols)}. Not one with
    under a quarter of the usual (median) connections, or over ten times the usual bytes, or that used a
    port or a protocol fewer than a tenth of them did."""
    users = Counter(x for _, _, used in clients.values() for x in set(used))
    known = [volume for _, volume, _ in clients.values() if volume is not None]
    count, volume = (median(v) if v else 0 for v in ([n for n, _, _ in clients.values()], known))
    return {ip for ip, (n, size, used) in clients.items()
            if n * 4 >= count and (size or 0) <= volume * 10 and len(set(used)) < PORTS_JUDGED
            and all(users[x] * 10 >= len(clients) for x in used)}


def parse_order(value):
    value = (value or "top").strip().lower()
    if value not in ORDERS:
        raise ValidationError("order must be 'top', 'bottom' or 'bytes'")
    return value


def parse_network(value):
    """Validate an exclude entry (IP or CIDR); returns canonical string."""
    if not isinstance(value, str) or "%" in value:   # no IPv6 scopes (see parse_ip)
        raise ValidationError(f"invalid IP/CIDR: {value!r}")
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise ValidationError(f"invalid IP/CIDR: {value!r}")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^(\*\.)?(?:{_LABEL}\.)*{_LABEL}$")


def parse_exclude(value):
    """An exclude entry: IP, CIDR, or domain name (optionally "*.suffix"); canonical string."""
    if not isinstance(value, str):
        raise ValidationError(f"invalid IP, CIDR or domain name: {value!r}")
    try:
        return parse_network(value)
    except ValidationError:
        pass
    raw = value.strip()
    name = raw.lower().rstrip(".")
    # A name whose last label is a number is a mistyped address, not a domain.
    if len(name) > 253 or not _DOMAIN_RE.match(name) or name.rsplit(".", 1)[-1].isdigit():
        raise ValidationError(f"invalid IP, CIDR or domain name: {raw!r}")
    if name.startswith("*.") and "." not in name[2:]:
        raise ValidationError("a wildcard needs at least two labels, e.g. *.example.com")
    return name


def is_domain(entry):
    """True for a domain-name exclude entry, False for an IP/CIDR."""
    try:
        ipaddress.ip_network(entry, strict=False)
        return False
    except ValueError:
        return True


def peer_fields(cfg, direction):
    """(field matching the host, field holding the peer)."""
    return (cfg.f_dst, cfg.f_src) if direction == "in" else (cfg.f_src, cfg.f_dst)


def refused_records(cfg):
    """The clause for refused connections (Zeek's REJ). A match query finds the value whether the
    field is mapped as keyword or as text."""
    return {"match": {cfg.f_conn_state: "REJ"}}


def bytes_each_way(cfg):
    """The fields holding the client's and the server's bytes: TB_FIELD_BYTES when it names two."""
    return tuple(cfg.f_bytes) if len(cfg.f_bytes) == 2 else (None, None)


class Clause(NamedTuple):
    """What the analyst's filters add to a query (backends/elastic.py)."""
    query: dict
    refused: bool = False       # whether refused connections may show


_AS_IPV6 = ipaddress.ip_network("::ffff:0:0/96")


def es_network(field, network):
    """The addresses of `network` (CIDR notation) and of its family only. Elasticsearch keeps every address as an
    IPv6 one, so ::/0 takes in IPv4, too."""
    clause, network = {"term": {field: str(network)}}, ipaddress.ip_network(network)
    if network.version == 4 or not network.overlaps(_AS_IPV6):
        return clause
    return {"bool": {"filter": [clause], "must_not": [{"term": {field: "0.0.0.0/0"}}]}}


def es_filter(cfg, ip, direction, start, end, exclude, peers=None, scope=None):
    """The records a query counts: the host's (every host's if `ip` is None). `scope`: a Clause
    they must also match (the analyst's filters), or None."""
    match_field, peer_field = peer_fields(cfg, direction)
    filters = [{"range": {cfg.f_ts: {"gte": fmt_time(start), "lte": fmt_time(end),
                                     "format": "strict_date_optional_time"}}}]
    if ip is not None:
        filters.insert(0, {"term": {match_field: ip}})
    if cfg.datasets:
        filters.append({"terms": {cfg.f_dataset: cfg.datasets}})
    if peers is not None:
        filters.append({"terms": {peer_field: list(peers)}})
    if scope is not None:
        filters.append(scope.query)
    # The addresses as one clause, as Elasticsearch may refuse more than 1,024 (D57). A network takes a clause of
    # its own.
    addresses = [e for e in exclude if "/" not in e]
    must_not = [{"terms": {peer_field: addresses}}] if addresses else []
    must_not += [es_network(peer_field, e) for e in exclude if "/" in e]
    if cfg.f_conn_state and not (scope and scope.refused):     # a single port scan would swamp the map
        must_not.append(refused_records(cfg))
    return {"bool": {"filter": filters, "must_not": must_not}}


def _aggs_only(query, aggs):
    """A search that returns only aggregations."""
    return {"size": 0, "track_total_hits": False, "query": query, "aggs": aggs}


def _detail_aggs(cfg, ports=PORTS_SHOWN):
    aggs = {
        "first_seen": {"min": {"field": cfg.f_ts}},
        "last_seen": {"max": {"field": cfg.f_ts}},
        "ports": {"terms": {"field": cfg.f_dport, "size": ports}},
        **_byte_sums(cfg),
    }
    if cfg.f_service:
        aggs["protocols"] = _protocol_aggs(cfg, 20)
    if cfg.f_sensor:
        aggs["sensors"] = {"terms": {"field": cfg.f_sensor, "size": SENSORS_SHOWN}}
    return aggs


def _byte_sums(cfg):
    return {f"bytes{i}": {"sum": {"field": f}} for i, f in enumerate(cfg.f_bytes)}


def _protocol_aggs(cfg, size):
    """The protocols Zeek recognized; records where it named none ("") are told apart by their
    transport: ICMP, or unknown. Without Zeek's names (TB_FIELD_SERVICE=), the transports only."""
    transports = {"terms": {"field": cfg.f_proto, "size": 5}}
    if not cfg.f_service:
        return transports
    return {"terms": {"field": cfg.f_service, "size": size, "missing": ""}, "aggs": {"transports": transports}}


def es_protocols_body(cfg, start, end, scope=None):
    """How many records name each protocol in [start, end], every host's (D20)."""
    return _aggs_only(es_filter(cfg, None, "out", start, end, [], scope=scope), {"protocols": _protocol_aggs(cfg, 500)})


def es_top_body(cfg, ip, direction, start, end, many, exclude, scope=None, peers=None):
    """The peers with the most records, `many` of them, and how many there are, about. Each shard names its own first
    `many`, so a count may be short; with `peers` (at most `many`), only theirs, which every shard then gives in full."""
    _, peer_field = peer_fields(cfg, direction)
    aggs = {"peers": {"terms": {"field": peer_field, "size": many, "shard_size": many, "order": {"_count": "desc"}}}}
    if peers is None:
        aggs["distinct"] = {"cardinality": {"field": peer_field, "precision_threshold": 40000}}
    return _aggs_only(es_filter(cfg, ip, direction, start, end, exclude, peers=peers, scope=scope), aggs)


def es_scan_body(cfg, ip, direction, start, end, exclude, page_size, after=None, scope=None, volumes=False):
    """One page of an exact per-peer count scan (composite aggregation); with `volumes`, their bytes too."""
    _, peer_field = peer_fields(cfg, direction)
    comp = {"size": page_size, "sources": [{"peer": {"terms": {"field": peer_field}}}]}
    if after:
        comp["after"] = after
    return _aggs_only(es_filter(cfg, ip, direction, start, end, exclude, scope=scope), {
        "scan": {"composite": comp, **({"aggs": _byte_sums(cfg)} if volumes and cfg.f_bytes else {})}})


def es_details_body(cfg, ip, direction, start, end, peers, exclude, scope=None, ports=PORTS_SHOWN):
    """Details (first/last seen, ports) for an explicit list of peers."""
    _, peer_field = peer_fields(cfg, direction)
    return _aggs_only(es_filter(cfg, ip, direction, start, end, exclude, peers=peers, scope=scope), {
        "peers": {"terms": {"field": peer_field, "size": max(len(peers), 1)}, "aggs": _detail_aggs(cfg, ports)}})


def es_flows_body(cfg, src, dst, start, end, offset, size, scope=None):
    """One page of the flows src -> dst that started within [start, end], oldest first; those of the same time by their
    ports and Zeek's ID, so that no page repeats or skips one."""
    then = [(cfg.f_sport, "long"), (cfg.f_dport, "long")] + ([(cfg.f_uid, "keyword")] if cfg.f_uid else [])
    return {
        "from": offset,
        "size": size,
        "track_total_hits": True,
        "sort": [{cfg.f_ts: "asc"}, *({f: {"order": "asc", "unmapped_type": kind}} for f, kind in then)],
        "_source": False,
        "fields": [{"field": cfg.f_ts, "format": "strict_date_optional_time"}, cfg.f_sport,
                   cfg.f_dport, cfg.f_proto, cfg.f_duration, *cfg.f_packets, *cfg.f_bytes,
                   *([cfg.f_service] if cfg.f_service else []),
                   *([cfg.f_conn_state] if cfg.f_conn_state else []),
                   *([cfg.f_community_id] if cfg.f_community_id else []),
                   *([cfg.f_sensor] if cfg.f_sensor else [])],
        "query": es_filter(cfg, src, "out", start, end, [], peers=[dst], scope=scope),
    }


ACTIVITY_PAIRS = 250     # connections asked about in one search: the clauses and buckets Elasticsearch allows


def es_activity_body(cfg, edges, width, scope=None):
    """How many flows of each connection [(src, dst, first, last), ...] started in each `width` seconds, counted
    from 1970, of those that started in [first, last]."""
    def time(t):
        return fmt_time(datetime.fromtimestamp(t, timezone.utc))
    query = es_filter(cfg, None, "out", datetime.fromtimestamp(min(e[2] for e in edges), timezone.utc),
                      datetime.fromtimestamp(max(e[3] for e in edges), timezone.utc), [], scope=scope)
    query["bool"]["filter"].append({"bool": {"minimum_should_match": 1, "should": [{"bool": {"filter": [
        {"term": {cfg.f_src: src}}, {"term": {cfg.f_dst: dst}},
        {"range": {cfg.f_ts: {"gte": time(lo), "lte": time(hi), "format": "strict_date_optional_time"}}}]}}
        for src, dst, lo, hi in edges]}})
    return _aggs_only(query, {"src": {"terms": {"field": cfg.f_src, "size": len({e[0] for e in edges})}, "aggs": {
        "dst": {"terms": {"field": cfg.f_dst, "size": len({e[1] for e in edges})}, "aggs": {
            "times": {"date_histogram": {"field": cfg.f_ts, "fixed_interval": f"{width}s", "min_doc_count": 1}}}}}}})


def es_nothing_body(cfg, ip, direction, start, end, exclude, scope=None):
    """What there is of a host whose peers search found nobody (D48): when it was seen at all, how many
    peers it has without the filters and the exclude list, the other way, and refused, and when it had
    peers this way at any time."""
    other = "out" if direction == "in" else "in"
    span = {"first": {"min": {"field": cfg.f_ts}}, "last": {"max": {"field": cfg.f_ts}}}

    def peers(way, exclude, scope):
        return {"filter": es_filter(cfg, ip, way, start, end, exclude, scope=scope),
                "aggs": {"peers": {"cardinality": {"field": peer_fields(cfg, way)[1]}}}}
    aggs = {"seen": {"filter": {"match_all": {}}, "aggs": span},
            "hidden": peers(direction, [], None), "other_way": peers(other, exclude, scope),
            "this_way": {"filter": es_filter(cfg, ip, direction, FIRST, LAST, exclude, scope=scope), "aggs": span}}
    if cfg.f_conn_state:
        aggs["stopped"] = peers(direction, [], Clause(refused_records(cfg), True))
    return _aggs_only({"bool": {
        "minimum_should_match": 1, "should": [{"term": {cfg.f_src: ip}}, {"term": {cfg.f_dst: ip}}],
        "filter": [{"terms": {cfg.f_dataset: cfg.datasets}}] if cfg.datasets else []}}, aggs)


DNS_ADDRESSES = 1000   # addresses per domain entry from Zeek's DNS records


def es_dns_body(cfg, entries):
    """The addresses each domain entry ("name" or "*.suffix", subdomains only) resolved to in
    the sensors' DNS records, with when each was first and last seen: one request for all."""
    def match(entry):
        kind = "wildcard" if entry.startswith("*.") else "term"
        return {kind: {cfg.f_dns_query: {"value": entry, "case_insensitive": True}}}
    filters = [{"exists": {"field": cfg.f_dns_ip}}]
    if cfg.dns_datasets:
        filters.append({"terms": {cfg.f_dataset: cfg.dns_datasets}})
    return _aggs_only({"bool": {"filter": filters}}, {"entries": {
        "filters": {"filters": {e: match(e) for e in entries}},
        "aggs": {"ips": {"terms": {"field": cfg.f_dns_ip, "size": DNS_ADDRESSES},
                         "aggs": {"first": {"min": {"field": cfg.f_ts}}, "last": {"max": {"field": cfg.f_ts}}}}}}})


def _oql_value(ip):
    # Values are already validated IPs; quote so IPv6 colons are not parsed as syntax.
    return '"' + ip + '"'


def _oql_time(cfg, since, until):
    """' AND @timestamp:[since TO until]', open ends as *; empty when there are no limits."""
    if not cfg.pivot_time_clause or (since is None and until is None):
        return ""
    since, until = (f'"{fmt_time(t)}"' if t else "*" for t in (since, until))
    return f" AND {cfg.f_ts}:[{since} TO {until}]"


def soc_pivot_query(cfg, a, b, until=None, since=None):
    """OQL for every conversation between a and b (either direction), optionally limited to
    [since, until]."""
    s, d = cfg.f_src, cfg.f_dst
    q = (f"(({s}:{_oql_value(a)} AND {d}:{_oql_value(b)}) OR "
         f"({s}:{_oql_value(b)} AND {d}:{_oql_value(a)}))")
    q += _oql_time(cfg, since, until)
    q += f" | groupby {s} {d} {cfg.f_dport}"
    return q


def soc_host_query(cfg, ip, since=None, until=None):
    v = _oql_value(ip)
    return (f"({cfg.f_src}:{v} OR {cfg.f_dst}:{v}){_oql_time(cfg, since, until)}"
            f" | groupby {cfg.f_src} {cfg.f_dst} {cfg.f_dport}")


def soc_url(cfg, query):
    return cfg.soc_url + cfg.soc_path.replace("{query}", quote(query, safe=""))


_ES_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,512}$")


def parse_es_id(value):
    """An Elasticsearch document ID, as Security Onion generates them."""
    if not isinstance(value, str) or not _ES_ID_RE.match(value):
        raise ValidationError(f"invalid document ID: {value!r}")
    return value


def soc_pcap_url(cfg, doc_id, start):
    """SOC's own PCAP action for a connection log: SOC has the sensor extract the packets."""
    return f"{cfg.soc_url}/joblookup?" + urlencode({"esid": doc_id, "time": start})
