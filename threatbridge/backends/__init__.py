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
from .case import CaseBackend
from .case_files import MAX_CLOCKS, MAX_UNREAD
from .common import BackendError, Networks, NotAll, Scope
from .demo import DemoBackend
from .elastic import ES_MAX_RESULTS, ElasticBackend

__all__ = ["ES_MAX_RESULTS", "MAX_CLOCKS", "MAX_UNREAD", "BackendError", "CaseBackend", "DemoBackend", "ElasticBackend",
           "Networks", "NotAll", "Scope", "make_backend"]


def make_backend(cfg):
    if cfg.backend == "case":
        return CaseBackend(cfg)
    if cfg.backend == "demo":
        return DemoBackend(cfg)
    if cfg.backend == "elastic":
        return ElasticBackend(cfg)
    raise ValueError(f"unknown backend {cfg.backend!r}")
