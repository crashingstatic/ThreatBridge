"""Every bound a request is held to, besides max_window, max_limit and max_filters (D20)."""
from .. import compromised, filters, history, sessions
from ..backends import ES_MAX_RESULTS, MAX_CLOCKS, MAX_UNREAD
from ..excludes import MAX_EXCLUDES

MAX_HOPS = 20
MAX_FLOW_PAGE = 500
PATHS_PER_PAIR = 10    # attack paths between compromised hosts: a preview per pair
MAX_BODY = 16 * 2**20  # bytes of a request: 10,000 marked hosts and 10,000 flows with a full note each are 12.5
MAX_EDGES = 20_000     # connections a map may send (suspect connections, exports)
MAX_WITHIN = 100_000   # intervals a flow list may be limited to (a kept connection's "within")
MAX_EXPORT = 200_000   # flows in an export
MAX_BINS = 500         # stretches of time /api/activity divides the connections' time into
MAX_CONTACTS = 1000    # inside hosts listed as having talked to an address (ATK-11)
MAX_CONTACT_CONNECTIONS = 500  # of theirs drawn at once: a /8 is thousands
MAX_FLAGGED = 10_000   # beacons, and pairs with long flows, listed at once (ATK-12)
MAX_MACHINES = 5000    # hosts asked about at once (ING-9)
MAX_PCAPS = 2          # packet downloads at once: each holds a thread for as long as the sensor takes (D58)


def told(cfg):
    """The limits, as /api/config tells them."""
    return {
        "hops": MAX_HOPS, "threat_line_hosts": cfg.threat_max_hosts, "paths": cfg.max_paths,
        "paths_per_pair": PATHS_PER_PAIR, "flow_page": MAX_FLOW_PAGE,
        "connection_flows": ES_MAX_RESULTS if cfg.backend == "elastic" else None,
        "filter_length": filters.MAX_LENGTH, "filter_depth": filters.MAX_DEPTH, "edges": MAX_EDGES,
        "within": MAX_WITHIN, "export_flows": MAX_EXPORT, "marks": compromised.MAX_MARKS,
        "note": compromised.MAX_NOTE, "saved_maps": sessions.MAX_SESSIONS, "map_bytes": sessions.MAX_BYTES,
        "map_name": sessions.MAX_NAME, "contacts": MAX_CONTACTS, "contact_connections": MAX_CONTACT_CONNECTIONS,
        "excludes": MAX_EXCLUDES, "changes": history.MAX_CHANGES, "body": MAX_BODY, "flagged": MAX_FLAGGED,
        "machines": MAX_MACHINES, "unread": MAX_UNREAD, "clocks": MAX_CLOCKS, "pcaps": MAX_PCAPS}
