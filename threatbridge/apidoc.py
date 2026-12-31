"""The API described for programs (D21): the shape of every request and response as a pydantic
model, put together with the app's routes into an OpenAPI 3.1 document. Only for writing and
testing that document: the service serves the file this writes and never imports this module,
so it runs without pydantic.

    python -m threatbridge.apidoc        # writes threatbridge/openapi.json
"""
import json
import os
import tempfile
from dataclasses import dataclass
from typing import Annotated, Any, Literal, Optional, Union, get_args

from pydantic import BaseModel, ConfigDict, Field, create_model
from pydantic.json_schema import GenerateJsonSchema, models_json_schema

from . import history
from .app import create_app
from .backends import DemoBackend
from .config import Config as Settings
from .web.about import API_VERSION, OPENAPI


class _Schema(GenerateJsonSchema):
    """JSON Schema without pydantic's titles and defaults: the descriptions say what a default is."""

    def field_title_should_be_set(self, schema):
        return False

    def default_schema(self, schema):
        return self.generate_inner(schema["schema"])


class Shape(BaseModel):
    """An object with exactly the fields listed (no others allowed)."""
    model_config = ConfigDict(extra="forbid")


def example(doc):
    return ConfigDict(json_schema_extra={"examples": [doc]})


# ---- values ----------------------------------------------------------------------------------

Time = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")]   # as answers give it
Backend = Literal["elastic", "case", "demo"]
Direction = Literal["in", "out"]
TimeSide = Literal["before", "after"]
Order = Literal["top", "bottom", "bytes"]
Protocols = Annotated[list[str], Field(description=(
    "every protocol the flows carry, sorted: named as Zeek names its services (`dns`, `http`, `smb`, `ssl` "
    "for TLS, ...), plus `icmp`, and `unknown` for flows nothing identified. Security Onion gives Zeek's own; "
    "case files are identified from the payload, then by well-known port"))]
Ports = Annotated[list[int], Field(description="the most used destination ports, up to 5")]
Filters = Annotated[list[str], Field(description="filter expressions (D17), combined with AND")]
Value = Union[str, float]           # a query's parameter in a POST body: text or a number


# ---- status and settings ---------------------------------------------------------------------

class Error(Shape):
    """What went wrong; the status says what kind of error."""
    error: str = Field(description="e.g. invalid IP address: 'nope'")
    seconds: int = Field(None, description="/api/paths, with a 409: how long the search would take")
    there: "Session" = Field(None, description="/api/sessions, with a 409: the map saved under that name")


class Health(Shape):
    status: Literal["ok"]
    backend: Backend
    api_version: int = Field(description="the API version this server speaks (D20)")


class Limits(Shape):
    """Every bound a request is held to, besides max_window, max_limit and max_filters."""
    hops: int = Field(description="hops in a threat line or path")
    threat_line_hosts: int = Field(description="hosts a threat line reaches in each direction (TB_THREAT_MAX_HOSTS)")
    paths: int = Field(description="paths between two hosts (TB_MAX_PATHS)")
    paths_per_pair: int = Field(description="attack paths per pair of marked hosts, without src and dst")
    flow_page: int = Field(description="flows in one page of a connection's flow list")
    connection_flows: Optional[int] = Field(description=(
        "Security Onion: how far into a connection's flows a page can reach (offset + limit); null: no bound"))
    filter_length: int = Field(description="characters in a filter expression")
    filter_depth: int = Field(description="nested parentheses or NOTs in a filter expression")
    edges: int = Field(description="drawn connections sent to /api/edges, /api/suspect, /api/joining or /api/export")
    within: int = Field(description="intervals in a flow list's within")
    export_flows: int = Field(description="flows in an export")
    marks: int = Field(description="hosts, and flows, in a list of marks")
    note: int = Field(description="characters in a mark's note")
    saved_maps: int = Field(description="saved maps")
    map_bytes: int = Field(description="bytes in a saved map")
    map_name: int = Field(description="characters in a saved map's name")
    contacts: int = Field(description="inside hosts /api/contacts lists")
    contact_connections: int = Field(description="connections /api/contacts gives; a host whose own would be more is only listed")
    flagged: int = Field(description="beacons, and host pairs with long flows, /api/flagged lists at most")
    machines: int = Field(description="hosts POST /api/machines takes at once")
    excludes: int = Field(description="entries on the exclude list")
    changes: int = Field(description="changes /api/changes lists, the latest")
    body: int = Field(description="bytes in a request; a 413 if there are more")
    unread: int = Field(description="entries in the case's list of evidence that wasn't read")
    clocks: int = Field(description="sources in the case's list of clocks")
    pcaps: int = Field(description="packet downloads at once, whoever asked for them; a 503 for one more")


class FilterField(Shape):
    """A field a filter compares."""
    name: str
    kind: Literal["port", "count", "seconds", "address", "transport", "time"] = Field(
        description="what its values are (see kinds)")
    comparisons: list[Literal["==", "!=", "<", ">", "<=", ">="]]
    ranges: bool = Field(description="whether it takes a range, a-b")
    either_end: bool = Field(description="whether it tests both ends of a flow (port, host)")


class FilterKinds(Shape):
    """What each kind of value is."""
    port: str
    count: str
    seconds: str
    address: str
    transport: str
    time: str


class FilterOperators(Shape):
    """How each operator is spelt."""
    not_: list[str] = Field(alias="not")
    and_: list[str] = Field(alias="and")
    or_: list[str] = Field(alias="or")


class FilterVocabulary(Shape):
    """The filter language (D17), taken from the parser itself."""
    fields: list[FilterField]
    kinds: FilterKinds
    operators: FilterOperators
    protocols: list[str] = Field(description=(
        "the protocol names, as the map shows them; any other Zeek service in capitals works too"))
    flags: dict[str, str] = Field(description="the words that stand for a setting's test, each with what it tests")
    grammar: str = Field(description="the grammar, in EBNF")


class NotRead(Shape):
    """A file or folder that wasn't read, or a part of a file."""
    file: str
    reason: str = Field(description='why, or what was left out: "damaged part(s), 1,204 bytes, skipped"')
    count: Optional[int] = Field(description="how many of what the reason names; null: nothing to count")
    whole: bool = Field(description="whether nothing of it was read")


class Unread(Shape):
    """What of the evidence wasn't read (D39)."""
    files: int = Field(description="files and folders not read at all")
    in_part: int = Field(description="files read in part")
    total: int = Field(description="entries, of which the list has the first (limits.unread)")
    list_: list[NotRead] = Field(alias="list")


class Clock(Shape):
    """A source of evidence, which has one clock, and what is known of that clock."""
    name: str = Field(description="the source's first file, or the NetFlow exporter")
    files: int
    group: int = Field(description="sources whose clocks could be compared have the same number")
    reference: bool = Field(description="whether the times of its group are this clock's")
    behind: Optional[float] = Field(description=(
        "seconds the clock was behind its group's reference, by the first of the connections they share; less "
        "than 0: ahead; null for a reference"))
    behind_last: Optional[float] = Field(description="the same by the last of them: a clock may run fast or slow")
    shared: int = Field(description="connections shared with the sources compared before it")
    agreeing: int = Field(description="how many of them agree on the difference")
    spread: Optional[float] = Field(description="seconds within which 19 of 20 of those agree")
    corrected: bool = Field(description="whether the source's times were corrected")


class Clocks(Shape):
    """The clocks behind the evidence (D42)."""
    tolerance: float = Field(description="seconds by which two times on a path may be the wrong way round")
    corrected: int = Field(description="sources whose times were corrected")
    groups: int = Field(description="1 if every clock could be compared with the others")
    total: int = Field(description="sources, of which the list has the first (limits.clocks)")
    list_: list[Clock] = Field(alias="list")


class CaseSummary(Shape):
    """The case's evidence."""
    flows: int = Field(description="not counting refused and denied ones")
    refused: int = Field(description="flows the other end refused, left out unless a filter says refused")
    denied: int = Field(description="flows a firewall or router denied, left out unless a filter says denied")
    hosts: int
    start: Optional[Time] = Field(description="the first flow's start; null for an empty case")
    end: Optional[Time] = Field(description="the last flow's start; null for an empty case")
    dns_names: int = Field(description="names in the evidence's DNS answers")
    leases: int = Field(description="DHCP holdings: who held which address when (D27)")
    dhcp_read_as_utc: list[str] = Field(description="Windows DHCP logs whose times, their server's local time, were "
                                                    "read as UTC because TB_DHCP_TIMEZONE isn't set")
    logons: int = Field(description="flows labelled with the account that made them, from Windows Security events (D28)")
    clocks: Clocks
    unread: Unread


class Directions(Shape):
    in_: str = Field(alias="in")
    out: str


class Config(Shape):
    """What a client needs to know about this server (D20)."""
    api_version: int = Field(description="the API version this server speaks")
    version: str = Field(description="ThreatBridge's own version, as released")
    limits: Limits
    filter: FilterVocabulary
    default_window: str = Field(description="a query's window when it gives none (TB_WINDOW)")
    max_window: str = Field(description="the longest window (TB_MAX_WINDOW)")
    default_limit: int = Field(description="peers per expansion when a query gives none (TB_LIMIT)")
    max_limit: int = Field(description="the most peers per expansion (TB_MAX_LIMIT); larger limits are capped")
    directions: Directions
    orders: list[Order]
    backend: Backend
    rare_scan_cap: int = Field(description="distinct peers the rarest scan looks at (TB_RARE_SCAN_CAP)")
    soc_pivots: bool = Field(description="whether SOC pivots and PCAP links apply (not for the case backend)")
    analysis: bool = Field(description="whether threat lines and paths are available (case backend)")
    threat_hops: int = Field(description="the default hop limit (TB_THREAT_HOPS)")
    suspects: bool = Field(description=(
        "whether marks hide what isn't on a line through them (POST /api/suspect; case backend)"))
    marks_poll: int = Field(description="seconds between the map's checks for other analysts' marks")
    protocol_names: dict[str, str] = Field(description=(
        'how the map names each protocol: {"ssl": "TLS", "krb": "Kerberos", ...}; others in capitals'))
    max_filters: int = Field(description="filters at once")
    live_dns: bool = Field(description="whether domain names on the exclude list are also looked up (TB_LIVE_DNS)")
    pcap_download: bool = Field(description="whether POST /api/pcap is available")
    internal_nets: list[str] = Field(description="the client's own networks: inside hosts (TB_INTERNAL_NETS)")
    contacts: bool = Field(description="whether /api/contacts is available (case backend)")
    flagged: bool = Field(description="whether /api/flagged is available (case backend)")
    beacon_score: float = Field(description="the score from which a scored group is a beacon (TB_BEACON_SCORE)")
    beacon_min: int = Field(description="the flows a beacon needs at least (TB_BEACON_MIN)")
    long_connection: float = Field(description="seconds from which a flow is long (TB_LONG_CONNECTION)")
    evidence: str = Field(description=(
        "a tag of the evidence: another for any other evidence file (by name and size), or another Security Onion"))
    case: Optional[CaseSummary] = Field(description="the case backend's evidence; otherwise null")


# ---- mapping connections ---------------------------------------------------------------------

class ProtocolCount(Shape):
    protocol: str = Field(description="Zeek's name, as in other answers")
    name: str = Field(description="what a filter writes")
    flows: int


class Answer(Shape):
    incomplete: list[str] = Field(description=(
        "what the answer lacks, as text: Elasticsearch searched only part of the records, or has no index or field of the name set (D58); "
        "always empty with the other backends"))


class ProtocolCounts(Answer):
    model_config = example({"start": None, "end": None, "protocols": [
        {"protocol": "smb", "name": "SMB", "flows": 4}, {"protocol": "ssl", "name": "TLS", "flows": 1}], "incomplete": []})
    start: Optional[Time] = Field(description="the start of the range counted; null: open")
    end: Optional[Time] = Field(description="its end; null: open")
    protocols: list[ProtocolCount] = Field(description="most flows first")


class Resolved(Shape):
    model_config = example({"ip": "10.0.0.9", "anchor": "2024-05-01T13:09:50.001Z"})
    ip: str
    anchor: Time = Field(description="the time the map starts from")


OPEN_FROM = ("case backend: the first moment of the time asked for at which one of its flows was open; later than "
             "first_seen when that flow was open already")
OPEN_TO = "case backend: the last such moment"
BYTES = "the bytes of its flows, both ways; null when none of them says"
SENSORS = "Security Onion: the sensors that recorded them, at most 10. Each counts what it saw: a flow that two saw counts twice"


class Peer(Shape):
    peer: str
    count: int = Field(description="its flows")
    first_seen: Optional[Time] = Field(description="when the first of them started")
    last_seen: Optional[Time] = Field(description="when the last of them started")
    open_from: Optional[Time] = Field(None, description=OPEN_FROM)
    open_to: Optional[Time] = Field(None, description=OPEN_TO)
    bytes: Optional[int] = Field(description=BYTES)
    ports: Ports
    protocols: Protocols
    sensors: list[str] = Field(None, description=SENSORS)
    ordinary: Optional[bool] = Field(description=(
        "with direction in and order top, whether this client does what the host's other clients here do (D53), so that a map may "
        "draw them as one: not if it has under a quarter of the usual (median) connections, over ten times the usual bytes, a port "
        "or a protocol that fewer than a tenth of them used, or a flow with a known account; else null"))
    outside: bool = Field(description="whether it is outside internal_nets")


class Beacon(Shape):
    src: str
    dst: str
    outside: bool = Field(description="whether dst is outside internal_nets")
    dport: Optional[int]
    proto: str
    flows: int
    first_seen: Time
    last_seen: Time
    interval: float = Field(description="the median seconds between the flows' starts")
    jitter: float = Field(description="the median absolute deviation of those intervals, as a share of interval")
    size_jitter: float = Field(description="the same for the flows' bytes, as a share of their median")
    score: float = Field(description="0 to 1: how regular the intervals and sizes are")


class LongPair(Shape):
    src: str
    dst: str
    outside: bool = Field(description="whether dst is outside internal_nets")
    flows: int = Field(description="its long flows")
    longest: float = Field(description="seconds")
    first_seen: Time = Field(description="the first long flow's start")
    last_seen: Time = Field(description="the last long flow's start")


class Flagged(Shape):
    model_config = example({
        "start": None, "end": None, "beacon_score": 0.8, "beacon_min": 10, "long_connection": 3600.0,
        "beacons": [{"src": "10.8.0.5", "dst": "198.51.100.9", "outside": True, "dport": 443, "proto": "tcp", "flows": 30,
                     "first_seen": "2024-05-01T13:23:20.000Z", "last_seen": "2024-05-01T13:52:21.000Z",
                     "interval": 60.012, "jitter": 0.0512, "size_jitter": 0.0, "score": 0.9462}],
        "beacons_total": 1,
        "long": [{"src": "10.8.0.6", "dst": "198.51.100.10", "outside": True, "flows": 1, "longest": 7250.0,
                  "first_seen": "2024-05-01T13:40:00.000Z", "last_seen": "2024-05-01T13:40:00.000Z"}],
        "long_total": 1, "truncated": False})
    start: Optional[Time] = Field(description="the time range; null: open")
    end: Optional[Time]
    beacon_score: float
    beacon_min: int
    long_connection: float = Field(description="seconds")
    beacons: list[Beacon] = Field(description=(
        "beacons active in the time range, those to outside addresses first, then best first; scored on all the "
        "case's flows, so filters don't change them"))
    beacons_total: int = Field(description="how many there are, listed or not")
    long: list[LongPair] = Field(description="host pairs with long flows open in the time range that pass the "
                                             "filters, those to outside addresses first, then the longest first")
    long_total: int = Field(description="how many there are, listed or not")
    truncated: bool = Field(description="whether either list stops at limit")


class Span(Shape):
    first: Time
    last: Time


class Nothing(Shape):
    """What there is of a host for which a search found no peers (D48)."""
    seen: Optional[Span] = Field(description=(
        "the first and last moment of its connections, either way, those that never got through too; null: the address is not in the evidence"))
    this_way: Optional[Span] = Field(description=(
        "the same of its connections in the direction asked for, at any time, with the filters and the exclude list; null: none"))
    hidden: int = Field(description="its peers in the time searched without the filters and the exclude list")
    stopped: int = Field(description="its peers in that time whose connections were refused or denied")
    other_way: int = Field(description="its peers in that time in the other direction, with the filters and the exclude list")


class Neighbors(Answer):
    model_config = example({
        "ip": "10.0.0.9", "direction": "in", "time": "before", "order": "top", "anchor": "2024-05-01T13:00:00.000Z",
        "start": "2024-04-30T13:00:00.000Z", "end": "2024-05-01T13:00:00.000Z",
        "peers": [{"peer": "10.0.0.5", "count": 1, "first_seen": "2024-05-01T12:10:00.000Z",
                   "last_seen": "2024-05-01T12:10:00.000Z", "open_from": "2024-05-01T12:10:00.000Z",
                   "open_to": "2024-05-01T12:10:00.001Z", "bytes": 120, "ports": [445], "protocols": ["smb"],
                   "ordinary": True, "outside": False}],
        "distinct_peers": 2, "truncated": False, "unknown_bytes": None, "nothing": None, "incomplete": []})
    ip: str
    direction: Direction
    time: TimeSide = Field(description="whether the window is before or after the anchor")
    order: Order
    anchor: Time
    start: Time = Field(description="the window's start; after end when the window and the time range don't overlap")
    end: Time
    peers: list[Peer]
    distinct_peers: Optional[int] = Field(description="Elasticsearch: an estimate where every peer isn't counted; null: it gave none")
    truncated: bool = Field(description=(
        "others may belong on the list. With order bottom or bytes: the scan of every peer stopped at rare_scan_cap of them. With "
        "order top: Elasticsearch did not name every peer that may have more flows than the last one listed"))
    unknown_bytes: Optional[int] = Field(description=(
        "with order bytes, how many of the distinct peers have no byte counts in the evidence: they come last; else null"))
    nothing: Optional[Nothing] = Field(description=(
        "why there are no peers; null when there are, when nothing was searched (start after end), or when "
        "Elasticsearch didn't answer this"))


class AccountLabel(Shape):
    """An account a Windows Security event ties to a flow (D28)."""
    account: str = Field(description="DOMAIN\\user, or user@REALM for Kerberos events")
    event: Literal[4624, 4648, 4768, 4769] = Field(description="the event ID that tells it")
    logon_type: Optional[int] = Field(description="4624: the logon type (3 network, 8 network cleartext, 10 remote)")
    time: Time = Field(description="the event's time")
    host: str = Field(description="the computer the event names: where it was logged, or the service's host")


SENT = "sent by src, which started the connection; null when the evidence doesn't say"
RECEIVED = "sent back by dst; null when the evidence doesn't say"
COMMUNITY_ID = ("the flow's Community ID (version 1, seed 0), as Zeek, Suricata and Arkime record it; null for "
                "ICMP and SCTP, whose type, code or ports the readers don't keep. Security Onion: the one Zeek "
                "recorded, if any")


class Flow(Shape):
    start: Time
    duration: Optional[float] = Field(description="seconds")
    sport: Optional[int]
    dport: Optional[int]
    proto: Optional[str]
    packets: Optional[int]
    bytes: Optional[int] = Field(description="both ways")
    bytes_sent: Optional[int] = Field(description=SENT)
    bytes_received: Optional[int] = Field(description=RECEIVED)
    protocols: Protocols
    state: Optional[Literal["refused", "denied"]] = Field(
        description="what stopped it: its other end refused it, or a firewall or router denied it. Such flows are "
                    "listed only with a filter that says refused or denied")
    community_id: Optional[str] = Field(description=COMMUNITY_ID)
    accounts: list[AccountLabel] = Field(None, description="case backend: the accounts that made it (D28)")
    sensor: str = Field(None, description="Security Onion: the sensor that recorded it")
    id: str = Field(None, description="Security Onion: the connection log's Elasticsearch ID, for POST /api/pcap")
    soc_pcap: str = Field(None, description="Security Onion: SOC's link that has the sensor extract the flow's packets")


class Flows(Answer):
    model_config = example({
        "src": "10.0.0.5", "dst": "10.0.0.9", "start": "2024-05-01T12:10:00.000Z",
        "end": "2024-05-01T12:10:00.000Z", "offset": 0, "total": 1,
        "flows": [{"start": "2024-05-01T12:10:00.000Z", "duration": 0.001, "sport": 50001, "dport": 445,
                   "proto": "tcp", "packets": 2, "bytes": 80, "bytes_sent": 40, "bytes_received": 40, "protocols": ["smb"], "state": None,
                   "community_id": "1:8MBOhLc7pAkGPTFKiKHeNLwIK0Q="}], "incomplete": []})
    src: str
    dst: str
    start: Time
    end: Time
    offset: int
    total: int = Field(description="the connection's flows in [start, end]")
    flows: list[Flow]


class Edge(Shape):
    """One connection, as the map draws it."""
    source: str
    target: str
    count: int = Field(description="its flows; 0 for none")
    first_seen: Optional[Time] = Field(description="when the first of them started; null for no flows")
    last_seen: Optional[Time] = Field(description="when the last of them started")
    open_from: Optional[Time] = Field(None, description=OPEN_FROM)
    open_to: Optional[Time] = Field(None, description=OPEN_TO)
    bytes: Optional[int] = Field(description=BYTES)
    ports: Ports
    protocols: Protocols
    sensors: list[str] = Field(None, description=SENSORS)


class EdgeAlone(Edge, Answer):
    pass


class EdgeOver(Edge):
    from_: Time = Field(alias="from", description="the time asked about")
    to: Time


class EdgesOver(Answer):
    edges: list[EdgeOver] = Field(description="one per connection sent, in that order")


class ActiveEdge(Shape):
    source: str
    target: str
    active: list[tuple[int, int]] = Field(description=(
        "[stretch, flows]: how many of its flows were open at some time in that stretch (Security Onion: started "
        "in it), stretches counted from 0; those without any are left out"))


class Activity(Answer):
    model_config = example({"start": "2024-05-01T12:00:00.000Z", "end": "2024-05-01T12:10:00.000Z", "seconds": 5,
                            "connections": [{"source": "203.0.113.66", "target": "10.0.0.5", "active": [[0, 1], [61, 2]]}], "incomplete": []})
    start: Optional[Time] = Field(description="when stretch 0 starts; null for no connections")
    end: Optional[Time] = Field(description="when the last stretch ends")
    seconds: Optional[int] = Field(description="how long each stretch is")
    connections: list[ActiveEdge] = Field(description="one per connection sent, in that order")


class ContactHost(Shape):
    ip: str
    flows: int = Field(description="its flows with the target, both ways")
    out: int = Field(description="those it opened")
    in_: int = Field(alias="in", description="those the target opened")
    first_seen: Time = Field(description="the first moment in the time range at which one of them was open")
    last_seen: Time = Field(description="the last such moment")
    peers: list[str] = Field(description="the target's addresses it exchanged flows with")


class Contacts(Shape):
    model_config = example({
        "target": "203.0.113.66", "kind": "address", "start": None, "end": None, "addresses": ["203.0.113.66"],
        "hosts": [{"ip": "10.0.0.5", "flows": 1, "out": 0, "in": 1, "first_seen": "2024-05-01T12:00:00.000Z",
                   "last_seen": "2024-05-01T12:00:00.001Z", "peers": ["203.0.113.66"]}],
        "distinct_hosts": 1, "truncated": False,
        "connections": [{"source": "203.0.113.66", "target": "10.0.0.5", "count": 1,
                         "first_seen": "2024-05-01T12:00:00.000Z", "last_seen": "2024-05-01T12:00:00.000Z",
                         "open_from": "2024-05-01T12:00:00.000Z", "open_to": "2024-05-01T12:00:00.001Z",
                         "bytes": 120, "ports": [443], "protocols": ["ssl"]}]})
    target: str = Field(description="the target as read: an address, a network, or a domain name")
    kind: Literal["address", "network", "domain"]
    start: Optional[Time] = Field(description="the time range searched; null: open")
    end: Optional[Time]
    addresses: list[str] = Field(description=(
        "the target's addresses some inside host exchanged flows with; for a domain, from the capture's DNS answers"))
    hosts: list[ContactHost] = Field(description="the inside hosts, earliest first, at most limits.contacts")
    distinct_hosts: int
    truncated: bool = Field(description="whether hosts stops at limits.contacts")
    connections: list[Edge] = Field(description="the connections of the first limit hosts, as the map draws them")


class CheckedFilter(Shape):
    model_config = example({"filter": "(SMB OR TLS) AND sport == 42000"})
    filter: str = Field(description="the expression's canonical form")


class Pivot(Shape):
    query: str = Field(description="the Dashboards filter, in OQL")
    url: str = Field(description="the Dashboards link")


class PcapRequest(Shape):
    id: str = Field(description="the flow's id, from its flow list")
    time: str = Field(description="the flow's start")


# ---- threat lines and paths ------------------------------------------------------------------

class LineNode(Shape):
    id: str
    role: Literal["selected", "up", "down", "both"] = Field(description="selected (a and b), up (earlier), down (later)")
    time: Time = Field(description="when the line reached it")
    hops: int = Field(description="how many hops it took")


class LineEdge(Edge):
    """A host pair's flows that fit the line."""
    role: Literal["selected", "up", "down"]
    within: list[tuple[Time, Time]] = Field(description="when they fit, to list them (POST /api/flows)")
    accounts: list[str] = Field(None, description="case backend with Windows events: the accounts on those flows (D28)")


class MadeWith(Shape):
    """The settings an answer was worked out with (D31)."""
    window: str
    hops: int
    range_from: Optional[Time]
    range_to: Optional[Time]
    filters: list[str]
    excludes: list[str] = Field(description="the shared exclude list then")
    marks: Optional[str] = Field(description="the version of the shared marks used (/api/compromised); null: the request's own")


class ThreatLine(Shape):
    a: str
    b: str
    nodes: list[LineNode]
    edges: list[LineEdge]
    truncated: bool = Field(description="a direction stopped at limits.threat_line_hosts hosts")
    made_with: MadeWith


class Hop(Shape):
    source: str = Field(description="the host the attacker moved from")
    target: str = Field(description="the host they moved to")
    time: Time = Field(description="the first moment the hop could be made at over this flow, given the hops before it")
    start: Time = Field(description="when the flow started: earlier than time if it was open already")
    called_back: bool = Field(description="the flow runs from target to source: target called source, a marked host "
                                          "(a reverse shell)")
    sport: Optional[int]
    dport: Optional[int]
    proto: str
    packets: Optional[int]
    bytes: Optional[int] = Field(description="both ways")
    bytes_sent: Optional[int] = Field(description=SENT)
    bytes_received: Optional[int] = Field(description=RECEIVED)
    protocols: Protocols
    accounts: list[str] = Field(None, description="case backend: the accounts that made this hop's flow (D28)")


class Path(Shape):
    """One chain of flows that proves the path."""
    hops: list[Hop]


class PathsBetween(Shape):
    src: str
    dst: str
    paths: list[Path] = Field(description="shortest first")
    truncated: bool = Field(description="there are more than listed")
    absent: list[str] = Field(description="those of the two hosts that are not in the evidence")
    made_with: MadeWith


class PairPaths(Shape):
    from_: str = Field(alias="from")
    to: str
    paths: list[Path] = Field(description="shortest first")
    truncated: bool = Field(description="there are more than listed")


class AttackPaths(Shape):
    pairs: list[PairPaths] = Field(description="each pair of marked hosts with a path between them")
    absent: list[str] = Field(description="the marked hosts that are not in the evidence")
    made_with: MadeWith


class DrawnEdge(Shape):
    """A connection on the map, with the span drawn: its open_from and open_to (Security Onion: its
    first_seen and last_seen)."""
    source: str
    target: str
    from_: str = Field(alias="from")
    to: str = Field(None, description="default from")


class OtherEdge(Shape):
    source: str
    target: str
    status: Literal["unaffected", "hidden"] = Field(description=(
        "unaffected: no marked host is in its part of the map (hosts joined by the connections sent); "
        "hidden: in a part with marks, it carries no marked or suspect flow"))


class KeptEdge(Edge):
    """A connection that carries marked or suspect flows: the counts, times, ports and protocols are
    those flows' only."""
    status: Literal["kept"]
    marked: int = Field(description="its marked flows")
    suspect: int = Field(description="its suspect flows")
    called_back: bool = Field(description="it is suspect only because its source called a marked host the attacker "
                                          "was on: they may control the source through it (a reverse shell)")
    within: list[tuple[Time, Time]] = Field(description="when they fit, to list them (POST /api/flows)")


class Suspects(Shape):
    edges: list[Union[KeptEdge, OtherEdge]] = Field(description="one per connection sent")
    made_with: MadeWith


class Joined(Shape):
    source: str
    target: str


class Joining(Shape):
    connections: list[Joined] = Field(description="those on an attack path, out of the ones sent")
    made_with: MadeWith


IN_BY = "when the attacker was in by"
ACTIVE_FROM = "when they were active on it from"
BY = "the name in the certificate of whoever made it (mutual TLS); null: unknown, as in local mode"


class ExportHost(Shape):
    ip: str
    time: Optional[Time] = Field(description=IN_BY + "; null: unknown")
    since: Optional[Time] = Field(description=ACTIVE_FROM + "; null: unknown")
    note: str
    count: int
    marked: Literal["direct", "flows", "both"] = Field(description="marked itself, through marked flows, or both")


class ExportFlow(Shape):
    start: Time
    end: Optional[Time]
    src: str
    sport: Optional[int]
    dst: str
    dport: Optional[int]
    proto: Optional[str]
    protocols: Protocols
    packets: Optional[int]
    bytes: Optional[int] = Field(description="both ways")
    bytes_sent: Optional[int] = Field(description=SENT)
    bytes_received: Optional[int] = Field(description=RECEIVED)
    community_id: Optional[str] = Field(description=COMMUNITY_ID)
    accounts: list[str] = Field(description="the accounts that made it (D28); empty when none is known")
    status: Literal["marked", "suspect"]


class Export(Shape):
    hosts: list[ExportHost] = Field(description="every marked host")
    flows: list[ExportFlow] = Field(description="each marked or suspect flow on the connections sent")
    truncated: bool = Field(description="there were more than limits.export_flows flows")
    made_with: MadeWith


# ---- shared lists ----------------------------------------------------------------------------

class Resolution(Shape):
    capture: list[str] = Field(description="addresses in DNS answers in the evidence (pcaps, or Security Onion's DNS records)")
    dns: list[str] = Field(description="addresses from a live lookup")
    error: Optional[str] = Field(description="what went wrong, if anything")


class Made(Shape):
    by: Optional[str] = Field(description=BY)
    at: Optional[Time] = Field(description="when; null: unknown")


class Excludes(Shape):
    entries: list[str]
    added: dict[str, Made] = Field(description="who added each entry, and when")
    resolved: dict[str, Resolution] = Field(description="for each domain name on the list")
    entry: str = Field(None, description="adding one: the entry as stored (CIDRs normalised, names lower-cased)")


class ExcludeEntry(Shape):
    entry: str = Field(description="an IP, a CIDR, a domain name or *.domain")


class HostMark(Made):
    ip: str
    time: Optional[Time] = Field(description=IN_BY + "; null: unknown")
    since: Optional[Time] = Field(description=ACTIVE_FROM + "; null: unknown")
    note: str


class FlowMark(Made):
    src: str
    dst: str
    start: Time = Field(description="to the millisecond, as flow lists show it")
    sport: int
    dport: int
    proto: str
    note: str


class MadeIn(Shape):
    by: Any = Field(None, description="as read back; ignored: the server says who made a mark")
    at: Any = Field(None, description="ignored too")


class HostMarkIn(MadeIn):
    ip: str
    time: Union[str, float, None] = Field(None, description=IN_BY + ": ISO-8601 or epoch; blank or null: unknown")
    since: Union[str, float, None] = Field(None, description=(
        ACTIVE_FROM + ": ISO-8601 or epoch; blank: unknown; left out or null: a host marked already keeps it"))
    note: Optional[str] = Field(None, description=("up to limits.note characters; left out or null: a host "
                                                   "marked already keeps its note"))


class FlowMarkIn(MadeIn):
    """A flow, as its connection's flow list gives it."""
    src: str
    dst: str
    start: Union[str, float] = Field(description="as the flow list shows it, to the millisecond")
    sport: int
    dport: int
    proto: str
    note: Optional[str] = Field(None, description=("up to limits.note characters; left out or null: a flow "
                                                   "marked already keeps its note"))


class Marks(Shape):
    """Marks to use instead of the shared ones (an opened map's own, D19)."""
    hosts: list[HostMarkIn] = None
    flows: list[FlowMarkIn] = None


class MarksToShare(Shape):
    """What is to replace every shared mark."""
    hosts: list[HostMarkIn]
    flows: list[FlowMarkIn]
    version: str = Field(description="that of the shared marks this replaces, as last read; 409 if they have changed since")


class HostToUnmark(Shape):
    ip: str


class MarkedHost(Shape):
    ip: str
    time: Optional[Time] = Field(description=(
        IN_BY + ": the earliest known of its own mark's time and its marked flows' starts; null: unknown. The searches "
        "use the latest of them, so that no mark hides how the attacker got there"))
    since: Optional[Time] = Field(description=(
        ACTIVE_FROM + ", as its own mark says, or the start of a marked flow before that; null: unknown"))
    note: str
    direct: bool = Field(description="it is marked itself")
    count: int = Field(description="its own mark, plus the marked flows it is an end of")


class MarksView(Shape):
    """The marks (D15), shared by every analyst."""
    model_config = example({
        "hosts": [{"ip": "10.0.0.20", "time": "2024-05-01T13:00:00.000Z", "since": None, "note": "EDR", "direct": True,
                   "count": 2}],
        "marked": [{"ip": "10.0.0.20", "time": "2024-05-01T13:00:00.000Z", "since": None, "note": "EDR", "by": "alice",
                    "at": "2024-05-03T09:14:07.000Z"}],
        "flows": [{"src": "10.0.0.9", "dst": "10.0.0.20", "start": "2024-05-01T13:20:00.000Z", "sport": 50001,
                   "dport": 3389, "proto": "tcp", "note": "", "by": "bob", "at": "2024-05-03T09:20:31.000Z"}],
        "version": "5f0c2a91d0e4b7c3"})
    hosts: list[MarkedHost] = Field(description=(
        "every marked host, those marked through a marked flow too, sorted by time, unknown first"))
    marked: list[HostMark] = Field(description="the hosts marked themselves")
    flows: list[FlowMark] = Field(description="the marked flows")
    version: str = Field(description="changes whenever the marks do; not when only who made one does")


# ---- saved maps ------------------------------------------------------------------------------

class Session(Shape):
    name: str
    saved: Time
    by: Optional[str] = Field(description=BY)


class Sessions(Shape):
    sessions: list[Session] = Field(description="the most recently saved first")


class SavedMap(Session):
    map: dict[str, Any] = Field(description="as it was saved; the map saves a MapDocument")


class SaveResult(Session):
    sessions: list[Session]


class AccountSummary(Shape):
    account: str
    flows: int = Field(description="the connection's flows it made")
    first_seen: Time
    last_seen: Time
    events: list[int] = Field(description="the event IDs that tell it")


class Accounts(Shape):
    model_config = example({"src": "10.0.0.5", "dst": "10.0.0.9", "start": "2024-05-01T12:00:00.000Z",
                            "end": "2024-05-01T13:00:00.000Z", "accounts": [
                                {"account": "CORP\\alice", "flows": 1, "first_seen": "2024-05-01T12:10:00.000Z",
                                 "last_seen": "2024-05-01T12:10:00.000Z", "events": [4624]}]})
    src: str
    dst: str
    start: Time
    end: Time
    accounts: list[AccountSummary] = Field(description="earliest first")


class Machine(Shape):
    """One machine's holding of an address (D27)."""
    mac: str
    name: Optional[str] = Field(description="its host name, if DHCP gave one")
    from_: Time = Field(alias="from")
    until: Optional[Time] = Field(description="null: no end seen")
    sources: list[str] = Field(description="the evidence files that tell it")


class MachinesOf(Shape):
    model_config = example({"ip": "10.0.0.5", "held_by": [
        {"mac": "00:11:22:33:44:55", "name": "WS-042", "from": "2024-05-01T12:00:00.000Z",
         "until": "2024-05-01T15:00:00.000Z", "sources": ["/cases/42/DhcpSrvLog-Wed.log"]}]})
    ip: str
    held_by: list[Machine] = Field(description="every holding overlapping the time range, oldest first")


class HostToAsk(Shape):
    ip: str
    time: Optional[str] = Field(None, description="the time to say which machine it was at; null: none")


class MachinesIn(Shape):
    hosts: list[HostToAsk]
    range_from: str = Field(None, description="the start of the time range machines are counted in")
    range_to: str = Field(None, description="its end")


class HostName(Shape):
    name: str = Field(description="as the evidence has it, so perhaps an attacker's choice; what doesn't print is escaped")
    source: Literal["hosts file", "DHCP", "DNS"] = Field(description="TB_HOSTS_FILE, or the evidence that gives it")


class HostMachine(Shape):
    ip: str
    time: Optional[Time]
    machine: Optional[Machine] = Field(description="the holding covering time; null if none is known")
    machines: int = Field(description="the machines that held the address in the time range")
    names: list[HostName] = Field(description="its names at time (null: at the end), best first; at most 10 (D47)")
    outside: bool = Field(description="whether it is outside internal_nets")
    excluded: bool = Field(description="whether an entry of the shared exclude list covers it")


class MachinesView(Shape):
    hosts: list[HostMachine]


class EvidenceFile(Shape):
    path: str = Field(description="as the case was built from it, absolute")
    size: int = Field(description="bytes, now (as built if missing)")
    modified: Time = Field(description="its modification time, now (as built if missing)")
    sha256: Optional[str] = Field(description="hex; null until hashed, or if missing")
    state: Literal["unchanged", "changed", "missing"] = Field(description=(
        "since the case was built: changed means the digest is of what the file holds now, not of what was "
        "read; missing means gone or unreadable"))


class EvidenceEstimate(Shape):
    """How long hashing the evidence files would take (D37)."""
    total: int = Field(description="bytes to hash")
    seconds: float = Field(description=(
        "the estimate, from reading and hashing a sample of the largest file; 0 when the digests are known and "
        "the files unchanged. Files still in the operating system's cache read faster, so it can be low"))


class Evidence(Shape):
    """The case's evidence files with their SHA-256 (D31)."""
    done: bool = Field(description="every file hashed; until then, ask again")
    hashed: int = Field(description="bytes hashed so far")
    total: int = Field(description="bytes to hash")
    left: Optional[float] = Field(description="seconds still to go at the rate so far; null until it can tell, 0 once done")
    files: list[EvidenceFile] = Field(description="by path; DHCP logs, Windows event logs and TB_HOSTS_FILE included")
    settings: dict[str, str] = Field(description="the settings the case was built with that change what it holds")


class MapToSave(Shape):
    name: str = Field(description="1 to limits.map_name printable characters")
    map: dict[str, Any] = Field(description="up to limits.map_bytes, kept as it is; the map saves a MapDocument")
    replaces: Time = Field(None, description=(
        "when the map to replace was saved, as last read. A map saved under that name at another time is a 409, with "
        "what is there"))


class MapToDelete(Shape):
    name: str
    saved: Time = Field(None, description="only the map saved then: a 409 if it has been saved again since")


class Change(Shape):
    at: Time
    by: Optional[str] = Field(description=BY)
    did: Literal[tuple(history.DID)] = Field(description=", ".join(f"{k}: {v}" for k, v in history.DID.items()))
    what: str = Field(description="what it was done to, as text")


class Changes(Shape):
    model_config = example({"changes": [
        {"at": "2024-05-03T09:14:07.000Z", "by": "alice", "did": "mark", "what": "10.0.0.20, in by 2024-05-01T13:00:00.000Z"}],
        "total": 1})
    changes: list[Change] = Field(description="the latest first, up to limits.changes")
    total: int


class Position(Shape):
    """In pixels. Over 1,000,000 from 0, it counts as none."""
    x: float
    y: float


class MapNode(Shape):
    """A host, where it was."""
    id: Annotated[str, Field(min_length=1)]
    position: Position = None
    pinned: bool = Field(None, description="dragged by the analyst: automatic Fit leaves it where it is (D29)")
    classes: list[str] = Field(None, description=(
        "the highlights (up, down, line-selected, faded, attack, attack-back, route, route-back), and other classes, "
        "which opening a map ignores"))
    anchor: str = Field(None, description="the first time a query reached it")
    last: str = Field(None, description="the last, if it was reached more than once")
    root: bool = None
    depth: float = None
    expandedIn: bool = None
    expandedOut: bool = None
    outside: bool = Field(None, description="whether it is outside internal_nets, as known when the map was saved")


class MapGroup(Shape):
    """A host's ordinary clients drawn as one (D53): those of the map's edges with client that lead to it, and that nothing
    else is known of. The hosts and edges themselves are in nodes and edges, the hosts without a position."""
    host: str = Field(description="the host they are clients of")
    outside: bool = Field(description="whether these are the outside addresses, or the inside ones")
    look: Literal["", "suspect", "suspect called-back"] = Field(description="how marks make their connections look")
    position: Position = None
    pinned: bool = Field(None, description="dragged by the analyst")


class MapEdge(Shape):
    """A connection, as drawn."""
    partial: bool = Field(None, description=(
        "whether it counts only the flows of a path or a threat line, not every one open from open_from to open_to"))
    within: list[tuple[str, str]] = Field(None, description="of a threat line's: when they fit it, if at several times")
    source: str
    target: str
    direction: Direction = None
    count: float = None
    bytes: float = None
    ports: list[int] = None
    protocols: list[str] = None
    sensors: list[str] = Field(None, description=SENSORS)
    classes: list[str] = None
    first_seen: str = None
    last_seen: str = None
    open_from: str = None
    open_to: str = None
    client: bool = Field(None, description="whether the source is an ordinary client of the target (peers.ordinary)")


class MapView(Shape):
    zoom: float
    pan: Position


class NodeData(Shape):
    anchor: str = Field(None, description="the first time a query reached it")
    last: str = Field(None, description="the last, if it was reached more than once")
    root: bool = None
    depth: float = None
    expandedIn: bool = None
    expandedOut: bool = None
    outside: bool = None


class MapQuery(Shape):
    """A query the map was built from, with the fields that query took."""
    op: Literal["root", "expand", "threatline", "routes", "contacts", "remove", "node", "edge"] = Field(description=(
        "node and edge: a version 1 map's hosts and connections, as converted"))
    ip: str = None
    ts: str = None
    direction: str = None
    time: str = None
    window: str = None
    limit: str = None
    order: str = None
    a: str = None
    b: str = None
    from_: str = Field(None, alias="from")
    to: str = None
    src: str = None
    dst: str = None
    src_time: str = None
    dst_time: str = None
    id: str = None
    source: str = None
    target: str = Field(None, description="edge: the responder; contacts: the address, network or domain name")
    incomplete: list[str] = Field(None, description="what its answer lacked, if anything (neighbors.incomplete)")
    anchor: Optional[str] = None
    last: Optional[str] = None
    data: NodeData = None


Setting = Literal["ip", "ts", "direction", "window", "range-from", "range-to", "order", "limit", "route-src",
                  "route-src-time", "route-dst", "route-dst-time"]


class MapDocument(Shape):
    """A saved map (D19, D22): its hosts where they were, its connections with their counts as drawn,
    the highlights (classes), the view, the toolbar, the filters, its own marks and the queries it was
    built from, in order. The map reads only what it understands and leaves out what is malformed."""
    version: Literal[1, 2] = Field(description="1: saved before filters and marks; it has no filters, marks or queries")
    iocTime: Optional[str] = Field(None, description="the IOC host's anchor")
    settings: dict[Setting, str] = Field(None, description="the toolbar and the paths form: each field's text, by its element id")
    nodes: list[MapNode]
    edges: list[MapEdge]
    groups: list[MapGroup] = None
    view: MapView = None
    filters: list[str] = None
    marks: Marks = None
    queries: list[MapQuery] = Field(None, description="in order, to run again with other filters")
    evidence: str = Field(None, description="the evidence it was made from (config.evidence)")


# ---- query parameters ------------------------------------------------------------------------

RangeFrom = Annotated[str, Field(description="the start of the analyst's time range: only flows open in it count (Security Onion: that started in it)")]
RangeTo = Annotated[str, Field(description="the end of the analyst's time range")]
Filter = Annotated[list[str], Field(description="a filter expression (D17); repeat for several, combined with AND")]
Window = Annotated[str, Field(pattern=r"^\s*\d+\s*[smhdwSMHDW]\s*$", description=(
    "per hop: a number and a unit (s, m, h, d, w), at most max_window; default default_window"))]
Hops = Annotated[int, Field(description="the hop limit, 1 to limits.hops; default threat_hops")]
From = Annotated[str, Field(alias="from", description="the start of the span whose flows are wanted")]
To = Annotated[str, Field(description="its end; default from")]


class ProtocolsQuery(BaseModel):
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class ResolveQuery(BaseModel):
    ip: str = Field(description="an IP address")
    ts: str = Field(None, description="the IOC time; blank: see direction")
    direction: Direction = Field(None, description=(
        "with no ts, in (the default) looks back from the end of what can be shown and out forward from its "
        "start: the time range, then the case's data, else now"))
    range_from: RangeFrom = None
    range_to: RangeTo = None


class NeighborsQuery(BaseModel):
    ip: str = Field(description="the host")
    direction: Direction = Field(None, description="in (the default): who connected to it; out: who it connected to")
    time: TimeSide = Field(None, description=(
        "before or after the anchor; blank: before for in, after for out"))
    ts: str = Field(None, description="the anchor, the first time the host was reached; blank: the end "
                                      "of what can be shown (before) or its start (after), as /api/resolve says")
    ts_last: str = Field(None, description="the last time it was reached, if there were several: the window before "
                                           "ends then, the window after runs on from it")
    window: Window = None
    limit: int = Field(None, description="peers to return, 1 to max_limit (larger values are capped); default default_limit")
    order: Order = Field(None, description=(
        "top (most connections, the default), bottom (rarest) or bytes (most bytes, both ways)"))
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class FlowsQuery(BaseModel):
    src: str = Field(description="the initiator")
    dst: str = Field(description="the responder")
    from_: From
    to: To = None
    offset: int = Field(None, description="default 0")
    limit: int = Field(None, description="1 to limits.flow_page, default 50")
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class EdgeQuery(BaseModel):
    src: str = Field(description="the initiator")
    dst: str = Field(description="the responder")
    from_: From
    to: To = None
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class ContactsQuery(BaseModel):
    target: str = Field(description=(
        "an IP address, a network (CIDR), or a domain name (also *.suffix), which stands for the addresses the "
        "capture's DNS answers gave it"))
    limit: int = Field(None, description=(
        "hosts whose connections are returned, 1 to max_limit; default default_limit. hosts lists them all"))
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class AccountsQuery(BaseModel):
    src: str = Field(description="the initiator")
    dst: str = Field(description="the responder")
    from_: From
    to: To = None
    range_from: RangeFrom = None
    range_to: RangeTo = None


class MachinesQuery(BaseModel):
    ip: str = Field(description="an IP address")
    range_from: RangeFrom = None
    range_to: RangeTo = None


class FlaggedQuery(BaseModel):
    limit: int = Field(None, description="the most of each list, 1 to limits.flagged; default 100")
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class FilterQuery(BaseModel):
    filter: str = Field(description="the expression")


class PivotQuery(BaseModel):
    a: str = Field(description="a host")
    b: str = Field(None, description="the other host: every conversation between the two, either direction")
    until: str = Field(None, description="with b: the IOC time; the query ends there")
    range_from: RangeFrom = None
    range_to: RangeTo = None


class ThreatLineQuery(BaseModel):
    a: str = Field(description="the conversation's initiator")
    b: str = Field(description="its responder")
    from_: Annotated[str, Field(alias="from", description="the conversation's first flow")]
    to: Annotated[str, Field(description="its last flow; default from")] = None
    window: Window = None
    hops: Hops = None
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class PathsQuery(BaseModel):
    src: str = Field(None, description="from this host; with neither src nor dst, the paths between the marked hosts")
    dst: str = Field(None, description="to this host")
    src_time: str = Field(None, description="when the attacker was active on src from: the first hop leaves it then or later")
    dst_time: str = Field(None, description="when the attacker was in on dst by: the path reaches it by then")
    go_on: Literal["true", "false"] = Field(None, description="search even if it will take more than 5 minutes (a 409 otherwise)")
    window: Window = None
    hops: Hops = None
    range_from: RangeFrom = None
    range_to: RangeTo = None
    filter: Filter = None


class SessionsQuery(BaseModel):
    name: str = Field(None, description="a saved map's name: that map")


class MarkedQuery(Shape):
    """The connections drawn, and the query's other parameters (text or numbers)."""
    edges: list[DrawnEdge] = Field(description="up to limits.edges")
    window: Value = None
    hops: Value = None
    range_from: Value = None
    range_to: Value = None
    filters: Filters = None
    marks: Marks = None


class EdgesQuery(Shape):
    """Connections, each with the time to ask about."""
    edges: list[DrawnEdge] = Field(description="up to limits.edges")
    range_from: Value = None
    range_to: Value = None
    filters: Filters = None
    marks: Marks = None


class ActiveSpan(DrawnEdge):
    within: list[tuple[str, str]] = Field(None, description=(
        "intervals [from, to] from POST /api/suspect, to count only a kept connection's marked and suspect flows; "
        "up to limits.within in all; only a case has them"))


class ActivityQuery(EdgesQuery):
    edges: list[ActiveSpan] = Field(description="up to limits.edges")
    bins: Union[int, str] = Field(None, description="the most stretches to divide the time into, 2 to 500; default 120")


# ---- the endpoints ---------------------------------------------------------------------------

PCAP = "application/vnd.tcpdump.pcap"


@dataclass(frozen=True)
class Endpoint:
    """What one view (by its name in the app) takes and answers. A view serving GET and POST
    takes `query` as parameters, and in a POST as a JSON object with filters and marks."""
    summary: str
    ok: Any                     # a model, a Union of models, or (media type, schema)
    query: type = None
    body: type = None           # a write's JSON body
    errors: tuple = ()
    description: str = None
    post_extra: dict = None     # the POST form's other fields: {name: (type, Field)}


ENDPOINTS = {
    "about.healthz": Endpoint("Is the service up", Health),
    "about.config": Endpoint("What a client needs to know about this server (D20)", Config),
    "about.openapi": Endpoint("This document", ("application/json", {"type": "object"})),
    "about.in_protocols": Endpoint(
        "How many flows carry each protocol in a time range (D20)", ProtocolCounts, ProtocolsQuery,
        errors=(400, 500, 502), description=(
            "Of the flows open in the time range that pass the filters. Without a time range: a "
            "case's whole span; Security Onion's last max_window. A Security Onion record naming several "
            "protocols counts for each.")),
    "hosts.resolve": Endpoint("Check an IP and settle the anchor time a map starts from", Resolved, ResolveQuery,
                            errors=(400,)),
    "hosts.contacts": Endpoint(
        "The inside hosts that talked to an address, a network or a domain name (ATK-11)", Contacts,
        ContactsQuery, errors=(400, 500, 501), description=(
            "Every inside host (internal_nets) that exchanged flows with the target in either direction, in the "
            "time range (the whole case without one), with its flows passing the filters. Hosts on the exclude "
            "list, and the target's own addresses, are left out. Case backend only.")),
    "connections.accounts": Endpoint(
        "The accounts that made a connection's flows (D28)", Accounts, AccountsQuery, errors=(400, 501), description=(
            "From Windows Security events 4624, 4648, 4768 and 4769 matched to the flows src -> dst that were "
            "open in [from, to]. Case backend only.")),
    "about.evidence_estimate": Endpoint(
        "How long hashing the evidence files would take (D37)", EvidenceEstimate, errors=(501,), description=(
            "Hashing starts with GET /api/evidence; this only estimates it. The map asks before hashing projected "
            "to take more than 5 minutes. Case backend only.")),
    "about.evidence": Endpoint(
        "The case's evidence files with their SHA-256 (D31)", Evidence, errors=(501,), description=(
            "Hashing starts on the first ask and runs in the background; ask again (about once a second) "
            "until done. The digests are kept until a file changes. Case backend only.")),
    "hosts.held_by": Endpoint(
        "Every machine that held an address (D27)", MachinesOf, MachinesQuery, errors=(400, 501), description=(
            "From the case's DHCP logs and the DHCP messages in its captures. Case backend only.")),
    "hosts.machines": Endpoint(
        "Each host's names, and the machine behind its address, at its time (D27, D47)", MachinesView, body=MachinesIn,
        errors=(400, 500), description=(
            "And how many machines held each address in the time range: more than one means the address changed hands. "
            "Names and machines come from a case's evidence: with the other backends there are none, only outside and excluded.")),
    "hosts.flagged": Endpoint(
        "Beacons and long connections (ATK-12)", Flagged, FlaggedQuery, errors=(400, 500, 501), description=(
            "Beacons: a source, destination, port and protocol whose flows score at least beacon_score over at "
            "least beacon_min flows, active in the time range. Long connections: host pairs with flows lasting "
            "long_connection or more. Hosts on the exclude list are left out. Case backend only.")),
    "hosts.neighbors": Endpoint(
        "One hop: who connected to a host, or who it connected to, before or after the anchor", Neighbors,
        NeighborsQuery, errors=(400, 500, 502), description=(
            "Who connected to ip (in) or who it connected to (out), in the window before the anchor or after "
            "it (time; by default before for in, after for out). Hosts on the exclude list are left out. When the window and the time range "
            "don't overlap, start is after end and peers is empty. With filters, counts, times, ports and "
            "protocols are those of the flows that pass.")),
    "connections.flows": Endpoint(
        "One page of a connection's flows, oldest first", Flows, FlowsQuery, errors=(400, 500, 502),
        description=(
            "The flows src -> dst that were open in [from, to] (Security Onion: that started in it), by start. "
            "Security Onion lists at most the first "
            "limits.connection_flows of a connection (offset + limit past that is a 400); narrow the time "
            "range for later ones."),
        post_extra={"within": (list[tuple[str, str]], Field(None, description=(
            "intervals [from, to] from POST /api/suspect or /api/threatline (up to limits.within), to list only a kept "
            "connection's marked and suspect flows, or a threat line's (case backend)")))}),
    "connections.edge": Endpoint(
        "One connection, as it would be drawn", EdgeAlone, EdgeQuery, errors=(400, 500, 502), description=(
            "The count, times, ports and protocols of the flows src -> dst that were open in [from, to] (Security Onion: that started in it) and "
            "pass the filters. With none, count is 0 and the times null.")),
    "connections.edges": Endpoint(
        "Several connections, each over its own time", EdgesOver, body=EdgesQuery, errors=(400, 500, 502)),
    "connections.activity": Endpoint(
        "When several connections were active", Activity, body=ActivityQuery, errors=(400, 500, 502), description=(
            "The time from the earliest from to the latest to is divided into equal stretches of 1 second to 12 hours "
            "or whole days; each connection's flows are counted over its own time only.")),
    "about.check_filter": Endpoint(
        "Check one filter expression", CheckedFilter, FilterQuery, errors=(400,), description=(
            "Its canonical form, or a 400 saying what is wrong and where, e.g. \"at character 1: protocol "
            "names are case-sensitive: write SMB\". GET /api/config's filter gives the vocabulary and grammar.")),
    "onion.pivot": Endpoint(
        "A Security Onion Dashboards query and link", Pivot, PivotQuery, errors=(400,), description=(
            "With b: every conversation between a and b, either direction, up to until; without: everything "
            "to or from a. The time clause is left out with TB_PIVOT_TIME_CLAUSE=false.")),
    "onion.pcap": Endpoint(
        "A Security Onion flow's packets, from its sensor through SOC",
        (PCAP, {"type": "string", "contentMediaType": PCAP}), body=PcapRequest, errors=(400, 500, 501, 502, 503),
        description=(
            "The PCAP file, as an attachment, extracted by the sensor that saw the flow, through SOC's "
            "Connect API. Needs a SOC API client (TB_SOC_CLIENT_ID, TB_SOC_CLIENT_SECRET; Security Onion "
            "Pro), else 501. The request waits for the sensor, up to TB_PCAP_TIMEOUT seconds; a 502 says why "
            "the sensor could not provide it, with the SOC job's link where there is one.")),
    "paths.threat_line": Endpoint(
        "Hosts and hops time-consistent with a conversation (case backend)", ThreatLine, ThreatLineQuery,
        errors=(400, 500, 501), description=(
            "Who could have reached a before the conversation a -> b, and where b could have gone after it. "
            "No edges when the filters show a -> b but it never got through (refused or denied). "
            "A 400 says when there are no flows from a to b in that time.")),
    "paths.attack_paths": Endpoint(
        "Every time-respecting path between two hosts, or between the marked hosts (case backend)",
        Union[PathsBetween, AttackPaths], PathsQuery, errors=(400, 409, 500, 501), description=(
            "With src and dst: every path from src to dst, up to limits.paths. With neither: the paths "
            "between each pair of marked hosts, with the times GET /api/compromised gives (in a POST, "
            "those of its marks), the first limits.paths_per_pair per pair. A search has no time limit: it ends "
            "when it is done, or when the client closes the connection (D43). Once 10 s of work on the paths "
            "between marked hosts show that it would take more than 5 minutes, a 409 says how long; go_on=true "
            "searches anyway.")),
    "paths.suspects": Endpoint(
        "What the marks keep of the drawn connections (D16, case backend)", Suspects, body=MarkedQuery,
        errors=(400, 500, 501)),
    "paths.joining": Endpoint(
        "The drawn connections on an attack path between two marked hosts (D45, case backend)", Joining, body=MarkedQuery,
        errors=(400, 500, 501), description=(
            "Every path that /api/paths could list counts, over the connections sent only. On a map with "
            "very many connections this can take longer than /api/suspect.")),
    "paths.export": Endpoint(
        "The marked hosts, and the marked and suspect flows on the drawn connections", Export,
        body=MarkedQuery, errors=(400, 500, 502), description=(
            "For a CSV export. Without the case backend, the marked flows only.")),
    "shared.excludes": Endpoint("The shared exclude list", Excludes, errors=(500,)),
    "shared.add_exclude": Endpoint("Add an IP, CIDR or domain name", Excludes, body=ExcludeEntry, errors=(400, 500)),
    "shared.remove_exclude": Endpoint("Remove one", Excludes, body=ExcludeEntry, errors=(400, 500)),
    "shared.marks": Endpoint("The shared marks (D15)", MarksView, errors=(500,)),
    "shared.mark": Endpoint("Mark a host compromised", MarksView, body=HostMarkIn, errors=(400, 500),
                                     description=(
                                         "Marking a host again replaces its own mark; with no note, it keeps the "
                                         "note it had (D37).")),
    "shared.unmark": Endpoint("Unmark a host, with the marked flows it is an end of", MarksView,
                                       body=HostToUnmark, errors=(400, 500)),
    "shared.replace_marks": Endpoint(
        "Replace every shared mark (Share)", MarksView, body=MarksToShare, errors=(400, 409, 500), description=(
            "Any invalid mark is a 400 and nothing changes; so is a missing list. If the shared marks have changed since "
            "version, it is a 409 and nothing changes: read them again. The map does it to share an opened map's marks, "
            "after asking.")),
    "shared.mark_flow": Endpoint("Mark a flow compromised", MarksView, body=FlowMarkIn, errors=(400, 500),
                                          description=(
                                              "Marking it again with a note replaces its note; with none, "
                                              "it keeps the note it had (D37).")),
    "shared.unmark_flow": Endpoint("Unmark a flow", MarksView, body=FlowMarkIn, errors=(400, 500)),
    "shared.saved_maps": Endpoint("The saved maps, or with name the one saved under it", Union[Sessions, SavedMap],
                             SessionsQuery, errors=(400, 404, 500)),
    "shared.save_map": Endpoint("Save a map for every analyst", SaveResult, body=MapToSave, errors=(400, 409, 500)),
    "shared.delete_map": Endpoint("Delete a saved map", Sessions, body=MapToDelete, errors=(400, 404, 409, 500)),
    "shared.changes": Endpoint(
        "What was changed of what the analysts share, and by whom (D56)", Changes, description=(
            "Marks, excludes, saved maps, and packets fetched from a sensor. Only ever added to; what a change took "
            "away is in the file itself (changes.jsonl, beside the marks).")),
}

ERRORS = {
    400: "a parameter or the body is invalid; the message says which",
    401: "local mode: the request carries no valid login token (cookie or Authorization: Bearer)",
    403: "a write without the X-ThreatBridge header",
    404: "no such saved map",
    409: ("a map is already saved under that name, or has been saved again since the time given; the shared marks have "
          "changed since the version given; or (paths) the search would take more than 5 minutes, and go_on wasn't given"),
    413: "the request is larger than limits.body",
    500: ("a shared file (exclude list, marks, saved map) is not valid JSON, and is left for someone to fix, or can't be "
          "written (a full disk), and nothing was changed; or the server failed, and its log says how"),
    501: ("this needs another backend (threat lines, paths and suspect connections: the case backend; PCAP "
          "downloads: Security Onion with a SOC API client)"),
    421: "local mode: the Host header names an address this server doesn't answer to (TB_ALLOWED_HOSTS)",
    502: "Elasticsearch or SOC failed or answered unexpectedly",
    503: "limits.pcaps packet downloads are under way: try again when one is done",
}

LOCAL_ERRORS = {401, 421}   # local mode's login and Host check (D23) answer any request

WRITE = {"name": "X-ThreatBridge", "in": "header", "required": True, "schema": {"const": "1"},
         "description": "required on every write: browsers can't add it to a cross-site request"}


# ---- the document ----------------------------------------------------------------------------

class Undescribed(Exception):
    """A route with no Endpoint, or an Endpoint with no route."""


def routes():
    """{(METHOD, path): view name} for every API route of the app."""
    with tempfile.TemporaryDirectory() as d:
        cfg = Settings(backend="demo", live_dns=False, exclude_file=os.path.join(d, "ex.json"),
                       compromised_file=os.path.join(d, "c.json"), sessions_dir=os.path.join(d, "maps"))
        app = create_app(cfg, DemoBackend(cfg))
    return {(m, r.rule): r.endpoint for r in app.url_map.iter_rules() for m in r.methods - {"HEAD", "OPTIONS"}
            if r.endpoint not in ("static", "about.index")}


def _post_form(query, extra):
    """The JSON body that sends a query's parameters (text or numbers) as a POST."""
    fields = {name: (Value, Field(None, alias=f.alias)) for name, f in query.model_fields.items() if name != "filter"}
    return create_model(query.__name__ + "Body", __base__=Shape, __doc__=(
        "The query's parameters as a JSON object (text or numbers), plus filters and marks."),
        **fields, filters=(Filters, None), marks=(Marks, None), **(extra or {}))


def _parameters(query):
    out = []
    schema = query.model_json_schema(schema_generator=_Schema)
    for name, prop in schema["properties"].items():
        param = {"name": name, "in": "query"}
        if "description" in prop:
            param["description"] = prop.pop("description")
        if name in schema.get("required", ()):
            param["required"] = True
        param["schema"] = prop
        if prop.get("type") == "array":          # filter=...&filter=...
            param.update(style="form", explode=True)
        out.append(param)
    return out


def _members(ok):
    """The models an Endpoint answers with: one, a Union's, or none for (media type, schema)."""
    return [] if isinstance(ok, tuple) else list(get_args(ok) or (ok,))


def _operations(routes):
    """[(METHOD, path, Endpoint, body model or None)]; Undescribed unless every route has its
    Endpoint and every Endpoint its route."""
    problems = [f"no Endpoint for {m} {p} ({v})" for (m, p), v in sorted(routes.items()) if v not in ENDPOINTS]
    problems += [f"no route for {v}" for v in sorted(set(ENDPOINTS) - set(routes.values()))]
    if problems:
        raise Undescribed("; ".join(problems))
    out = []
    for (m, p), v in sorted(routes.items()):
        e = ENDPOINTS[v]
        out.append((m, p, e, _post_form(e.query, e.post_extra) if m == "POST" and e.query else e.body))
    return out


def _content(ok, refs):
    if isinstance(ok, tuple):
        media, schema = ok
        return {media: {"schema": schema}}
    found = [refs[m] for m in _members(ok)]
    return {"application/json": {"schema": found[0] if len(found) == 1 else {"anyOf": found}}}


def _operation(method, e, body, refs):
    op = {"summary": e.summary, **({"description": e.description} if e.description else {})}
    if body:
        op["parameters"] = [{"$ref": "#/components/parameters/write"}]
        op["requestBody"] = {"required": True, "content": {"application/json": {"schema": refs[body]}}}
    elif e.query:
        op["parameters"] = _parameters(e.query)
    errors = sorted(set(e.errors) | LOCAL_ERRORS | ({403, 413} if method != "GET" else set()))
    op["responses"] = {"200": {"description": "OK", "content": _content(e.ok, refs)},
                       **{str(s): {"$ref": f"#/components/responses/E{s}"} for s in errors}}
    return op


def build(routes):
    """The OpenAPI document for `routes` ({(METHOD, path): view name})."""
    operations = _operations(routes)
    models = [Error, MapDocument] + [m for _, _, e, body in operations for m in _members(e.ok) + [body] if m]
    keys, defs = models_json_schema([(m, "validation") for m in dict.fromkeys(models)], schema_generator=_Schema,
                                    ref_template="#/components/schemas/{model}")
    refs = {m: ref for (m, _), ref in keys.items()}
    schemas = defs["$defs"]
    for schema in schemas.values():
        schema.pop("title", None)
    paths = {}
    for method, path, e, body in operations:
        paths.setdefault(path, {})[method.lower()] = _operation(method, e, body, refs)
    error = {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}
    return {
        "openapi": "3.1.0",
        "info": {"title": "ThreatBridge", "version": str(API_VERSION), "description": (
            "The HTTP API of ThreatBridge's map. docs/API.md has the conventions (times, windows, the time "
            "range, filters, queries as POST, writes, errors), the filter grammar and what marks mean. Every "
            "response here lists every field it has.")},
        "security": [{"mutualTLS": []}, {"localToken": []}, {"localCookie": []}],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "mutualTLS": {"type": "mutualTLS", "description": (
                    "the container: a client certificate signed by the ThreatBridge CA")},
                "localToken": {"type": "http", "scheme": "bearer", "description": (
                    "local mode (python -m threatbridge, plain HTTP): the login token it printed at start-up")},
                "localCookie": {"type": "apiKey", "in": "cookie", "name": "tb_token_5055", "description": (
                    "local mode: the cookie that opening the printed address sets, named after the port "
                    "(tb_token_<port>)")}},
            "parameters": {"write": WRITE},
            "responses": {f"E{s}": {"description": d, "content": error} for s, d in ERRORS.items()},
            "schemas": schemas,
        },
    }


def text():
    """The document as openapi.json holds it."""
    return json.dumps(build(routes()), indent=1, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    with open(OPENAPI, "w", encoding="utf-8") as fh:
        fh.write(text())
    print(f"wrote {OPENAPI}")
