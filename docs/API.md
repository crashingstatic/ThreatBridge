# ThreatBridge HTTP API

The map uses this API, and scripts, MCP servers and data tools can too. API version **2**.
Every endpoint is a stable interface (EXT-S2): its paths, parameters and fields stay as they are
described. New endpoints, parameters and response fields can be added without changing the
version; anything removed or changed in meaning raises it and is listed here first. `api_version`
in `GET /healthz` and `GET /api/config` says which version a server speaks.

Every endpoint's parameters, request body and response fields are described in the OpenAPI 3.1
document, [`threatbridge/openapi.json`](../threatbridge/openapi.json), also served at
`GET /api/openapi.json` (D21). It is generated from the code (`python -m threatbridge.apidoc`,
which needs pydantic), and every response the API tests get is checked against it. This page has
what a schema can't say.

## Changes

- **What two sensors saw, and large searches (D60).** In the case backend, `packets` and `bytes` of a flow that two sensors,
  NetFlow exporters or Zeek logs recorded are those of the one that saw the most, not the sum. `/api/contacts` gives at most
  `limits.contact_connections` connections: a host whose own would be more is only in `hosts`. Addresses come without a zone
  (`%eth0`).
- **Smaller faults (D59).** The connections of `/api/threatline` have `within`, the intervals in which their flows fit the line, for
  `POST /api/flows` as those of `/api/suspect`; the map document may keep it. Every time sent is from 1970 to 9999, and a mark's from
  1970 to 2100: any other is a 400. In filters, `TCP` and `UDP` are words, `proto 6` is `proto tcp`, and `!=` fails on a missing value,
  as documented. Part of version 2, which has not been released.
- **What an answer lacks (D58).** The answers of `/api/neighbors`, `/api/flows`, `/api/edge`, `/api/edges`, `/api/activity` and
  `/api/protocols` have `incomplete`: texts, one for each reason why Security Onion's records were searched only in part; empty when they
  were searched whole, and with the other backends. Peers and connections have `sensors`, and flows `sensor` (Security Onion). With
  `order=top`, `truncated` can be true: other peers may have more flows. `limits.pcaps` is how many packet downloads there are at
  once; `POST /api/pcap` is a 503 for one more. Additions, so `api_version` stays 2.
- **Who made it, a log, and limits (D56, D57).** Marks, marked flows and saved maps have `by` (the name in the analyst's
  certificate; null: unknown) and `at` (saved maps: `saved`); `/api/excludes` has `added`, the same for each entry. `GET /api/changes`
  is the log. Saving over a map takes `replaces`, the time it was saved, in place of `overwrite`, and a deletion may take `saved`; a map
  saved again since is a 409 whose `there` says when and by whom. New limits (`limits` in `/api/config`): `excludes`, `body` (over it:
  413) and `changes`. Part of version 2, which has not been released.
- **Requests that can't be read, or are out of date (D55).** A body that isn't a JSON object is a 400 on every endpoint; an empty one
  used to count as `{}`. `PUT /api/compromised` needs `hosts`, `flows` and `version`, that of the marks it replaces, and is a 409 if
  they have changed since. These are part of version 2, which has not been released. `POST /api/machines` gives each host `excluded`,
  whether the exclude list covers it.
- **Ordinary clients (D53).** The peers in `/api/neighbors` have `ordinary`, whether a client does what the host's other clients
  do (null with another direction or order), and `outside`. The map document may have `groups`, a host's `outside` and a
  connection's `client`. Additions, so `api_version` stays 2.
- **Peers by volume (D52).** `/api/neighbors` takes `order=bytes`, the peers with the most bytes, and answers with `unknown_bytes`:
  with that order, how many peers have no byte counts in the evidence, else null. Additions, so `api_version` stays 2.
- **Which evidence a map is from (D50).** `/api/config` has `evidence`, a tag that is another for any other evidence, and the map
  document may have the one it was made from. Additions, so `api_version` stays 2.
- **Which marks a result was worked out with (D31).** `made_with` has `marks`, the `version` `/api/compromised` gave the shared
  marks then, or null for the marks the request sent. `/api/joining` has `made_with` too. Additions, so `api_version` stays 2.
- **Why there is nobody (D48).** `/api/neighbors` has `nothing`: null, or, when `peers` is empty, whether the address is in the
  evidence, how many peers the filters and the exclude list hide, how many tried and never got through, how many there are the
  other way, and when it had any this way. `/api/paths` has `absent`, the hosts asked about (or marked) that are not in the
  evidence. Additions, so `api_version` stays 2.
- **What a result was worked out with (D31).** The answers of `/api/paths`, `/api/threatline`, `/api/suspect` and `/api/export`
  have `made_with`: the Window, hop limit, time range, filters and exclude list used. An addition, so `api_version` stays 2.
- **When connections were active, names, bytes (D47).** `POST /api/activity`, an addition. Connections in `/api/neighbors`,
  `/api/edges`, `/api/threatline` and `/api/suspect` have `bytes`. `POST /api/machines` gives each host's `names` and whether
  it is `outside`, and answers with every backend (501 before without a case). Additions, so `api_version` stays 2.
- **Open connections, marks with two times, calls back (D41). `api_version` is now 2**, as these
  changed meaning, in the case backend except where noted:
  - `from`/`to`, `range_from`/`range_to` and the window of an expansion take the flows that were open
    at some time in them, not only those that started in them. `open_from` and `open_to`, beside
    `first_seen` and `last_seen`, say when in the time asked for one of a connection's flows was open; use
    them as `from` and `to` in later queries on it. `/api/suspect` and `/api/export` expect them so.
  - A marked host is left at any later time; the window applies only at hosts nobody marked. In
    `/api/paths`, `src_time` is when the attacker was active on `src` from, and `dst_time` when they were
    in on `dst` by.
  - A mark has `since`, when the attacker was active on the host from, beside `time`, when they were in
    by (both backends).
  - A path's hop has `time`, the first moment it could be made at, and `start`, when its flow started. With
    `called_back` the flow runs from `target` to `source`. `/api/suspect`'s connections have `called_back` too.
  - `/api/neighbors` takes `ts_last`, the last time the host was reached: the window before ends then, the
    window after runs on from it. `after` a marked host runs to the end of the data (both backends).
  - A saved map's hosts have `last`, their last contact, and `anchor` is the first; its connections have
    `open_from` and `open_to`. Maps saved before open as they were.
- **DHCP times read as UTC (D27).** `case` in `GET /api/config` has `dhcp_read_as_utc`: the Windows
  DHCP logs whose local times were read as UTC because `TB_DHCP_TIMEZONE` isn't set. An addition, so
  `api_version` stays 1.
- **Searches (D43).** `/api/paths` has no limit on steps or time: without paths, there are none. Closing the connection
  ends a search. When the paths between the marked hosts would take more than 5 minutes to find, it answers 409 with
  `seconds`, how long; `go_on=true` searches anyway. `truncated` now only ever means that there are more paths than listed.
- **Beacons and long connections (D44).** `/api/flagged` lists those to outside addresses first. Each entry has `outside`,
  and the answer `beacons_total` and `long_total`, how many there are. `limits.flagged` is 10,000.
- **Several connections at once (D46).** `POST /api/edges`, an addition. `/api/neighbors` without `ts` starts
  from the end or the start of the evidence, as `/api/resolve` does, no longer from now.
- **Connections between marked hosts (D45).** `POST /api/joining`, an addition.
- **Clocks (D42).** `case` in `GET /api/config` has `clocks`: each source of the evidence, whether its
  clock was the reference, how far it was behind (or ahead, less than 0), from how many shared connections, and whether its
  times were corrected; `limits.clocks` is how many it lists. `tolerance` is how many seconds the wrong way round two
  times on a path may be, so a hop's `time` can be that much before the one before it.
- **What wasn't read (D39).** `case` in `GET /api/config` has `unread`: how many files weren't read,
  how many were read in part, and the list, each with its reason; `limits.unread` is how many it
  lists. Additions, so `api_version` stays 1.
- **Refused and denied connections, bytes each way, every protocol.** A flow has `bytes_sent` and
  `bytes_received` beside `bytes`, and `state`; hops and exported flows have the bytes too. The
  filter fields `bytes_sent` and `bytes_received` and the words `refused` and `denied` are new, and
  connections that never got through are left out unless a filter names them. `case` in
  `GET /api/config` counts them. `protocols` lists every protocol Zeek named. Additions, so
  `api_version` stays 1.
- **Long tasks (D37).** `GET /api/evidence/estimate` says how long hashing the evidence files
  would take; `GET /api/evidence` has `left`, the seconds still to go. Additions, so
  `api_version` stays 1.
- **Evidence and version (D31).** `GET /api/evidence` lists the case's evidence files with their
  SHA-256, hashed in the background on the first ask; `GET /api/config` has `version`, the
  tool's own. Additions, so `api_version` stays 1.
- **Accounts on flows (D28).** `GET`/`POST /api/accounts` lists the accounts that made a
  connection's flows. In the case backend each flow of `/api/flows` has `accounts`, each hop of a
  path `accounts`, each connection of a threat line `accounts` (with Windows events), and each
  export row `accounts`; the case summary has `logons`. Additions, so
  `api_version` stays 1.
- **Machines behind addresses (ING-9).** `GET /api/machines` lists every machine (MAC address,
  host name) that held an address, from DHCP; `POST /api/machines` gives, for each host, the one
  at its time and how many held the address in the time range. The case summary in
  `GET /api/config` has `leases`, and `limits.machines`. Additions, so `api_version` stays 1.
- **Beacons and long connections (ATK-12).** `GET`/`POST /api/flagged` lists them. Filters take
  two more words, `beacon` and `long` (`filter.flags` in `GET /api/config`). `GET /api/config`
  has `flagged`, `beacon_score`, `beacon_min`, `long_connection` and `limits.flagged`. Additions,
  so `api_version` stays 1.
- **Who talked to it (ATK-11).** `GET`/`POST /api/contacts`: the inside hosts that exchanged flows
  with an address, a network or a domain name. `GET /api/config` has `internal_nets` (the inside
  networks), `contacts` (whether the endpoint is available) and `limits.contacts`. Additions, so
  `api_version` stays 1.
- **Expansions either side of the anchor (ATK-10).** `GET`/`POST /api/neighbors` takes `time`
  (`before` or `after`; default `before` for `in`, `after` for `out`) and answers with it. A
  saved map's `expand` queries may carry it. An addition, so `api_version` stays 1.
- **Community ID (ING-8).** Each flow in `GET`/`POST /api/flows`, and each flow row of
  `POST /api/export`, has `community_id`: the flow's Community ID (version 1, seed 0), or null
  for ICMP and SCTP. An addition, so `api_version` stays 1.
- **Local mode's login and Host check (D23).** `python -m threatbridge` now needs its login token
  (401 without it) and a `Host` header naming it (421 otherwise). The container, behind mutual
  TLS, is unchanged. The endpoints and their answers are unchanged, so `api_version` stays 1.
- **Self-description (D20-D22).** `api_version` in `GET /healthz` and `GET /api/config`;
  `limits` and `filter` (the filter vocabulary) in `GET /api/config`; `GET`/`POST /api/protocols`;
  `GET /api/openapi.json`; the saved-map format (*The map document*, below).
- **Marks on flows (D15).** `GET /api/compromised` (and every answer about marks) lists in `hosts`
  every marked host, those marked through a marked flow too, each with `direct` and `count`, and
  `time` is when the host was reached. The hosts marked themselves, as before, are in `marked`.
  `DELETE /api/compromised` also removes the marked flows the host is an end of.
- **FTP data connections** carry the protocol `ftp`; Security Onion's `ftp-data` reads as `ftp`.

## Conventions

- **Authentication** in the container is mutual TLS (see the README): a client needs a
  certificate signed by the ThreatBridge CA. `python -m threatbridge` (local mode, plain HTTP)
  needs the login token it printed at start-up instead: send `Authorization: Bearer <token>`, or
  open the printed address once in a browser, which sets a cookie (`tb_token_<port>`). Without
  it the answer is 401. Local mode also answers only requests whose `Host` header names this
  server (`localhost`, `127.0.0.1`, `[::1]`, the listening address, `TB_ALLOWED_HOSTS`); any
  other gets 421 (D23).
- **Fields.** Every answer has exactly the fields its schema lists, those marked required always.
- **Times** in answers are ISO-8601 UTC with milliseconds, e.g. `2024-05-01T12:00:00.000Z`. Times
  you send may also carry an offset (`+02:00`, converted to UTC), no zone (taken as UTC), or be
  epoch seconds or milliseconds (10 to 13 digits). They are from 1970 to 9999, a mark's from 1970 to 2100.
- **Windows** (`window`) are a number and a unit: `30m`, `24h`, `7d`, `2w` (`s`, `m`, `h`, `d`,
  `w`), at most `max_window` (`TB_MAX_WINDOW`, default `30d`). Default: `default_window`
  (`TB_WINDOW`, `24h`).
- **The time range** (`range_from`, `range_to`, optional, either end open) limits every query that
  takes it: only flows open at some time in it count (Security Onion and demo: that started in it).
- **Filters** (D17), on every query about flows: repeat `filter=` in a query string, or send
  `"filters": [...]` with a `POST`. A flow counts only if it matches every one, or is a marked
  flow. Up to `max_filters`, each up to `limits.filter_length` characters; an expression that
  can't be read is a 400 saying what and where (`GET /api/filter` checks one). Without filters,
  every flow counts.
- **Queries as POST.** Each query that takes filters can also be a `POST` with its parameters in a
  JSON object (text or numbers, the same names), plus `filters` and `marks`: marks to use instead
  of the shared ones (an opened map's own, D19), for what filters never hide and for attack paths
  and suspect connections.
- **Writes** (`POST`, `PUT`, `DELETE`) send a JSON object and need the header `X-ThreatBridge: 1`;
  without it the answer is 403. Browsers cannot add that header to a cross-site request, which is
  what stops other sites from writing through an analyst's certificate.
- **Errors** are JSON: `{"error": "invalid IP address: 'nope'"}`, with the status:

  | Status | When |
  |---|---|
  | 400 | A parameter or the body is invalid, or the body isn't JSON; the message says which |
  | 401 | Local mode: no valid login token |
  | 403 | A write without the `X-ThreatBridge` header |
  | 404 | No such saved map |
  | 409 | A map is already saved under that name, or was saved again since the one to replace or delete (`there` says which map is there); the shared marks have changed since the version sent; or a search would take more than 5 minutes (send `go_on`) |
  | 413 | The body is larger than `limits.body` |
  | 503 | `limits.pcaps` packet downloads are under way |
  | 421 | Local mode: the `Host` header names an address this server doesn't answer to |
  | 500 | A shared file (exclude list, compromised hosts, saved map) is not valid JSON; it is left as it is for someone to fix. Or it can't be written, and nothing was changed. Or the server failed, and its log says how |
  | 501 | The endpoint needs another backend (threat lines, paths and suspect connections need the case backend; PCAP downloads need Security Onion and a SOC API client) |
  | 502 | Elasticsearch or SOC failed or answered unexpectedly |

## Endpoints

Status and settings:

| Endpoint | Methods | |
|---|---|---|
| `/healthz` | GET | Is the service up, which backend, which API version |
| `/api/config` | GET | What a client needs to know: version, limits, filter vocabulary, defaults, what is available |
| `/api/openapi.json` | GET | The OpenAPI document |

Mapping connections:

| Endpoint | Methods | |
|---|---|---|
| `/api/resolve` | GET | Check an IP and settle the anchor time a map starts from |
| `/api/neighbors` | GET, POST | One hop: who connected to a host, or who it connected to, before or after the anchor |
| `/api/accounts` | GET, POST | The accounts that made a connection's flows, from Windows Security events (case backend) |
| `/api/evidence/estimate` | GET | How long hashing the evidence files would take (case backend) |
| `/api/evidence` | GET | The case's evidence files with their SHA-256, hashed in the background: ask until done (case backend) |
| `/api/machines` | GET, POST | Which machine held an address: every one (GET), or the one at each host's time (POST) (case backend) |
| `/api/flagged` | GET, POST | Beacons and long connections (case backend) |
| `/api/contacts` | GET, POST | The inside hosts that talked to an address, a network or a domain name (case backend) |
| `/api/flows` | GET, POST | One page of a connection's flows, oldest first |
| `/api/edge` | GET, POST | One connection, as it would be drawn |
| `/api/edges` | POST | Several connections, each over its own time |
| `/api/activity` | POST | When several connections were active |
| `/api/protocols` | GET, POST | How many flows carry each protocol in a time range |
| `/api/filter` | GET | Check one filter expression |
| `/api/pivot` | GET | A Security Onion Dashboards query and link |
| `/api/pcap` | POST | A Security Onion flow's packets, from its sensor through SOC |

Threat lines and paths (case backend):

| Endpoint | Methods | |
|---|---|---|
| `/api/threatline` | GET, POST | Hosts and hops time-consistent with a conversation |
| `/api/paths` | GET, POST | Every time-respecting path between two hosts, or between the marked hosts |
| `/api/suspect` | POST | What the marks keep of the drawn connections |
| `/api/joining` | POST | The drawn connections on an attack path between two marked hosts |
| `/api/export` | POST | The marked hosts, and the marked and suspect flows on the drawn connections |

Shared lists:

| Endpoint | Methods | |
|---|---|---|
| `/api/excludes` | GET, POST, DELETE | The exclude list: read it, add an entry, remove one |
| `/api/compromised` | GET, POST, DELETE, PUT | The marks: read them, mark a host, unmark one, replace them all |
| `/api/compromised/flows` | POST, DELETE | Mark a flow, unmark one |
| `/api/changes` | GET | The latest changes to the shared lists and saved maps, and by whom |

Saved maps:

| Endpoint | Methods | |
|---|---|---|
| `/api/sessions` | GET, POST, DELETE | The saved maps (or one, by `name`): list, save, delete |

## The filter language

The language is D17 in the requirements. `filter` in `GET /api/config` gives its vocabulary,
taken from the parser itself: the fields with what they compare, the kinds of value, the
operators' spellings and the protocol names. Names are case-sensitive: fields in lower case,
protocols in capitals. The grammar:

```
expression  = disjunction ;
disjunction = conjunction , { ( "OR" | "||" ) , conjunction } ;
conjunction = negation , { ( "AND" | "&&" ) , negation } ;
negation    = ( "NOT" | "!" ) , negation | term ;
term        = "(" , disjunction , ")" | comparison | flag | protocol ;
flag        = "beacon" | "long" | "refused" | "denied" ;
comparison  = field , [ "==" | "!=" | "<" | ">" | "<=" | ">=" ] , value ;   (* none: == *)
value       = number | number , "-" , number | address | transport | time ;
protocol    = "TCP" | "UDP" | a name in "protocols", or another Zeek service in capitals ;
```

## Marks and suspect connections

The marks (D15) are shared by every analyst. A host is marked itself, with two optional times and a
note, or through a marked flow it is an end of. `hosts` in every answer about marks lists every
marked host either way: its `count` is its own mark plus its marked flows, its `time` is when the
attacker was in by, the earliest known of its own mark's time and those flows' starts, and its `since`
is when they were active on it from. The searches use the latest of those times, not the earliest, so that
no mark hides how the attacker got there. `marked` lists
the hosts marked themselves. Unmarking a host also unmarks the flows it is an end of; marking a
host or flow again replaces its mark, and keeps its note unless the request gives one (D37: a
note another analyst wrote since isn't lost to a client's older copy). `PUT /api/compromised` replaces every mark at once. It
needs both lists and the `version` of the marks it replaces: if they have changed since, it is a 409 and nothing changes, and nor does
it if any mark is invalid. The map does it to share an opened map's marks, after asking.
`version` changes whenever the marks do, so a client can poll for other analysts' changes; the map polls the exclude list with them.

`POST /api/suspect` says what the marks keep of the connections on a map (D16). Connections are
grouped into parts of the map, the hosts the connections sent join. In a part with no marked
host a connection is `unaffected`. In a part with marks, a flow is suspect when it lies on a
time-ordered line, by the rule of attack paths (D41), that ends at a marked host or starts at one, or
when its source called a marked host by it (`called_back`, if that is the only reason). A connection that carries no marked or
suspect flow is `hidden`; one that does is `kept`, with the
counts, times, ports and protocols of those flows only, and `within`, the intervals in which they
fit, which `POST /api/flows` takes to list them. `POST /api/export` gives the same flows, and every
marked host, for a CSV export.

`POST /api/joining` takes the same request, and says which of those connections are on an attack path between
two marked hosts, over the connections sent only (D45). It counts every path, not only those `/api/paths` lists.

## The map document

What the map saves (D19, D22), with `POST /api/sessions` and in a file: a stable format,
`MapDocument` in the OpenAPI document. Version 2 holds the map's hosts where they were (`pinned`: the analyst dragged it there), its
connections with their counts as drawn, the highlights, the view, the toolbar and the paths
form, the filters, the map's own marks, and the queries it was built from, in order, so that it
can run them again with other filters. Version 1 was saved before filters and marks: it has no
filters, marks or queries, and opening it converts its hosts and connections into queries.

Opening a map reads only what it understands and leaves out what is malformed, so another tool
may write less than the schema allows; only the version, the hosts' ids and the connections'
ends are required. The server keeps a map as it is sent, without checking it against the schema.
