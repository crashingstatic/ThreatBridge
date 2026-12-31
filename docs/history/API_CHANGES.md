# How the HTTP API changed before its first release

Newest first. [API.md](../API.md) describes it as it is.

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
