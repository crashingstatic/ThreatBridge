# Design decisions

Why ThreatBridge works as it does, in the order it was decided. [REQUIREMENTS.md](REQUIREMENTS.md) refers to these by number. *Owner* marks what the project's owner decided. *Item* and *fix plan item* are of the finished plans in [history/](history/).

## D1. One shared core with several data sources

PCAP files, NetFlow files, and Security Onion (Elasticsearch).

## D2. Post-mortem tool

Post-mortem tool. No live capture or live collectors.

## D3. Click an edge

Highlight the threat line (D46: of the hosts on the map, offering to add the rest). Right-click an edge: menu with the SOC Dashboards pivot (and PCAP export, once D5 is lifted).

## D4. Graph storage

NetworkX `DiGraph`, one edge per host pair, carrying the sorted start and end times of its flows; the flows themselves in SQLite.

## D5. PCAP export

PCAP export (ATK-2, EXT-2) deferred.

## D6. File inputs

Packet captures, pcap or pcapng, and nfcapd files read with nfdump (tested with 1.7.3 and 1.7.6). pcapng: every interface, each with its own link type and timestamp resolution and offset, in either byte order, over any number of sections; enhanced and obsolete packet blocks are read, simple packet blocks (no timestamp) left out, other blocks skipped. Captures and logs may be gzip-compressed, logs UTF-8 or UTF-16. Frames: Ethernet, Linux "any", raw IP and loopback, through VLAN tags, MPLS, PPPoE and LLC/SNAP. The packets of all captures are taken in time order, so sensors that saw one connection give one flow. DNS answers are read over UDP and TCP. What is damaged or not decoded: D39. nfcapd: a record with reverse counts (an IPFIX biflow, RFC 5103, or NSEL) is a two-way record.

## D7. A flow is one connection, oriented initiator -> responder like a Zeek conn record

Who started it is decided by TCP flags, then time, then ports (flags before time since 2026-12-25: sensors' clocks disagree); when none tells, it is recorded as two identical flows, one each way. A broadcast or multicast is one flow, from its sender. Connections that never got through stay off the map (D38). Idle timeouts are 5 min for TCP and 1 min for UDP/ICMP, and the two halves of a NetFlow connection are merged; a two-way NetFlow record (D6) is a whole connection, from the side the exporter put first. Details in [CASE_FILES.md](CASE_FILES.md).

## D8. Attack paths and threat lines follow time order, by the rule of D41

Limits: 6 hops, 300 hosts per threat-line direction. Post-mortem (case) backend only. The searches are exact: every arrival time at a host is kept, not only the earliest, because a later arrival can allow a hop an earlier one can't (its Window ends later).

## D9. Domain names on the exclude list

Domain names on the exclude list resolve from DNS answers in the capture first, then live DNS, and the two are combined. A name hides every address it resolves to, inside or outside, and the side panel lists each one. A forged answer, or an attacker's domain pointing at an excluded name, can hide a host: a risk the owner accepts (2026-12-25), as an excluded update server must stay off the map. A DNS record that can't be read costs only itself; an answer cut short is counted (D39).

## D10. Requirement GRA-3

GRA-3 means: a connection's flows can be listed in time order (oldest first, paged), and an optional time range (from/to) limits every query. A flow is in the range if it was open at some time in it (D41); in Security Onion and demo modes, if it started in it. Both work with all data sources.

## D11. Paths between two hosts

Every path from A to B in the evidence, no host twice, each hop opened by the host the attacker is on (initiator -> responder), following D8. Two times are optional: *active from* at A, *in by* at B (D41). Listed shortest first, up to `TB_MAX_PATHS` (500). The compromised list shows the first 10 per pair, with "Show all".

## D12. Security Onion integration

*ING-S2*

Zeek DNS records resolve domain names on the exclude list, and each flow gets its PCAP from its sensor through SOC: SOC's own PCAP job link always, and a download through ThreatBridge when a SOC API client (Security Onion Pro) is configured. PCAP export from case files and along attack paths stays deferred (D5).

## D13. Reading in parallel

*PRF-S1*

Worker processes decode evidence files, one per CPU; connections are followed in capture order in one process, so the flows are exactly those of reading one file at a time. Distributing work across machines is out of scope.

## D14. Protocols

Each connection's is named as Zeek names services, so both modes agree. Security Onion: Zeek's own (`network.protocol`). Case files: from the payload (DNS, HTTP, TLS, SSH, SMB, RDP, DHCP), then by the server's well-known port; NetFlow by port only. FTP data connections are FTP: Security Onion's `ftp-data` reads as FTP, and captures follow Zeek: a control connection (port 21 or 2811, or any port where the server greets with 120/220, the client sends `USER` and the server answers 230/331) announces data connections with `PORT`/`EPRT` commands and 227/229 replies to `PASV`/`EPSV`; the first connection to the announced address and port, from the expected side, within 5 minutes is FTP. NetFlow names port 20 FTP. Names are single words, as the map shows them: DNS, HTTP, TLS, SSH, SMB, RDP, DHCP, Kerberos, DCE-RPC, NTLM, GSSAPI, LDAP, NTP, SNMP, FTP, SMTP, POP3, IMAP, Telnet, Syslog, MSSQL, MySQL, PostgreSQL, VNC, RADIUS, ICMP, Unknown; any other Zeek service in capitals (e.g. QUIC). The map's drop-down lists the protocols on the map; choosing one highlights the connections carrying it and fades the rest.

## D15. Marks are on hosts or on single flows, and they are the shared compromised list

*ATK-4*

A host is marked with two optional times: *in by*, when the attacker was in at the latest, and *active from*, since when they could act from it (D41). Marking a flow locks it in (no filter hides it) and marks its two hosts through it, reached at the flow's start. A host stays marked while its mark count is above 0: its own mark plus the marked flows it is an end of. The time shown for it is the earliest known of those. The searches use each mark's: in by the latest of them, or any time if its own mark doesn't say; active from the time its own mark says, or an earlier marked flow's start. So marking more never hides a connection, unless the mark says when the attacker became active. Unmarking a host removes its own mark and every marked flow it is an end of; unmarking a flow removes only that flow. Every analyst's map shows the shared marks within 5 seconds.

## D16. Suspect connections

In a part of the map that holds a marked host, a flow drawn on the map is *suspect* if it lies on a time-ordered line that ends at a marked host (a way the attacker could have reached it) or starts at one (where they could have gone next), every flow while the attacker was on it included. The rules are those of attack paths (D8, D41): at most 6 hops, excluded hosts never crossed, and flows outside the time range or failing the filters ignored. A flow by which a host called a marked one back (D41) is suspect too, and drawn differently. Only marked and suspect flows stay in that part: other connections are hidden, and so are hosts left with none, unless marked; the map's IOC host always stays. A connection that stays counts only its marked and suspect flows. Hidden elements come back when the marks change. A part of the map is the set of hosts joined by drawn connections; a part with no marked host is left as it is. Only what is drawn is used. Case backend only (FTODO-1).

## D17. Filter expressions, matched against each flow

Terms: protocol names as the map shows them (D14), and `TCP` and `UDP`, which are `proto tcp` and `proto udp`; fields `sport`, `dport`, `port` (either end), `src`, `dst`, `host` (either end), `proto` (`tcp`, `udp`, `icmp` or an IP protocol number, 6 being tcp, 17 udp, and 1 and 58 icmp), `packets`, `bytes`, `bytes_sent`, `bytes_received` (D38), `duration` (seconds, to the microsecond, as flows are listed) and `time` (the flow's start, ISO-8601 UTC, to the millisecond). Comparisons `==` (also when none is written), `!=`, `<`, `>`, `<=`, `>=`. Values: numbers, inclusive ranges `a-b` for numbers, IPs and CIDRs (`==` means inside, `!=` outside; no other comparison). `port` and `host` with `!=` mean neither end. Operators `NOT`/`!`, then `AND`/`&&`, then `OR`/`||`, and parentheses. Words are case-sensitive: operators in capitals, fields in lower case, protocols as shown. A flow missing a value fails every comparison on it, `!=` too. Each expression is applied with Enter and added to a list of filters, combined with AND, each removable on its own. Filters apply to every query: expansions, flow lists, threat lines, attack paths and paths between hosts. Marked flows always pass, and marked hosts on the map stay with no flow left. Adding or removing a filter re-runs the queries the map was built from (each with the Window, N and order it had), then lays the map out again. Filters stay until removed, also across *Map*; they are not kept in the URL. SOC pivots are not filtered.

## D18. How hiding and highlighting combine

Filters and marks hide first; the protocol preview's dimming, and a focus's fading (threat line, path), apply to what is left. *Clear* resets only the protocol preview. Filters and the preview are each analyst's own; marks, and what they hide, are shared.

## D19. Saved maps keep the filters, the marks, and the queries the map was built from

*Map document version 2*

An opened map shows its own marks, not the shared ones: marking and unmarking change only the map's marks, and other analysts' marks don't appear, until the analyst chooses *Share*, which replaces the shared marks with the map's after a confirmation. *Map* (a fresh map) or reloading the page returns to the shared marks. A version 1 map opens with no marks, and filters re-query it connection by connection.

## D20. The API describes itself for scripts, MCP servers and data tools

*EXT-S5*

`GET /api/config` and `GET /healthz` carry `api_version`, an integer (2 now) that goes up only when something is removed or changes meaning; additions (endpoints, parameters, response fields) leave it as it is and are listed in API.md's *Changes*. The OpenAPI document's `info.version` is the same number. `GET /api/config` also has `limits` (every other bound a request is held to; the existing `max_*` fields stay where they are) and `filter`, the filter vocabulary: each field with its type, comparisons and whether it takes a range, the operators, the protocol names and the grammar, all taken from the parser itself. `GET /api/protocols` counts the flows of each protocol in a time range (and filters): a case's whole span by default, Security Onion's last `TB_MAX_WINDOW`.

## D21. The API in OpenAPI

The API is described in OpenAPI 3.1 (EXT-S4), generated from the code: the request and response shapes are pydantic models in `threatbridge/apidoc.py`, with each field's description, and the paths and methods are the Flask app's routes. `python -m threatbridge.apidoc` writes `threatbridge/openapi.json`, which is committed and served at `GET /api/openapi.json`. A route without a description there, or a description without a route, stops it. pydantic is needed only to generate and test the document, not to run the service. Every response schema lists every field (no others allowed). Tests check that the committed file is exactly what the generator writes, that it is valid OpenAPI, that every response the API tests get matches its schema, and that every example in it matches its schema. API.md keeps what a schema can't say: the conventions (authentication, times, windows, the time range, filters, queries as POST, writes, errors), the version and its changes, the filter grammar, what marks and suspect connections mean, the map document in prose, and an index of the endpoints, one line each, which a test holds to the document's operations. Parameters and fields are described only in the document.

## D22. The saved-map format

The saved-map format (map document version 2, D19) is a stable interface (EXT-S6): a JSON Schema in the OpenAPI document (`MapDocument`, generated like the rest) and a section of API.md; changes are listed in API.md's *Changes*. The server keeps a map as it is sent: it is not checked against the schema, as the map itself reads only what it understands.

## D23. Local mode's login and Host check

Local mode (`python -m threatbridge`, plain HTTP) guards itself, as the container's mutual TLS does not apply.

1. Host check: a request is answered only if its `Host` header names `localhost`, `127.0.0.1`, `[::1]`, the listening address (unless it means every interface) or a name in `TB_ALLOWED_HOSTS`; otherwise 421, before any other check. This stops DNS rebinding.
2. Login: at start-up a new random token (or `TB_TOKEN`, at least 20 characters) is printed in an address; opening it sets a cookie named after the port (`HttpOnly`, `SameSite=Lax`) and redirects to the same address without the token. Every request then needs the cookie or `Authorization: Bearer <token>`, compared in constant time; otherwise 401 (the map's page explains what to open). `--no-login` turns login off, with a warning; the Host check stays.

## D24. Supply chain

Python packages are managed with uv: `pyproject.toml` lists the dependencies as ranges and two groups (`test`, `lint`), `uv.lock` the exact versions with hashes. The container (a build stage with uv, base images by digest) and every CI job install only from the lock file, and Playwright only from `package-lock.json`. GitHub Actions are pinned to commits. No requirements files are kept; one is exported from the lock file for pip when needed (and attached to each release). Dependabot proposes updates for all four kinds. Releases are signed source archives only: a tag `v<version>` matching `pyproject.toml` publishes the `.tar.gz` and `.zip`, the exported requirements file and `SHA256SUMS`, each with a Sigstore signature (keyless, GitHub's identity) and a build provenance attestation. No container image is published.

## D25. Inside hosts and who talked to an address

*ATK-11*

*Inside* is `TB_INTERNAL_NETS`, by default the private, shared and link-local ranges (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, fc00::/7, fe80::/10); an invalid entry stops start-up. Given an IP, a CIDR, or a domain name (also `*.suffix`, standing for the addresses the capture's DNS answers gave it; never a live lookup, which answers today's addresses), every inside host that exchanged flows with it either way, in the time range (the whole case without one), with flows passing the filters, is listed earliest first contact first, up to 1,000; excluded hosts and the target's own addresses are left out. The first N (the toolbar's) are drawn with their connections, each the way it went, 500 connections at most: a host whose own would be more is listed with the rest (a /8 drew 9,967). Each of those has *Add*, which asks first above 500. From the side panel (*Who talked to it*) or a host's menu (*Inside hosts that talked to it*). Re-run with the filters like any query the map was built from.

## D26. Beacons and long connections

*ATK-12*

When a case is built, each group of flows with the same source, destination, destination port and protocol and at least 5 flows is scored 0 to 1 (`beacons.py`): the mean of a timing score and a size score, each the mean of a symmetry part (1 - |Bowley skewness|) and a spread part (1 - median absolute deviation / median, at least 0), of the intervals between starts and of the bytes; after RITA's published method, not its code. A beacon is a group scoring at least `TB_BEACON_SCORE` (0.8) over at least `TB_BEACON_MIN` (10) flows, active in the time range; scores are of all the case's flows, so filters don't change them. A flow is long from `TB_LONG_CONNECTION` (1 h); pairs with long flows open in the time range that pass the filters are listed. Both lists leave out excluded hosts, best (highest score, longest) first, those to outside addresses before the rest, up to 10,000 (`/api/flagged`; D44). On the map a beacon's connection has a diamond halfway along, a long one a square, and the details panel says why; *Add* draws a listed one. Filter words: `beacon` (case backend; Security Onion refuses it) and `long` (both). The case store's version goes up, so existing cases are rebuilt once.

## D27. DHCP leases

*ING-9*

Evidence files are recognised as DHCP logs by their content: Windows DHCP server audit logs (events 10, 11, 20, 21 assign; 12, 16, 17, 18 end; times in `TB_DHCP_TIMEZONE`, an IANA zone; unset, UTC, which the log, the host's details and the report say; the hour that comes twice as clocks go back is told apart by the line before; no lease length), ISC dhcpd leases files (each lease from `starts` to `ends`, UTC or `epoch`; of blocks about one lease the last counts; one no longer active is over at its `ends`, an abandoned one at its `starts`), Zeek's `dhcp.log` (tab-separated or JSON lines: an ACK assigns `assigned_addr` for `lease_time`, a RELEASE ends `client_addr`). A name the client chose can't hide its lease: lines end only at line feeds, quotes are text, and with commas in the name the MAC address is looked for; a line that could be read more than one way is counted, and ends the lease before it. DHCP messages in captures, to and from clients or relays: an ACK assigns its address for its lease time, a RELEASE ends it, and a client's DISCOVER or REQUEST gives its host name. A machine (MAC address) holds an address from its first assignment through renewals, to the latest lease end seen; the holding ends at a release or expiry (at most its lease end), or when another machine is given the address; with no lease end known it stays open until one of those. An end that names no machine is of whoever held the address. What happened in one second is taken in the order it was written. Each holding keeps its host name and the files it came from. They are kept in the case store, so a changed DHCP log or `TB_DHCP_TIMEZONE` rebuilds the case. Hosts stay keyed by address: a host's details name the machine holding its address at the host's time (its anchor), and an address more than one machine held in the time range gets a dashed orange outline (outside the border, which says whether the host was expanded) and a list of its holders in the details (ING-10).

## D28. Accounts on hops

*ING-11, ATK-13*

Evidence files are recognised as Windows Security event logs by their content: `.evtx` files, read with the `evtx` library, or JSON lines of the same records as `evtx_dump` writes them. Four events: 4624 (a logon; network logons only, types 3, 8 and 10), recorded on the host logged on to, from `IpAddress`; 4648 (explicit credentials), recorded on the host they were used on: from there to `TargetServerName`, if that is another host, and from `IpAddress` to there, as Microsoft describes the field, unless `IpPort` is a service's port: then `IpAddress` is the server's (seen in a published event; not yet checked on a real domain); 4768 and 4769 (Kerberos tickets), recorded on the domain controller, for the client at `IpAddress`, and for 4769 also the client's connection to the host of `ServiceName`. Failed logons (4625) are not read. Machine accounts (`WS01$`, `WS01$@DOMAIN`), `ANONYMOUS LOGON`, and the host itself (loopback, no address) are left out. A computer name is turned into an address at the event's time: by `TB_HOSTS_FILE`, the analyst's own word, then DHCP (D27; a name two machines held at once is unknown), then the capture's DNS answers (the nearest in time); a full name matches the same full name, and any name its first label (in the hosts file, not another full name). An event that tells the client's port (`IpPort`) labels the flow from that port that was open within `TB_LOGON_TOLERANCE` of it, or none: another connection isn't the one. Any other labels the one flow between its two ends that started within `TB_LOGON_TOLERANCE` (default 2 minutes) of it: on a port the event implies first (SMB, RPC, LDAP, WinRM or SQL Server for a type-3 logon; HTTP(S) for type 8; RDP for type 10; Kerberos for a ticket; the service's ports from a 4769's service class), then the nearest in time. Events that put the same account on the same flow by the same event give one label. One user has one name, however the events spell it (`CORP\alice`, `alice@CORP.EXAMPLE`, `corp.example\Alice`): a domain's DNS name goes with the short name whose accounts have the same domain SID, or, when no SID says, that is its first label; the spelling with the short name is shown. The labels are made when the case is built and kept in the case store; a changed event log, hosts file or `TB_LOGON_TOLERANCE` rebuilds the case. They are labels only: nothing is weighted, scored or ranked by account (see IR_PLAN.md, item 4, on US10505954B2). Shown: each flow's accounts in the flow list (the events in its tooltip), a connection's accounts in its details (`/api/accounts`), each hop's accounts under a path in the side panel, with an account that differs from the hop before it in orange, and an `accounts` column in the CSV export.

## D29. Placement

*Item 9; INT-10*

A map with no host placed yet (a new map) is laid out in rings (owner, 2026-12-25; a tree until then, which put fifty peers in one row with 1.8-pixel labels): the IOC host in the middle, the hosts connected to it around it, 110 units apart in rings 100 apart, or 90 apart where that saves a ring. The rings are stretched to the view's shape (at most 2 to 1), and each is turned, and its hosts moved a little where there is room, so that few of its connections pass over a host inside it. In a ring the hosts are in the order of first contact; those with most connections of their own are in the outermost, where they have room. Hosts further away are placed as new hosts are. The same map in the same view gives the same places. A new host goes next to a host already placed that it is connected to (of those, the one fewest hops from the IOC host): on rings 110 units apart around it, first on the side away from that host's connections placed before (straight down if none), nearest first; a place is free if no host is within 80 units, no connection from that host passes within 20 units of a host there, and the new connection passes within 20 units of none of its hosts. A host connected to none placed, or to one with no free place left around it, goes around the map: the first free place on the smallest ring that has the whole map inside. Then *Fit*, automatic (owner, 2026-11-25: "'Fit' should be automatic, where nodes try to maintain an even amount of distance between themselves and other nodes"): hosts closer than 110 units push apart and connected hosts further than 165 (for a host with many connections, the size of the rings they need) pull together, a little each round, until none moves more than half a unit (80 rounds at most); a host the analyst dragged stays where it was put and the others make room around it; then the view takes in the whole map, at the map's size then. It follows every change to the hosts on the map: expansions, threat lines, paths, re-queries with filters, removing a host. Nothing else redraws the map: *Tidy* ("a right-click or button which organizes and completely redraws the map"; the toolbar, and the map's own menu: right-click its background) lays it all out again as a new map, hosts placed by hand too, after asking when there are any (D37). *Fit* is also in the map's menu, to bring the map back into view after panning or zooming by hand (it no longer has a toolbar button). Earlier the same day the view moved only on request ("the map only gets redrawn when the analyst requests it"); automatic Fit replaces that, and Tidy keeps it for redrawing. What the marks hide keeps its place. A saved map, and the working map kept for a reload (D32), keep the places and which hosts were dragged (`pinned`); a host saved without a place is placed as a new host. Our own code (no layout library).

## D30. Timelines

*Item 9; ATK-14*

Clicking a path in the side panel (attack paths, paths between two hosts) shows its timeline in the details panel: one entry per hop, with the time the hop could be made at, the gap since the hop before, its hosts, when its flow started if it was open already, whether it was a call back (D41), protocol, ports, packets and bytes, and its accounts (D28). Clicking a connection, with analysis on, adds its threat line's timeline under the details, folded: each connection of the line by its first flow, with the gap since the one before, its part of the line (earlier, selected, later: the map's violet and teal), its flows, destination ports, protocols, and the accounts on the line's flows that pass the filters (`/api/threatline` gives `accounts` per connection in a case with Windows events). *Copy* puts the timeline on the clipboard as tab-separated text with a header line, numbers unformatted. The report (D31) includes the timelines.

## D31. The report

*Item 9, and fix plan item 41; INT-11*

*Report* (side panel, beside *Export CSV*) saves three files named after the map (as the CSV): a self-contained HTML file, the same report in Markdown, and the map as a PNG, which the Markdown links to. *The findings come first* (until 2026-12-25 the evidence files' digests did, and the attack paths were on page 19 of 20): the marked hosts with their names, times and notes; the attack paths and the paths between two hosts, one row each (hosts, first and last hop, protocols, accounts); the threat line highlighted, with its timeline; the map; the case; the filters and the shared exclude list. *The appendix* has what they rest on: each path hop by hop (D30), the marked and suspect flows (`/api/export`, as the CSV) in time order, the hosts on the map with every name and its source, the queries the map was built from (their Window, the time searched and how many peers of how many), the evidence files (case backend) with size, modification time, SHA-256 and whether each is unchanged, changed or missing since the case was built, the clocks, what wasn't read, and the server's settings. *Each result says what it was worked out with*: Window, hop limit, time range, filters and exclude list, as the server used them (`made_with` in its answer), not what the toolbar says when the report is made. The exclude list is read again then; if it has changed since a result was found, that result says what was excluded. The report says how many connections the marks hide and which queries found more peers than are drawn. *The picture* is at most 4,000 pixels a side, with a legend of what is on the map, drawn by the map's own styles. The digests are computed when the report is made, not when the case is built: `GET /api/evidence` starts hashing in the background on the first ask and reports progress, the map asks again until done, and the digests are kept until a file changes. Built in the browser through the DOM, so evidence and notes stay text; the HTML file carries its own Content-Security-Policy (no scripts, images only from `data:`); Markdown escapes backslashes, backticks, `*`, `_`, brackets, `<`, `>`, `|`, `&` and `~` in every value and turns line breaks into spaces. The tool's version (`/api/config` `version`, the same as `pyproject.toml`) and the time it was generated are at the top.

## D32. Keeping the analyst's work

*Item 14; INT-12, INT-13*

Enter in *Host / IOC IP* or *Anchor time* maps the host; Enter in *Window* or the time range recomputes the attack paths, what the marks keep and the list of beacons, and otherwise changes only what is asked next, and Enter in *N* nothing: none of them discards the map. *Map* asks before discarding a map worked on beyond its first expansion, or opened from a file or the saved maps ("Discard this map (N hosts) and start a new one from X?"); Cancel keeps it. The working map (the saved-map document, D19, with the opened map's name if its own marks are shown) is kept in the tab's session storage 300 ms after each change, with the page's address; loading the same address in that tab (a reload) over the same evidence (D50) restores it, hosts in their places, with the shared marks unless it showed its own. Another address, or another tab, starts afresh; storage that is full or blocked only loses this. *Remove* on a marked host in the side panel asks first, naming the marked flows that go with it, for everyone or in this map. *Remove from map* asks first too, naming the connections that go with the host (owner, 2026-11-25); it changes only this map. What else asks first: D37.

## D33. The keyboard

*Item 14; INT-14*

Every input and drop-down has an accessible name (its label, or `aria-label` where a visible label would clutter a side-panel form). *Open file* is a button (the file input is hidden behind it). The map takes the focus (Tab). *Find host* (toolbar): Enter selects the host whose address is the text, else the first whose address starts with it, centres it, shows its details and gives the map the focus; one not on the map is said so. With a host or connection selected, the context-menu key or Shift+F10 opens its menu at it, the first item focused; ArrowDown and ArrowUp move through the items (round the ends), Home and End go to the first and last, Enter or Space chooses, Escape or Tab closes and gives the focus back to what had it, the map or a row of the list; down or up goes into a menu opened with the mouse. Enter on the map expands the selected host, as a double click does, or traces the selected connection's threat line (D46). With nothing selected, the same keys on the focused map open the map's own menu (*Tidy*, *Fit*). Path entries and saved-map names act on Enter or Space. The focused item, the map and entries show it. Since fix plan item 46: the arrow keys on the map select the host nearest that way (at most as far to the side as along; the IOC host when nothing is selected), bring it into view and show its details; Escape is a click beside it; a click on the map gives it the focus. A connection is selected in the list under the map (D47), which a selected host limits to its own. A screen reader is told the map's size when it reaches the map and what is selected: a host's address, name, whether it is the IOC host, outside or compromised, and its connections; a connection's hosts, protocol, port, flows, bytes and what it is part of. A list drawn again (an entry removed, a flow marked, another analyst's change) keeps the focus on the same button of the same entry, else on the entry now in its place, else on the box its entries come from. Every text has a contrast of at least 4.5 to 1: rows not in what is lit up are grey, not see-through.

## D34. Readable maps

*Item 14; GRA-5*

The IOC host is a diamond (Cytoscape's `round-diamond`: this version misses clicks at the centre of a plain one) with a white border, besides its colour (D47); an expanded IOC host's border says how it was expanded, as any host's. Labels have a dark plate, so lines behind them don't cut through, and are sized with the map (12 units; fifty peers in a 1400×850 window: 11.7 pixels, at least 9): zoomed out they shrink, and they are never hidden (owner, 2026-11-25; they were hidden below 8 pixels before). Hosts are kept 110 units apart however many there are (D29), so a bigger map takes more room rather than crowding its labels (until 2026-11-25, *Tidy* spread a map of more than 25 hosts out by √(hosts / 25), at most 3 times). Timestamps in the details panel and side-panel lists never break across lines; other long values wrap only where they must.

## D35. Measuring

*Item 13; EVA-1, EVA-2*

`evaluation/measure.py` looks for attack chains with known hops the way an analyst would, from two indicators: the victim's first contact with its command-and-control address, and an alert on the chain's last hop. Suspect connections (the victim marked at that contact): the true hops found at their times, and the hosts pointed at. Attack paths (victim at its contact to the last target at its time): the true hops' host pairs on a listed path (a path shows the earliest flow of a pair that keeps the order), whether the chain itself is listed, the paths and their hosts. Threat line (through the alerted connection): the chain's hosts on it, and its hosts. Each against the hosts active over the chain's span, with the milliseconds each took, and how many true hops have a flow of their pair near their time at all. The synthetic case: a seeded day of office traffic (300 workstations, 30,000 flows) with three chains through the busiest workstations on common ports and three through the quietest on rarer ports (after Apruzzese et al.); CI holds floors set at the first numbers less a margin (`tests/test_detection.py`). Public data: `python -m threatbridge.lanl` reads a slice of LANL 2015's flows (Kent 2015; CC0) from its first red-team logon, computers as stable made-up addresses, and takes each host the red team reached from that first source, in time order through its logons, as a chain; a logon matches a flow of its pair within a tolerance (default 120 s). DARPA OpTC is not loaded: its ground truth is a written report, whose labels would have to be transcribed; its flows are Zeek logs, which the case backend reads, in about a terabyte of data. Results: `docs/RESULTS.md`.

## D36. Zeek logs

*ING-12; owner, 2026-11-25: "Zeek logs MUST be able to be parsed"*

Evidence files are recognised as Zeek logs by their content: the tab-separated format with Zeek's header (`#separator`, `#fields`, `#types`, its unset and empty markers, sets and vectors split on `#set_separator`), or JSON lines with dotted (`id.orig_h`) or nested (`{"id": {...}}`) keys and epoch or ISO 8601 times; plain or gzip-compressed, as Zeek archives them. `conn.log`: each record a flow, oriented as Zeek oriented it; start `ts`, end `ts` + `duration` (unset: 0); packets `orig_pkts` + `resp_pkts` and bytes `orig_ip_bytes` + `resp_ip_bytes` (unset: unknown); protocols the services Zeek named, `ntlm` and `gssapi` last (D38), else a well-known port's, as for NetFlow; refused connections (`conn_state` REJ) kept off the map, as from captures and in Security Onion; ICMP without ports, as from captures; records without two addresses, a time or a protocol left out with a warning. `dns.log`: a NOERROR answer maps its query and each name among its answers to each address among them, at its time (the capture's DNS answers, D9). `dhcp.log`: D27, gzip included. Other Zeek logs are recognised and skipped, even when named. Several conn logs are read at once in worker processes (D13). What several Zeek sensors recorded is one flow (D60). Captures or NetFlow given with Zeek conn logs are read too, with a warning: a connection in both counts twice.

## D37. Asking first

*Owner, 2026-11-25: "Anything that removes data in a way that a simple 'undo' won't fix, especially if it removes data teammates are working with should have a confirmation. Tasks that are projected to take a very long time (estimated to take more than 5min) should have a confirmation with an estimated time to completion."*

The map has no undo (INT-S1), so a change that loses something asks first, naming what goes and for whom; Cancel changes nothing. Every analyst's: adding to the shared exclude list (host menu and side panel; what an entry hides doesn't come back to a map by itself) and removing from it; unmarking a host (host menu and side panel, naming the marked flows that go with it) and unmarking a flow (flow list, a connection's menu, side panel); marking a host marked already with other times; replacing the shared marks with an opened map's (*Share*, D19); saving over a saved map, and deleting one. This map's ("for everyone" becomes "in this map" with an opened map's own marks): *Remove from map*; discarding a map worked on (*Map*, opening a saved map or a file, D32); *Tidy* when hosts were placed by hand. Not asked: what the analyst can simply do again (marking, filters, *Clear*, *Fit*, expanding, dragging). Marking a host or flow marked already keeps its note: the map sends none, and the server keeps the note it has, which another analyst may have written since the page's copy. Long tasks: one projected to take more than 5 minutes (300 s) in all says about how long is left and asks whether to go on. Building a case (`--case`): projected after its first 10 s of reading, from how much of the evidence is read, times 1.7 for the stages after reading (measured: 15.6 s in all for 9 s of reading a pcap, 23.7 s for 18 s of a Zeek log); asked in the terminal, `Stopped.` if not; with `--yes`, or without a terminal, it goes on and logs the estimate. The report (D31): hashing the evidence files, estimated before it starts from how long the first 64 MiB of the largest file take to hash and the total size (`GET /api/evidence/estimate`); the map asks, and while hashing shows the time left. Not the LANL loader (D35): it measures the tool on public data and isn't part of an analysis. Other requests the analyst waits on show the time they have taken, with Cancel (PRF-S3).

## D38. What a flow says of its connection

*Owner, 2026-12-25: rebuild cases once for all three*

1. Whether it got through: refused (a SYN answered only by a RST; Zeek's REJ) or denied (a firewall's NetFlow event, or a router's forwarding status, 128 to 191). Those that didn't stay off the map and are never part of a path, a threat line or a suspect connection, so a port scan doesn't swamp the map; the case summary counts them, and a filter that names `refused` or `denied` shows them (fix plan item 8). A SYN nobody answered is mapped.
2. The bytes each way, unknown where the evidence has only one half (item 10).
3. Every protocol Zeek named, the first that isn't an authentication helper before the rest; `NOT SMB` means none of them is SMB (item 9).

## D39. What wasn't read

*Owner, 2026-12-25: "Skip parts, ask about files"*

Every path given is read, or named with the reason. *Parts* of a file (a damaged record or line, a packet that can't be decoded, an impossible time, a frame or link type not read, a file cut off) are skipped and counted, and never stop a case. After damage in a capture, reading goes on at the next records that make sense: three in a row whose lengths, fractions of a second and times agree. So does it where captures were joined end to end. A packet whose time is far from its neighbours', with none that agree, is taken as damaged. *Whole* files and folders that can't be read (no permission, empty, a broken link, a pipe, an archive, damaged from the start, nfdump missing) are asked about once while looking for files and once after reading; in the terminal, with the files that share a reason named together. Where nobody can answer, that is an error, unless `TB_SKIP_UNREADABLE` or `--skip-unreadable` says to go on. Listed without a question: a stray file in a folder that neither looks nor is named like evidence, the file nfcapd is still writing, and a copy (the same contents, or the first part of another file's; compressed or not), which is read once. Zeek logs that aren't used are only logged. An explicit path that doesn't exist is an error. The list is kept with the case, so a reopened one shows it and asks only about what is new; when nfdump was missing and is there now, the case is rebuilt. Shown: a count in the status line, the list in the side panel and the report, and `case.unread` in `GET /api/config` (the first 200 entries). Not counted: ARP, LLDP, spanning tree and other frames that never carry a connection, and later pieces of fragmented packets. Limits: damage that leaves a record plausible can't be seen (a changed address, a packet cut out whole).

## D40. The case database is replaced whole

The case database (`--db`, `TB_CASE_DB`) is only ever replaced whole. A build writes `<file>.new` beside it, under the lock, and renames it into place when it is on disk; one that fails or is killed leaves the old case as it was, and what it left is removed by the next. A server that has the case open keeps the file it read, in every thread, though a second start has replaced or removed it. The file's permissions stay, and a link stays a link. A file that isn't a case database, or is damaged, is never replaced.

## D41. When a connection can carry an attacker on

*Owner, 2026-12-25; fix plan items 23 to 25*

It replaces "each hop starts within the Window of the one before".

1. *Open sessions* ("Yes, start to end"): a connection can be used at any moment from its start to its end, so a session opened before the host was taken over counts.
2. *Leaving a host* ("Any time after"): a marked host may be left at any later time, as it stays compromised. The Window applies only at hosts nobody marked: they are left within the Window of being reached. The hosts of a *Paths between two hosts* query count as marked.
3. *Two optional times* on a mark: *in by* bounds the moves into the host, *active from* the moves out of it. An unknown time bounds nothing. An alert sets only *in by*, so what the attacker did there before it stays visible.
4. *Calls back* ("One step, marked hosts"): a host that connected to a marked host, while the attacker was active on that one, may be controlled through it (a reverse shell). It shows as a step the other way: hollow arrow at the host that called, thick or dashed as suspect connections and paths are. Not a connection that can have been the attacker's own way in: one open, within the time range, by the time they were in, and once they were active on the caller if it is marked. It is one step: suspect lines don't go on from the host that called, and a path may start with one, out of a marked host. Threat lines don't show them.
5. *Contacts*: a host on the map keeps the first and the last time a query reached it; the menu offers either for a mark, and expanding covers both.
6. *Every selection by time* (time range, expansions, flow lists, suspect flows) takes what was open in it. Security Onion and demo modes go by when a connection started. Checked against brute force on random graphs.

## D42. Clocks that differ

*Owner, 2026-12-25: "Where two sources saw the same connections, the difference is worked out from them, corrected, and stated in the report. Where they share none, a setting applies, 5 s by default."*

A *source* is what has one clock: a sensor's captures (files in one folder, named alike but for their digits, none beginning before the one before it ends), a NetFlow exporter's records in one folder, a Zeek sensor's logs (one folder and name, whatever the day and hour they were archived under). Two sources share a connection if both saw a TCP connection start between the same addresses and ports. Three shared connections are enough. The difference is the median, worked out anew every ten minutes with ten connections or more, and in proportion in between, so a clock that runs fast, or was set right halfway, is followed. A shared connection more than 5 s off the rest doesn't count; if half of them are, nothing is measured. Sources are linked through others. The reference is the source whose clock most others agree with within a second and, of those, the one that saw the most connections: nothing in the evidence says which clock is right. A difference of 0.1 s or more is corrected in everything the source gave: connections, DNS answers and DHCP messages. Captures are then read a second time, as packets are merged in time order. What is left is a tolerance in every comparison the searches make between two connections, or a connection and a mark: how far apart 19 of 20 shared connections still are, and, where some sources share none, at least `TB_CLOCK_TOLERANCE` (5 s). The analyst's own time range is exact. One source needs no tolerance. Stated: in the log, the status line, the side panel and the report (each source, its difference, how many connections say so), and `case.clocks` in `GET /api/config`. Limits: Windows events and Windows or ISC DHCP logs aren't compared (D28's tolerance covers the events); connections seen on both sides of an address translation aren't the same; two sensors' captures in one folder, named alike but for a digit and never overlapping, are taken as one sensor's.

## D43. Searches end when they are done, or when nobody waits

*Owner, 2026-12-25: "No limit, working Cancel"*

1. *No limit.* A search for paths runs until it has every path, or one more than it lists. It isn't cut by steps or seconds, so "no path" means there is none. It remembers each dead end (leaving this host at these times leads nowhere within this many hops, for a path that has been at these hosts) and goes down it once. With the default 6 hops, searches that ran for 20 s or gave up now take under 4 s on 300,000 connections; with 10 hops or more a dense network can still keep one busy for minutes, as finding paths that never visit a host twice is hard in general.
2. *Cancel* closes the request's connection; so do closing the map and a newer search that replaces this one. The server looks at the connection ten times a second while it works and stops when it is closed: searches, the graphs made for filters, and database queries.
3. *The same search asked twice* (two analysts, two tabs) is made once, and goes on while anyone waits for it. The last 8 answers are kept; what they depend on (marks, filters, excludes, times) is part of what is asked, so none can be out of date.
4. *Quick changes* of the marks ask once, and an answer that is out of date is no longer waited for.
5. *D37 holds*: once 10 s of work on the attack paths between marked hosts show that they would take more than 5 minutes, the server says how long (409, `seconds`), and the map offers to search anyway. That takes a repeat with `go_on`. The time of a search between just two hosts can't be projected; it shows how long it has run, with Cancel.
6. *A search that didn't finish* (cancelled, or an error) says "The search stopped early", never that there is no path.

## D44. The order and the length of the lists of beacons and long connections

*Fix plan item 29*

In a test intrusion the control server's beacon came 315th of 350, as regular traffic inside the network scored higher; only two of the 350 left the network, both the attacker's.

1. Those to addresses outside `TB_INTERNAL_NETS` come first, then those to inside hosts, each part under its own heading and in D26's order.
2. Excluded hosts are left out before a list is cut, so excluding a busy server never empties it.
3. The map gets up to 10,000 of each (`limits.flagged`), so every one of them is marked where it is drawn. The side panel lists the first 20, says how many there are, and lists the rest on *Show all*.

## D45. Suspect connections in two strengths

*Owner, 2026-12-25: "Two strengths"*

Nearly every connection drawn on a map can lead to or from a marked host: in the synthetic attacks (D35), with the first and the last host marked, 64 to 87 of the 81 to 91 drawn.

1. *Red* are the marked connections and those on an attack path between two marked hosts: by the rules of attack paths (D41) and over drawn connections only, whether or not the path is among those listed. In the same attacks 3 to 9 were red, with all three of the attacker's. With one host marked, none is.
2. *The other suspect connections* keep the colour and width they had, dashed. The details panel says which are on such a path.
3. *Exact.* A connection is red if and only if one such path goes over it, which is looked for per connection, as there can be too many paths to list. On maps of up to 2,000 connections it took under 3 s, on 60 hosts all connected to each other 5 to 13 s. So the map asks for it (`/api/joining`) once the rest is shown, and says so when the search didn't finish (D43).

## D46. One click, one failure or one late answer can't spoil a map

*Owner, 2026-12-25: "Click selects, double-click expands, and a click on a connection never adds hosts"*

1. *Clicks.* A click on a host selects it and shows its details; a double click expands it in the toolbar's direction. A double click is two clicks on the same host within 0.4 s; two quick clicks on two hosts are not. A click on a connection lights up the part of its threat line that is on the map, says how many of the line's hosts aren't, and offers to add them. Neither adds or moves anything. Enter on the map does the double click's work.
2. *A map is replaced whole.* A new map, and the same map with other filters, is asked for aside and takes the place of the one shown once every answer is there. An error or Cancel leaves the map and the filters as they were. A query the server refuses (400) is left out and named; it isn't called "found nothing". Queries made meanwhile are asked again with the new filters, too, and changes made in quick succession are put together.
3. *Late answers.* What was being asked for a map that has been replaced is given up, on the server too, and never drawn on the next one.
4. *A connection never shrinks.* When a second query finds a connection already drawn, the answer over the wider time stands. If neither takes in the other, it is asked for again over both (`POST /api/edges`).
5. *No time given* means the end of the evidence going back and its start going forward (with the time range, if set), not today; Security Onion goes by now, as before.

## D47. The list of connections, names, volume and colour

*Owner, 2026-12-25: names beside addresses, colour for meaning only, "and a strip under the map with connections in time order. The strip is open when a map opens, about five rows high; its size is remembered"*

1. *The list.* One row per connection drawn, by first contact: the time, the hosts, the port, when it was active, its flows and its bytes. Each column but the activity sorts it; by *Volume*, the most first. It lists 500, and all when asked. The activity is a bar per stretch of time, as high as the share of flows open in it (`POST /api/activity`; at most 120 stretches, of 1 second to 12 hours or whole days; Security Onion: flows started in it). Selecting a host limits the list to its connections, selecting a connection chooses its row, and clicking a row is clicking the connection. Its height, and whether it is closed, are remembered in the browser.
2. *Names.* A host shows its address, always, and above it the best name it had at its time: the hosts file's, then DHCP's, then what DNS answers gave (`names.py`). Names in evidence can be an attacker's choice: characters that don't print or turn the text's direction are written out, an inside host's name is cut at its first dot, and a long outside one keeps its end, so `login.microsoft.com.evil.example` can't pass for Microsoft. The details list up to 10, each with its source. Post-mortem mode only.
3. *Volume.* A connection is as wide as its bytes, on a logarithmic scale from 1 (100 bytes or fewer, or not known) to 8 (10 GB); its label still gives the flows.
4. *Colour* says what something means, not which end was asked: inbound and outbound no longer differ, as the arrow says it. Addresses outside the inside networks are yellow rounded squares; the IOC host is blue, as red means compromised. Every colour has a contrast of at least 3 to 1 with the map and the panel, and any two whose meanings differ are at least 10 apart (CIEDE2000), for analysts with protanopia, deuteranopia and tritanopia, too (`test_colours.py`).

## D48. An empty answer says why, and the first map looks both ways

*Fix plan item 42*

1. *Why nobody was found.* "Top 0 of 0" stood for an address that isn't in the evidence, a wrong time, a filter, a port scan that got nowhere, and a host nobody talked to. The status now says which: the address is not in the evidence; the filters or the exclude list hide N hosts; N hosts tried and nobody got through; nobody connected to it, with how many it connected to in that time, and when it had connections this way at all; or the window is outside the time range. The server finds this (`nothing` in `/api/neighbors`) only when there is nobody to show; with Security Onion that is one more search, and the answer stands without it. The lists of paths name the hosts asked about, or marked, that are not in the evidence (`absent` in `/api/paths`), as a mistyped address looks like one nobody attacked. The report says the same of each query.
2. *Both directions.* A workstation is rarely connected to, so a first map that looks inward was often one host. *Direction* has *Both*, the default: who connected to the host before the anchor, and who it connected to after, each up to N. With no time typed, both look back over the last Window of what can be shown, as nothing comes after its end. Double-clicking a host expands it the same way. SOC's two actions still open one direction.

## D49. The side panel

*Fix plan item 43; INT-18*

In a made-up intrusion with three marked hosts it was 5,800 pixels tall, most of it paths and beacons, with paragraphs of hints between them.

1. *It folds.* Each part has a title with how much is in it (hosts marked, paths, beacons and long connections, what the clocks and the unread files come to, saved maps, excluded entries), and folds under it. At first the marked hosts and the attack paths are open; after that each part is as the analyst left it, in that browser. A part that has the answer to what was just asked (paths between two hosts, who talked to an address) opens and comes into view, which isn't remembered.
2. *Details come first*, and are there only while something is selected; clicking a host or a connection scrolls to them, and a new map clears them.
3. *Attack paths* lists the three shortest of each pair, and the rest of those found behind a button.
4. *No hints* (owner: "visual clutter and patronizing"): the paragraphs are gone, and so is "Click the background to clear". What they said that isn't plain from the page is in [MAP.md](MAP.md).
5. *The legend* explains only what is on the map, and stays in sight below the parts.

## D50. A map knows which evidence it was made from

*Fix plan item 44*

A reload over a new case showed the last case's map as if it were from it. `/api/config` gives a tag of the evidence (`evidence`): for case files, of their names and sizes, so it is the same on another machine and another with any file added or changed; for Security Onion, of the server and index asked. The working map (D32) keeps the tag it was last worked on over, and is restored only over the same. Over other evidence the page starts empty, says that the map open here before is from other evidence, and has a button to open it: a file added to the case mustn't cost the analyst the map. A saved map keeps the tag it was made from (`evidence` in the map document); opening one from other evidence says so, and so does the report, until every query is run again (a filter added or removed). Maps saved before 2026-12-25 don't say, and nothing is said of them.

## D51. Whose change moves the map

*Fix plan item 45*

What this analyst does fits the map as D29 says. What another analyst's marks do (shared marks are read every 5 s) moves nothing (nor does the status line, which always has room for two lines): the hosts on the map stay, new ones (of attack paths) go to free places beside them, and the view stays, also when names come later or a search the analyst's own mark started has failed. Hosts that came to the map out of view, new or no longer hidden by a mark, are counted over it (*2 host(s) outside the view*) with a *Fit* button, until they are in view. When this analyst's own change hides or brings back hosts and the whole map was in view, it is fitted again, so what is left fills the view; if they had zoomed in, the view stays. A host removed from the map (D32) isn't brought back by attack paths, which are searched again after every change to the marks: the path is listed, and drawn without that host. Asking for something that has it (*Paths between two hosts*, an expansion, a threat line, an entry of a list) puts it back.

## D52. Peers by volume

*Fix plan item 47*

*Top N* (most connections) left out a host that had read gigabytes in two connections. A third order, *Volume (most bytes)*, takes the N peers with the most bytes, both ways together, of the flows that pass the filters in the time searched. Peers whose bytes the evidence doesn't give come last, and the status says how many they are. Case files: every peer's bytes are summed in the case database (0.5 s for a server with 280,000 flows). Security Onion: Elasticsearch's own ranking by a sum can be wrong over several shards, so every peer is asked for, as for *Bottom N*, up to `TB_RARE_SCAN_CAP`, and a warning says if it stopped there. *Top N* stays the default. The order is kept with the query, in saved maps, the report and the address (`order=bytes`).

## D53. A busy server's ordinary clients drawn as one

*Fix plan item 36; owner, 2026-12-25: "Yes, last, and never for a host that is marked, on a path, a beacon, rarely seen or carrying an account"*

1. *Who is ordinary.* The server judges the clients an inbound *Top N* search answers with, against each other: one is not ordinary with under a quarter of the usual (median) connections, over ten times the usual bytes, a port or a protocol that fewer than a tenth of them used (up to 50 ports looked at), or a flow with a known account in the time searched. *Bottom N* and *Volume* ask for the unusual ones, so nothing is grouped there.
2. *Who is in a group.* 20 or more ordinary clients of a host that the map has only for their connection to it: not marked, on an attack path or a path between two hosts, a beacon, a long connection, expanded, or connected to anything else on the map. Outside addresses are a group of their own, and so are those whose connections marks make look otherwise (suspect, called back). A host that stops being such leaves its group at once, moving nothing else. A host that is drawn on its own is never put in a group by itself: only new ones are, or all when the analyst asks for it (the server's menu, *Group its ordinary clients*); a host the analyst dragged stays.
3. *What it shows.* One shape with a double border and the number of clients, and one connection with their flows and bytes together. Selected, the side panel lists the hosts, each with a button that takes it out, and the list under the map their connections. *Find host* takes the host out. A double click, Enter or *Show each host* draws them all.
4. *Nothing is lost.* Every count, the list, the report's table (*Drawn as one with*), the CSV and a saved map have every host. Saved maps keep the groups and their places. The rule leaves few or no clients to group where nearly all of them have what sets a client apart: a domain controller's, which call it as regularly as beacons do, or those of a server whose own Windows log is in the evidence, which carry accounts.

## D54. Each case has its own marks, excludes and saved maps

*Fix plan item 48; owner, 2026-12-25: beside each case*

They were in the folder the server was started in, so a client's case started from the same folder had the last client's.

1. *Where.* Beside the case's database FILE, in the folder `FILE.work`. With a temporary database, in `threatbridge-<tag>.db.work` in the start folder (`TB_WORK_DIR`): the tag is the evidence's (D50), so the same evidence finds its work again, no other evidence does, and stopping the server loses nothing. Evidence added changes the tag; the start-up text says which `--db` name keeps the work. Demo data has a folder of its own. Security Onion mode keeps them in the work folder, as before: one server, one network.
2. *Another case in the same database file.* A database made from other evidence is made anew, which would have given the new case the old one's work. If there is work beside it, and fewer than half of the evidence files (by name and size) are the same, the start is refused, and says what to do in either case.
3. *Old files* in the start folder are named at start-up with what they hold and how to use them, and not loaded.
4. *Evidence stays untouched.* Started inside a folder of evidence without a database file, ThreatBridge refuses to start rather than write there. A database put there by the analyst gives a warning, and its files aren't taken for evidence.
5. A setting that names one of the files (`TB_COMPROMISED_FILE`, `TB_EXCLUDE_FILE`, `TB_SESSIONS_DIR`) still goes first, for every case.

## D55. Shared lists

Nothing lost, and every map in step (fix plan items 49 to 52).

1. *A request nobody can read changes nothing.* A body that isn't JSON (empty, cut, nested too deep, `NaN`) was taken for an empty object, so `PUT /api/compromised` wiped every mark and answered 200. It is now a 400 on every endpoint, whatever its content type, and replacing the marks needs both lists.
2. *Sharing can't overwrite what the analyst didn't see.* *Share* reads the shared marks when it asks, and names those that would go and those whose times or notes would change. It sends their version; if someone has changed them since, the server refuses (409) and the map asks again with what is there now.
3. *An exclude reaches every map*, as its question says ("from every analyst's map"). Each map checks the list with the marks, every 5 seconds (`marks_poll`). A host the list covers leaves the map, with those left without a connection; the map's IOC host stays, as do marked hosts left alone. Nothing else moves when it was another analyst's change, and the status line names who left. A host excluded doesn't come back with a filter, an opened or restored map, or an answer that was on its way. The server says which hosts are covered (`excluded` in `POST /api/machines`), since an entry may be a network or a name.
4. *A failed lookup hides nothing less.* When DNS or Elasticsearch doesn't answer, a name keeps the addresses it had, and the list says that the lookup failed. One request at a time asks; the others use what was known, so a slow server doesn't hold up the checks.
5. *A map out of touch says so.* When two checks in a row had no answer (or an error), or at once when the login is no longer valid, the map says since when its marks and excludes are old.

## D56. Who changed what

*Fix plan items 53, 54 and 57; owner, 2026-12-25: a few trusted analysts share a server, sometimes*

1. *Names.* Every mark, marked flow, excluded entry and saved map has the name in the certificate (CN) of the analyst who made it, and when; the side panel shows the name beside each. The server takes it from the connection, never from what a request says. Local mode has no names. Making a mark again as it was leaves it its maker's. Characters of a name that don't print, or turn the text's direction, are written out (as in D47).
2. *The log.* Every change is a line in `changes.jsonl`, beside the marks (D54): when, who, what was done and to what, and what was taken away or replaced, so it can be put back by hand; a saved map's contents aren't kept. A packet download is logged too. The side panel lists the last 200 changes (*Changes to shared work*, folded at first), and the server's own log has a line for each, also under gunicorn, which logged none. The log is only added to. A line that can't be written is said in the server's log, and the change stands.
3. *Not yet:* undo in the page, and revoking one analyst's certificate (they last 825 days; a new CA revokes all).
4. *A trusted network only.* The TLS handshake waits in one of the 32 threads that answer requests, so 32 connections that begin one and stop block the service for as long as they stay open, and need no certificate. [SECURITY_ONION.md](SECURITY_ONION.md) says that only the analysts' network may reach the port; a proxy in front isn't planned.

## D57. A save happens whole or not at all, and requests have limits

*Fix plan items 55, 56 and 58*

1. *A full or failing disk.* A changed list or map goes to a file of its own, is flushed to the disk, and then takes the old one's place. If any of that fails, the part written is removed, the old file is as it was, and the analyst is told that nothing was changed.
2. *Two saves of one map name.* Saves and deletions take turns. A save of a name that exists needs the time the map to replace was saved (`replaces`), and a deletion may have it: if someone has saved the map again meanwhile, the server refuses (409) and the page asks again, naming the time and the analyst.
3. *Limits* are set from the largest honest request. A body: 16 MB (a saved map is at most 2 MB; replacing the marks with as many as the lists hold, each with a full note, takes 12.5). The exclude list: 5,000 entries. A saved map: 50 levels deep (the page's have 4). A map's name: 100 characters of any script; one too long for a file name is kept under its hash. Whatever is refused, or fails, is answered in JSON.
4. *Long filter lists* travel in the request's body once the address would be over 4,000 characters; gunicorn refuses one over 8,190.
5. *Elasticsearch* may refuse a query with more than 1,024 clauses, so the excluded addresses are one clause. Networks take one each.
6. *Certificates and releases.* `make-certs.sh client` refuses the names `ca` and `server`, whose files it would have replaced. The release workflow runs all of CI on the tagged commit before it signs anything.

## D58. Security Onion mode says what its answers lack, and counts exactly

*Fix plan items 59 to 63*

1. *Partial answers.* Elasticsearch answers with HTTP 200, too, when it searched only part of the records. Each answer says it, as text, when shards failed (and why), the search ran into a time limit, a cluster of several was skipped, or no index has the name set in `TB_ES_INDEX`. A field or dataset name that no index has gives short or empty answers and no error, so the names set are looked up (`_field_caps`, `_count`) at the first search and then every 10 minutes, and the answer names the setting that is wrong. An account that may not ask that is no error: the server's log says so. Under the toolbar stands *The map may be incomplete* and why, for as long as the map rests on such an answer: after a reload, in a saved map and in the report too. A flow list and the bars of the list of connections say it of themselves. A domain name on the exclude list whose DNS records were read in part keeps the addresses it had, with those found added, and its entry says why (also when it has over 1,000).
2. *Top N.* Each shard of an index knows only its own first peers, so counts were short and a peer that is second everywhere, first in all, was missing. Now each shard names its first 1,000 and those named are counted again, exactly. If a peer that wasn't named could still belong among the N shown, every peer is counted, as for *Bottom N*, up to `TB_RARE_SCAN_CAP`; only beyond that does a warning say that other hosts may have more.
3. *Networks.* Elasticsearch keeps IPv4 addresses as IPv6 ones, so `::/0` hid or matched every address; an IPv6 network now holds IPv6 addresses only, as in a case.
4. *Pages of flows.* Flows of the same millisecond came in any order, so a page could repeat one and skip another: they are now ordered by ports and Zeek's connection ID (`TB_FIELD_UID`).
5. *Two sensors.* Each records a connection it saw, so one that two saw counts twice. That stays, as the records don't say which are the same connection for certain; a connection's details name its sensors (`TB_FIELD_SENSOR`) and say so, and each flow has its own. These two fields are left out if the index lacks them or can't sort and group by them.
6. *Certificates.* `TB_ES_VERIFY=false` also turned off the check of SOC's certificate, and SOC is sent a client secret. SOC now has its own `TB_SOC_VERIFY`, on unless turned off.
7. *Packet downloads.* Each holds a thread for as long as the sensor takes, up to 90 s. There are two at once, over all worker processes and analysts; a third is a 503 that says so. Cancel, or a closed page, gives the place back within about 2 s; the job in SOC goes on. All of this was checked against a stand-in for Elasticsearch and SOC (`tests/elastic.py`, `tests/fake_onion.py`), written from their documentation, not a real one.

## D59. Smaller faults

*Fix plan items 64 to 68*

1. *Filters* (D17). `TCP`, `UDP` and `proto 6` matched nothing and said nothing. A duration as the map lists it found its flow in 26 of 300 cases, as it is the difference of two rounded times: durations are now compared, and listed, in whole microseconds. `!=` passed where the value is missing, against D17.
2. *Counts and lists.* A connection's count is the number of flows its list shows. Times are told to the millisecond while flows start and end between two, so for flows within a millisecond of each other some lists had a flow more than the count (40 of 4,996 connections of threat lines, in made-up flows a millisecond or less apart), or none for a count of 1 (4 of 4,448). What is counted is now what the times told give. A connection of a threat line that fits it at several times lists only the flows then (`within`), as one with suspect flows does; the flows in between aren't of the line. A saved map keeps those times.
3. *Times.* A time is from 1970 to 9999, a mark's from 1970 to 2100 (owner: settled as proposed); any other is refused with a message. A mark of the year 900 was accepted, then gone. A Window that reaches past either end stops there; some of those were internal errors.
4. *Places in map files.* A host or a view more than 1,000,000 pixels out counts as one without a place: at 1e300 the page looked for room beside it for ever.
5. *Copied timelines.* Account and protocol names come from the evidence, and a spreadsheet runs a pasted `=…` as a formula. A cell that starts with `=`, `+`, `-`, `@` or their wide forms, after any spaces, or with a quote, which a spreadsheet takes off, gets a `'` before it. The gaps (`+10 min`), which the map works out, stay.
6. *Notes on marks* (owner: settled as proposed). They were in the API, the export and the report only. The side panel now takes one with a mark, and *Note* beside each mark, of a host or a flow, writes it; it asks before another note goes, naming it, and what is being typed stays while another analyst's change redraws the list. A host marked only through its flows has none of its own.
7. *Slow readers.* Six kinds of input took time with the square of their size, and evidence can be made by an attacker: DHCP leases that are never closed (4,000 took 10 s), blank lines and unclosed addresses in IPv6 leases, a client that names itself often, and a DNS name of thousands of labels, where a real one has at most 255 bytes (3 s for one packet). Each now takes time in step with its size. One DNS answer could also put 364,000 entries in memory, as every name in it has every address: one with over 100 names, or whose names times addresses are over 10,000, is left out and counted, in captures and in Zeek's `dns.log`. A DHCP lease cut short now costs only itself; it used to take in the next one, under its own address.

## D60. Hostile evidence, several analysts, and what is counted

*Fix plan items 69 to 72*

1. *Hostile evidence* (SEC-7). A file whose name isn't UTF-8 stopped the whole case. Names, from the file system or in the evidence, are now shown with `\uXXXX` for each character that doesn't print or turns the direction of writing, in the terminal and the log, so none can forge a log line or give the terminal orders. Half a character in JSON becomes `?`. A log line has at most 1,048,576 characters; a log that is read whole (Windows and ISC DHCP) 268,435,456: 13 MB of gzip used all memory before. What is over is left out and listed (D39). An address keeps no zone (`%eth0`), which can be any text.
2. *Several analysts at once* (SHR-6). SQLite's Python module lets other threads compute at every row it returns, so a query for a million rows waited a million turns: four analysts' first queries with new filters took 2 to 3 minutes, and the times under the map 24 s beside two searches. Rows are read many at a time: about 20 s, and 4 s. A filter's graph shares the connections that are the same in the whole graph (534 MB after five filters on a million flows, before 952).
3. *What two sensors saw counts once.* For each side of a connection, the packets and bytes of the sensor that saw the most of it; captures that don't overlap in time add up, whatever their names, as rotated files do. NetFlow: the exporter (its address and folder) that saw the most. Zeek: flows with the same ends, the same way round, that different sensors (D42) saw open at the same time, are one: that of the sensor that saw the most packets, over the time any did. Before, a beacon that a second sensor saw in part scored lower, or not at all. Limits: where each sensor saw another part of one side, that is too few; what one capture file holds twice (two interfaces that saw the same) still counts twice; and so does the same traffic in two forms (a capture and NetFlow or a Zeek log).
4. *The map.* A time typed without a zone is UTC when it is compared too. When a browser has been told to show no more questions, it answers no at once: the status line says that nothing was done, and which question it was. A host's holders are listed once each. A search for a large network draws at most 500 connections (D25).
5. *Statuses.* *Done* means run against the real thing (above).

## D61. Names on the page, explanations in the documents

*Owner, 2026-12-26; INT-18, INT-20*

The toolbar took two rows of 14 controls and an empty line, 160 pixels, and texts said what things mean: "Both: inbound (past) and outbound (future)", "≤ 6 hops, ≤ 24h at a host nobody marked".

1. *The page names things and says what was found.* What they mean is in [MAP.md](MAP.md): the directions, the limits of a search, the colours, what the exclude list does, whose marks an opened map shows. A warning that an answer lacks something stays, as does the reason nothing was found (D48) and what a question is about (D37). The report keeps its explanations, as its readers don't have this manual at hand; so does the legend in its picture of the map, where every connection has its label.
2. *One row in the toolbar*: the host, its time, *Direction*, *Window*, *Map*, *Filter* and *Find host*. The time range, *Peers*, *N*, the protocol highlighted and *Clear* are behind *More*, which stays as the analyst left it, in that browser. As a time range out of sight could mislead, *More* says how many of them are set. *Tidy* is on the map.
3. *What can't be used isn't there*: *Tidy*, *Export CSV* and *Report* without a map, *Attack paths* with nothing to say, *Apply as filter* with no protocol chosen, the pager of a single page. The form for a mark shows its times and note once it is in use.
4. *A host's details* leave out what the map shows or only the program needs: whether it is the IOC host, its hops from it, which ways it was expanded, its number of connections, and that it isn't compromised.
5. *A connection's label* is drawn for the connection selected, those of the host selected, and the one pointed at in the list. The list has every connection's.
6. *Times* are written without `.000`. Exports, the report and what is copied have the milliseconds.
7. *An expansion that finds nobody* is kept for a reload, as the map's other queries are. It wasn't, as only a change on the map saved it; the report made after a reload lacked it.
