# Requirements and status

Status last updated 2026-12-25.

- **Done**: built, tested, and run against the real thing the row is about: a real capture, a
  browser, gunicorn.
- **Unverified**: built and tested, but only with made-up evidence or a stand-in for the real thing
  (owner, 2026-12-25: *Done* means run against the real thing).
- **Partial**, **Missing**, **TODO** (deferred by decision), **Out of scope** (by decision).

Whatever a row says of Security Onion is unverified, a *Done* row's too: no version has met a real
one (TEST_PLAN SO-01 to SO-07). Nor has any been used on a real intrusion, and no manual test has a
result yet (TEST_PLAN, *Results*).

D1 to D61 in the notes are the design decisions: [DECISIONS.md](DECISIONS.md).

## Security

| ID | Requirement | Status | Notes |
|---|---|---|---|
| SEC-1 | SHALL refuse, in local mode, requests whose `Host` header doesn't name the server | Done | D23. 421. |
| SEC-2 | SHALL require, in local mode, the login token printed at start-up, unless started with `--no-login` | Done | D23. Cookie from the printed address, or a bearer header. Browser suites log in with it in CI. |
| SEC-3 | SHALL install, in the container and CI, only exact versions checked against hashes: Python packages from `uv.lock`, Playwright from `package-lock.json` | Done | D24. `tests/test_supply_chain.py`. |
| SEC-4 | SHALL pin the container's base images by digest and GitHub Actions by commit | Done | D24. `tests/test_supply_chain.py`; Dependabot proposes updates. |
| SEC-5 | SHALL sign release archives with Sigstore and record their build provenance | Unverified | D24. `.github/workflows/release.yml`, checked by actionlint; not yet run on a real tag. It runs all of CI first (D57). |
| SEC-6 | SHALL refuse requests larger than any honest one, and answer whatever it refuses or fails at in JSON | Done | D57. `test_history.py`. |
| SEC-7 | SHALL treat evidence as written by an attacker: nothing in it runs, is taken for an order by the terminal, a log, a spreadsheet or the report, or stops the case, and a small file SHALL NOT use all memory | Done | D60. `test_hostile.py` (names, characters, endless lines), `test_raw_evidence.py` (evidence damaged at random), `test_dhcp.py` and `test_sources.py` (inputs that took long), `ui_marks.mjs` and `ui_case.mjs` (names in the page, the report, CSV and *Copy*). Evidence is only read; nfdump is the one program it is given to. |

## Data ingestion

| ID | Requirement | Status | Notes |
|---|---|---|---|
| ING-1 | SHALL ingest PCAP files and parse network conversations | Done | `sources/pcap.py` (D6, D7). A real capture gives the connections tshark gives (RESULTS.md). |
| ING-2 | SHALL ingest NetFlow data formats | Unverified | `sources/netflow.py`: nfcapd files via nfdump (D6). Made-up records sent to a real nfcapd and read with a real nfdump; not yet a router's (TEST_PLAN REAL-02). |
| ING-3 | SHALL process multiple PCAP files from a specified directory | Done | Recursive, links to directories included; the packets of all files are taken in time order. |
| ING-4 | SHALL extract source/destination IP addresses, ports, timestamps, and protocol information | Done | File sources: all of them, plus packets and bytes. Security Onion: the same fields from Zeek conn records, shown in a connection's flow list ([SECURITY_ONION.md](SECURITY_ONION.md), *Things to verify*). |
| ING-5 | SHOULD name FTP data connections in captures as Zeek does, from the control connection's `PORT`/`EPRT` commands and 227/229 replies | Done | D14. Control connection by port (21, 2811) or Zeek's signature; announcements expire after 5 minutes and are used once. Checked against crafted captures (active, passive, EPSV, a non-FTP 220 greeting, wrong side, too late), not yet against a real FTP session and Zeek (TEST_PLAN REAL-01). |
| ING-13 | SHALL say what of the evidence wasn't read, and why; no bad packet, line or file stops a case; before going on without a whole file, ask | Done | D39. `sources/unread.py`; `test_unread.py`, and evidence damaged at random in `test_raw_evidence.py`. The status line, the side panel, the report and `GET /api/config`. |
| ING-14 | SHALL measure and correct clock differences between sources that saw the same connections, say so, and allow for them elsewhere | Unverified | D42. `sources/clocks.py`; `test_clocks.py` (captures, NetFlow exporters, Zeek logs, and a capture against a Zeek log), `test_detection.py`. Not yet on real evidence from two sensors (TEST_PLAN, *Results*). |
| ING-15 | SHALL say, in Security Onion mode, when an answer rests on part of the records or on a setting that names nothing, and list and count the peers with the most connections exactly up to `TB_RARE_SCAN_CAP` of them | Unverified | D58. `backends.py`; `test_security_onion.py`, `ui_onion.mjs`, against a stand-in. Not yet on a real Security Onion (TEST_PLAN SO-02, SO-05). |
| ING-S1 | SHOULD support real-time ingestion of live network captures | Out of scope | D2 |
| ING-S2 | SHOULD integrate with Security Onion sensor data extraction mechanisms | Unverified | Zeek conn records for the map, Zeek DNS records for domain excludes, and each flow's PCAP from its sensor: SOC's PCAP job link, or a download through the SOC Connect API (D12). Field names and the Connect API are unverified on a live install (README). |
| ING-S3 | SHOULD support additional network data formats (sFlow, IPFIX) | Partial | IPFIX through nfcapd, two-way records included (ING-7). sFlow: Missing. |
| ING-6 | SHOULD read pcapng captures, every interface with its own link type and clock | Done | D6. `sources/pcapng.py`. Tested on files written byte by byte and on files written by Wireshark's `editcap` and `mergecap` (two interfaces, two link types and resolutions). |
| ING-7 | SHOULD take a two-way NetFlow record as one whole connection, oriented as exported | Unverified | D6, D7. Tested with an IPFIX biflow exported to a real nfcapd. A two-way record carries one set of TCP flags, so a refused connection in one is not told apart and is mapped, unless a firewall's event or a router's status says it was denied. |
| ING-8 | SHOULD show each flow's Community ID (version 1, seed 0) in the flow list and the CSV export | Done | `communityid.py`, checked against the specification's published test vectors. Computed when shown, not stored. None for ICMP and SCTP (type, code or ports not kept). Security Onion: the one Zeek recorded (`TB_FIELD_COMMUNITY_ID`), else computed. |
| ING-9 | SHOULD read who held which address when from DHCP: Windows DHCP server audit logs, ISC dhcpd leases files, Zeek's `dhcp.log`, and DHCP messages in captures | Unverified | D27. From samples written by hand; not yet from a real DHCP server's files (TEST_PLAN WIN-01). |
| ING-10 | SHOULD show the machine behind a host's address at its time, and flag an address more than one machine held in the time range | Unverified | D27. Details panel; dashed outline; `/api/machines`. Case backend. Not yet tried on a real case (TEST_PLAN, *Results*). |
| ING-11 | SHOULD read Windows Security events (4624, 4648, 4768, 4769) from `.evtx` files and JSON lines | Unverified | D28. From records written by hand in the shape the `evtx` library gives, and checked by hand on public sample `.evtx` files (a WMI and a scheduled-task lateral movement); not yet from a real domain's logs (TEST_PLAN WIN-01). |
| ING-12 | SHALL read Zeek's conn and dns logs as evidence, tab-separated or JSON, plain or gzip-compressed | Unverified | D36. Checked on a real Zeek conn.log of 1,021,950 records (Brim's sample data): 223,175 refused connections and 798,775 others, packets and bytes as Zeek counted them; a case from it in 21 s. Not yet a real dns.log. TEST_PLAN REAL-03 compares Zeek's logs of a real capture with the capture. |

## Graph construction and visualization

| ID | Requirement | Status | Notes |
|---|---|---|---|
| GRA-1 | SHALL construct a directed graph representing network conversations between hosts | Done | Files: whole dataset in a `DiGraph` of host pairs (D4). Security Onion: built one hop at a time as the analyst expands. |
| GRA-2 | SHALL display nodes representing network hosts and edges representing communications | Done | |
| GRA-3 | SHALL maintain temporal ordering of network conversations | Done | Per D10. Clicking a connection lists its flows oldest first, numbered, 50 per page. Hops are time-chained, and threat lines and attack paths follow time order (D8). Security Onion lists at most the first 10,000 flows of a connection; the time range reaches later ones. |
| GRA-4 | SHALL provide interactive graph visualization with clickable nodes and edges | Done | D46: a click selects, a double click expands. |
| GRA-5 | SHOULD stay readable: the IOC host distinct by shape, colours told apart by colour-blind analysts, labels that shrink with the map, hosts evenly spaced however many there are, timestamps unbroken | Done | D34, D47. How it looks: by hand (VIS-01). |
| GRA-6 | SHOULD show each host's name beside its address, never instead of it, and set outside addresses apart; connections with more bytes wider | Done | D47. Names in post-mortem mode, from the hosts file, DHCP and DNS. |
| GRA-7 | SHALL choose which of a host's peers to show by most connections, rarest or most bytes, and say how many there are | Done | D52 |
| GRA-8 | SHOULD draw a busy host's ordinary clients as one, never one that is marked, on a path, a beacon, rarely seen or carrying an account, and SHALL tell which hosts they are | Done | D53 |
| GRA-S1 | SHOULD provide multiple graph layout algorithms | Missing | One layout, in rings (D29). |
| GRA-S2 | SHOULD support graph filtering by time ranges, protocols, or traffic volume | Done | Time range (from/to) on every query, plus the per-hop window. Protocols, ports, hosts, packets, bytes, duration and time: filter expressions (FIL-S5). |
| GRA-S3 | SHOULD display connection metadata (packet counts, byte volumes, duration) | Done | Per connection: count, ports, first/last seen. Per flow, in the flow list: duration, packets, bytes, protocol, ports. For Security Onion's field names: [SECURITY_ONION.md](SECURITY_ONION.md), *Things to verify*. |

## Attack path analysis

| ID | Requirement | Status | Notes |
|---|---|---|---|
| ATK-1 | SHALL perform graph traversal to identify potential attack paths between compromised hosts | Done | Case backend: every path between hosts marked compromised, recomputed on every change, and every path between any two hosts on request (D8, D11, D41). Checked against brute force on random graphs. |
| ATK-2 | SHALL generate filtered PCAP output containing only conversations along identified attack paths | TODO | D5 |
| ATK-3 | SHALL support bidirectional path analysis (predecessors and successors) | Done | Inbound (past) and outbound (future) expansion; threat lines go both ways. |
| ATK-10 | SHOULD expand a host inbound or outbound, each in the past or the future of its time | Unverified | `time=before\|after` on the neighbours query (default: before for inbound, after for outbound). The host menu has all four. A host keeps its first and its last contact on the map, and is expanded from the Window before the one to the Window after the other; a marked host, going forward, to the end of the data (D41). Not yet tried on a real case (TEST_PLAN, *Results*). |
| ATK-11 | SHOULD list the inside hosts that exchanged flows with an address, a network or a domain name, in either direction, and draw the first N | Unverified | D25. Case backend only. Not yet tried on a real case (TEST_PLAN, *Results*). |
| ATK-12 | SHOULD list beacons and long connections, mark them on the map, and let filters keep only them | Unverified | D26. Case backend; Security Onion takes `long` as a filter word only. Not yet tried on a real case (TEST_PLAN, *Results*). |
| ATK-13 | SHOULD label each flow and hop with the account that made it, from Windows Security events, and show where the account changes along a path | Unverified | D28. Case backend. Labels only. Not yet with a real domain's logs (TEST_PLAN WIN-01). |
| ATK-14 | SHOULD show a path's hops, and a threat line's connections, in time order with the gaps between them and the accounts, and copy them as text | Unverified | D30. Paths in either backend; accounts with the case backend. Not yet tried on a real case (TEST_PLAN, *Results*). |
| ATK-4 | SHALL allow analysts to mark hosts as compromised and update path calculations | Done | Mark/unmark from the host menu or side panel, with two optional times, *in by* and *active from* (D41), and a note (D59); shared list, one per case (D54). Hosts marked through flows (ATK-5) count too (D15). |
| ATK-5 | SHALL allow analysts to mark a single flow as compromised: it is locked in, and its two hosts are marked through it | Done | D15. From a connection's flow list, or the menu of a single-flow connection. Locked in: every query passes it whatever the filters. |
| ATK-6 | SHALL keep a host marked while any mark holds it (its own, or a marked flow it is an end of), and unmark it with all of them | Done | D15. The count is worked out from the stored marks, so it can't drift. |
| ATK-7 | SHALL hide, restorably, the connections and hosts in a part of the map that holds marks when they are not on a time-ordered line to or from a mark, and leave parts without marks as they are | Done | D16. Case backend only (FTODO-1). Checked against brute force on random graphs. |
| ATK-8 | SHALL share marks with every analyst: each map shows them, and hides by them, within 5 seconds of a change | Done | D15, D16. Each map checks every 5 seconds; a browser test has a second analyst see a mark and its hiding appear and go. The server searches with the marks it has then, so an answer names their version: if that isn't the version the map knows, the next check redoes the paths and the hiding, even if a mark made since the last one is gone again (until 2026-12-25 paths through it stayed listed). |
| ATK-9 | SHALL use only the flows that pass the filters, plus marked flows, for threat lines, attack paths and paths between two hosts | Done | D17. Case backend: a graph of the flows that pass, built once per filters and marked flows, the last 4 kept. |
| ATK-S1 | SHOULD highlight suspicious communication patterns from external networks | Partial | Case backend: beacons and long connections (ATK-12), who talked to an outside address (ATK-11), outbound expansion in the past (ATK-10). Security Onion: outbound in the past, and the filter word `long`. |
| ATK-S2 | SHOULD rank attack paths by likelihood or risk scoring | Missing | |
| ATK-S3 | SHOULD support manual annotation of attack techniques along paths | Missing | |

## Shared work

What several analysts, or one analyst with several cases, keep on the server.

| ID | Requirement | Status | Notes |
|---|---|---|---|
| SHR-1 | SHALL keep each case's marks, excludes and saved maps apart from every other's, and lose none of them when the server stops or evidence is added | Done | D54. `kept.py`; `test_kept.py`. |
| SHR-2 | SHALL NOT lose a teammate's mark to a request that can't be read, or to one made without seeing it | Done | D55. `test_shared.py`; `ui_marks.mjs`. |
| SHR-3 | SHALL apply a change to the shared marks or the exclude list to every open map within seconds, and say when a map can't reach the server | Done | D15, D55. `ui_actions.mjs`, `ui_marks.mjs`. |
| SHR-4 | SHALL say who made each mark, excluded entry and saved map, by the name in their certificate, and log every change with what it took away | Done | D56. `history.py`; `test_history.py`, `ui_actions.mjs`. |
| SHR-5 | SHALL save a change whole or not at all, and SHALL NOT replace or delete a saved map that was saved again meanwhile | Done | D57. `jsonstore.py`, `sessions.py`; `test_history.py`, `ui_actions.mjs`. |
| SHR-6 | SHOULD let several analysts work at the same time without waiting for one another: with a week of a million flows on one CPU, an answer within 6 seconds while three others' new filters are worked out, and those within a minute | Done | D60. `test_perf.py` in CI; four at once is what is measured. Changes made at the same time: SHR-2, SHR-5. |

## Interactive analysis

| ID | Requirement | Status | Notes |
|---|---|---|---|
| INT-1 | SHALL highlight complete threat lines when an analyst clicks on a graph edge | Done | Case backend: click a connection (D3, D8). Hosts of the line that aren't on the map are counted, and added on request (D46). |
| INT-2 | SHALL show temporal relationships (earlier and later communications) relative to selected edges | Done | Case backend: the threat line colours earlier hosts violet and later hosts teal. |
| INT-3 | SHALL allow iterative refinement of attack path analysis based on analyst feedback | Done | Expand, remove, exclude, mark/unmark compromised; paths are recomputed after each change. |
| INT-4 | SHALL update graph visualization in real-time as new compromise indicators are added | Done | Case backend: attack paths are redrawn as soon as a host is marked or unmarked. |
| INT-5 | SHOULD let *Clear* reset only the protocol preview, leaving the map, filters and marks | Done | D18 |
| INT-6 | SHOULD apply the protocol being previewed as a filter in one click (*Apply as filter*) | Done | D17 |
| INT-7 | SHOULD draw marked connections solid and suspect ones dashed, marked ones and those between marked hosts dark red with a light-red outline, with legend entries, and say how many connections the marks hid | Done | D16, D45. Attack paths and paths between two hosts keep their own colour, dashed or solid the same way. How they look is checked by hand (TEST_PLAN VIS-02, VIS-03). |
| INT-8 | SHOULD offer *Mark compromised* and *Unmark* on each flow of a connection's flow list, and in the menu of a connection that holds a single flow | Done | D15 |
| INT-9 | SHOULD ask for confirmation before any action that replaces or wipes the shared marks | Done | D19, D37. *Share* replaces them; unmarking a host or flow, or changing a mark's time, asks too. |
| INT-10 | SHOULD place new hosts next to the host they came from, keep the hosts evenly spaced and the whole map in view as it grows or is re-queried, leave a host the analyst dragged where it was put, and lay the map out again only on request (*Tidy*) | Done | D17, D29. Until item 9 the map was laid out again after every change; from item 9 until 2026-11-25 it was fitted only on request. |
| INT-11 | SHOULD save a report of the analysis as a self-contained HTML file and as Markdown, with the map, marks, flows, paths and their timelines, filters, excludes, settings, version, and the evidence files' SHA-256 | Unverified | D31. Evidence and digests with the case backend. Not yet tried on a real case (TEST_PLAN, *Results*). |
| INT-12 | SHOULD not discard a map the analyst worked on without asking, and restore the working map after a reload | Done | D32. A reload of the same tab and address. An error or Cancel while a new map or a filter is asked for leaves the map as it was (D46). |
| INT-13 | SHOULD ask before unmarking a host, naming the marked flows that go with it, and before removing a host from the map | Done | D32, D37. *Add to shared exclude list* asks since 2026-11-25 (it didn't, by the owner's decision of 2026-11-24). |
| INT-14 | SHOULD be usable from the keyboard: menus, path entries, saved maps, opening a file, and selecting hosts and connections; every input labelled; what is selected told to a screen reader | Unverified | D33. Checked with axe-core (WCAG 2.2 AA rules, no findings, 2026-12-25), not yet with a screen reader. |
| INT-15 | SHALL ask before any change that loses work the map can't undo, above all work other analysts share, naming what goes and for whom | Done | D37 |
| INT-16 | SHOULD list the connections on the map in time order, with when each was active, its flows and bytes, sortable, tied to what is selected on the map, and usable from the keyboard | Done | D47 |
| INT-17 | SHOULD say why a search found nothing, and SHOULD draw a host's connections both ways on its first map | Done | D48 |
| INT-18 | SHOULD keep the side panel short: parts that fold, with how much is in each, what was asked for in sight, and no hint texts | Done | D49, D61 |
| INT-19 | SHOULD not move the map or the view for another analyst's change, and SHALL say when hosts came to the map out of view | Done | D51 |
| INT-20 | SHOULD name things and say what was found, leave explaining to the documents, and show no control that can't be used; SHALL say when settings out of sight limit what is shown | Done | D61 |
| INT-S1 | SHOULD provide undo/redo for analysis iterations | Missing | |
| INT-S2 | SHOULD save and restore analysis sessions | Done | Saved maps (version 2): hosts with their positions, connections, highlights, view and toolbar, and the filters, the marks and the queries the map was built from, shared under a name or saved to a file; an opened map keeps its own marks until shared (D19). Exclude and compromised lists persist; `--db` keeps the parsed case; the URL keeps the root IP, time, direction, window, peer order and time range. |
| INT-S3 | SHOULD export analysis results in standard formats (JSON, XML, CSV) | Done | Maps as JSON files; *Export CSV*: the marked hosts, and the marked and suspect flows on the map, as two CSV files (cells that would read as formulas are prefixed with `'`). No XML. |

## Filtering and whitelisting

| ID | Requirement | Status | Notes |
|---|---|---|---|
| FIL-1 | SHALL accept a list of IP addresses to exclude from graph analysis | Done | Shared list of IPs, CIDRs and domain names. The hosts it covers leave every map (D55). |
| FIL-2 | SHALL provide domain name whitelisting with real-time DNS resolution | Done | A domain stands for its addresses from the capture's DNS answers plus a live lookup (cached 5 min, can be switched off). `*.suffix` matches capture answers. In Security Onion mode the capture answers come from the sensors' Zeek DNS records. |
| FIL-3 | SHALL exclude whitelisted communications from attack path calculations | Done | Excluded hosts are never crossed by threat lines or attack paths. |
| FIL-S1 | SHOULD support CIDR notation | Done | |
| FIL-S5 | SHOULD filter the map with typed boolean expressions over flows | Done | D17. Read once on the server; matched in Python, SQL (case files) and Elasticsearch, checked to agree on random flows and expressions. |
| FIL-S6 | SHOULD keep a list of applied filters, combined with AND and each removable on its own; an invalid expression is not applied, and its box turns light red with the reason | Done | D17. Up to 20, each up to 500 characters. |
| FIL-S7 | SHOULD apply filters to everything the map shows, by re-running the queries it was built from, keeping marked hosts and flows | Done | D17. SOC pivots are not filtered. |
| FIL-S8 | SHOULD filter in both Security Onion and case modes | Unverified | D17. Security Onion queries are unverified on a live install ([SECURITY_ONION.md](SECURITY_ONION.md), *Things to verify* 13). |
| FIL-S2 | SHOULD keep whitelist configuration across sessions | Done | One list per case (D54). |
| FIL-S3 | SHOULD suggest whitelist entries for common legitimate traffic | Missing | |
| FIL-S4 | SHOULD support time-based whitelisting rules | Missing | |

## Performance and scalability

| ID | Requirement | Status | Notes |
|---|---|---|---|
| PRF-1 | SHALL process PCAP files containing at least 1 million network flows | Done | 1.25M flows; `TB_PERF=1 pytest tests/test_perf.py`. |
| PRF-2 | SHALL complete initial graph construction within 5 minutes for datasets under 100MB | Done | Worst case, a 93 MiB pcap of 1.25M minimum-size packets: built in 35 s, reopened from `--db` in 13 s (one test machine). Scoring beacons (D26) added about 7 s: 42 s on 2026-11-24 (another machine). On 2026-12-25, with clocks compared (D42): 36 s and 15 s. |
| PRF-3 | SHALL keep user interaction responsive during graph traversal | Done | Tested in CI (`tests/test_perf.py`) on an office-like week of 1M flows with busy servers and a 100k-flow connection. Queries an analyst waits on take under 1 s (threshold 3 s). Attack paths among the ten busiest hosts take 0.3 s, or 2.2 s with times on all ten (threshold 10 s); they are recomputed in the background. Requests are asynchronous. With filters: the first query with a new filter takes 3.8 s when nearly all 1M flows pass (0.4 s for one port), later ones 0.2 s; what the marks keep of a 300-connection map, 0.8 s. |
| PRF-4 | SHALL ask before a task projected to take more than 5 minutes, with the time it is expected to take | Unverified | D37. Building a case, and hashing the evidence for the report. The case's projection checked against builds of a pcap and a Zeek log (D37); not yet on a slow real case. |
| PRF-5 | SHALL stop working on a request within a second of the analyst cancelling it, make identical searches once, and answer other requests while a search runs | Done | D43. `work.py`; `test_work.py` (with the development server and with gunicorn over TLS). |
| PRF-S1 | SHOULD support distributed processing for large datasets | Done | Security Onion: Elasticsearch does the aggregation. Files: read on every CPU (D13); 8 rotated captures, 538 MB, read in 4.2 s on 4 CPUs instead of 15.5 s. |
| PRF-S2 | SHOULD support incremental graph updates for continuous monitoring | Missing | Possibly out of scope under D2; not decided. |
| PRF-S3 | SHOULD show progress for long-running operations | Done | The map shows the elapsed time of any request running over a second, with Cancel. Building a case shows each stage, the file, how far it has got and the time left (terminal or log). |

## Integration and extensibility

| ID | Requirement | Status | Notes |
|---|---|---|---|
| EXT-1 | SHALL provide plugin architecture compatible with Security Onion workflows | Partial | SOC action links and the Dashboards pivot. SOC action configuration not verified on a live install. |
| EXT-2 | SHALL export identified attack paths as filtered PCAP files | TODO | D5 |
| EXT-S1 | SHOULD integrate with common SIEM platforms for alert enrichment | Missing | Launched from SOC; does not enrich alerts. |
| EXT-S2 | SHOULD support API endpoints for programmatic access | Done | JSON API for neighbours, flows, threat lines, paths, pivots, PCAP, excludes, compromised hosts and saved maps (mutual TLS), documented in [API.md](API.md) and the OpenAPI document (D21), and stable within its version (D20); tests keep both in step with the routes. |
| EXT-S3 | SHOULD provide webhook notifications | Missing | |
| EXT-S4 | SHOULD describe the API in a machine-readable form, kept in step with the code | Done | D21. Generated from the code; every API response the tests get is checked against it. |
| EXT-S5 | SHOULD let a client find out, from the API, what it needs to build valid requests: the API version, every limit, the filter vocabulary and the protocols in the data | Done | D20. The vocabulary is checked against what the parser takes. |
| EXT-S6 | SHOULD document the saved-map format as a stable interface | Done | D22. The maps the browser tests save are checked against it. |

## Evaluation

| ID | Requirement | Status | Notes |
|---|---|---|---|
| EVA-1 | SHOULD measure, on every CI run, how many of an injected attack chain's hops each analysis finds and how many hosts it points at, and fail below set floors | Done | D35. Synthetic cases only. Also attackers who wait for days, use open sessions, are called back or cross sensors with different clocks (not all found yet: RESULTS.md), and how many hosts are joined by a path where nobody attacked. |
| EVA-2 | SHOULD measure the same on public data with labelled lateral movement | Unverified | D35. LANL 2015 loader, tested on files written in its format; not yet run on the data itself (needs the owner's download). OpTC: not loaded (D35). |

## Future work

| ID | Item | Status | Notes |
|---|---|---|---|
| FTODO-1 | Re-architect ThreatBridge as a standalone tool that uses Security Onion only to import network traffic, so threat lines, attack paths and suspect connections (D16) work on Security Onion data too | TODO | Today these need the whole graph, which only case files give. |
| FTODO-2 | Bulk data for data tools and MCP servers: the connection graph, flows, hosts and DNS answers in a time range, without a query per host or per connection | TODO | Questions to answer first: below. |

### FTODO-2: questions to answer before it starts

1. **What to offer.** (a) A connection graph: one row per host pair. (b) Flows. (c) Hosts: one row each, with first and last seen, peers in and out, flows, bytes and protocols. (d) The capture's DNS answers. Which?
2. **Backends.** Case files only, or Security Onion too (the graph from a composite aggregation, flows paged with point-in-time search, which also lifts its 10,000-flow limit)? The demo backend?
3. **Scope.** Is a time range required, or is the default all the data? Do filters apply? Does the exclude list apply as on the map, or is it optional? Do marked flows still pass every filter?
4. **Format.** JSON pages with a cursor, NDJSON streamed, CSV streamed, or Parquet (adds `pyarrow`)? More than one?
5. **Size.** A cap per request, like the export's 200,000, or unlimited streaming? A long stream ties up one of the server's request threads (2 workers × 4 by default) while it runs; acceptable?
6. **Flows whose direction can't be told.** A case stores these twice, once each way (D7), so bulk output double-counts them. Flag each row (`oriented: false`), emit it once, or leave it as now? A flag means storing it, so every case is rebuilt once.
7. **Columns.** Graph rows: totals for packets and bytes, and all ports with counts or the top 5? Addresses with their DNS names from the capture? Counts split into time buckets (per hour or day) for time series?
8. **Marks.** Should rows say whether a host or flow is marked, and whether it is suspect against the marks across all the data? The suspect part can be slow on a large case.
9. **For agents.** Should the graph and host outputs take a sort (count, bytes, first seen) and a top N, so an agent can ask for "the busiest 50 pairs"?
