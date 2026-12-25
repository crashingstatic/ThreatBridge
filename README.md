# ThreatBridge

A companion tool for **Security Onion 2.4**. When an analyst finds an IOC in SOC, they send the IP (and the event's time) to a connection map. The map shows:

- **Inbound (past)**: hosts that connected **to** the IOC host in the window **before** the event.
- **Outbound (future)**: hosts the IOC host connected **to** in the window **after** the event.
- **Both**, the map's default: the two together. With no time given, both are of the last window.

If nobody is found, the status line says why: the address isn't in the evidence, the filters or the exclude list hide them, their connections never got through, or they connected at another time.

Click a host to see its details; double-click it to expand it in the toolbar's direction. Hops are *time-chained*: a peer found after a host's time is anchored at the time it was first contacted, and one found before it at the time it was last seen. This lets you follow a lateral-movement chain forward or an entry path backward. A host's menu expands four ways: inbound and outbound, each in the past or the future. Outbound in the past shows what a host connected to before it was reached, as a phished host or a reverse shell does.

**Click a connection (edge)** to list its flows in time order; in Security Onion mode each flow can fetch its packets from the sensor that saw it. **Right-click it** → *Filter SOC Dashboards*. This opens SOC Dashboards filtered to every conversation between those two hosts, in either direction, **up to the IOC time**.

Data sources: Zeek `conn` records in Security Onion's Elasticsearch (`event.dataset` = `conn` / `zeek.conn`), or, for post-mortem work, packet captures (pcap and pcapng) and nfdump (nfcapd) files. See [Post-mortem mode](#post-mortem-mode-pcap-and-netflow-files).

## Features

| | |
|---|---|
| Launch from SOC | Two SOC actions on an IP value: *inbound (past)* and *outbound (future)*. You can switch direction on the map. |
| Peer selection | **Top N** (most connections), **Bottom N** (rarest) or **Volume** (most bytes, both ways). Default N = 50. All three are **exact**: in Security Onion mode, Bottom N and Volume (and Top N where it takes that) count every distinct peer, up to 10,000 (`TB_RARE_SCAN_CAP`). Beyond that the map shows a warning that the list may be incomplete. |
| Exclude list | Shared across all analysts and editable in the UI (side panel, or right-click a host). Takes IPs, CIDRs or domain names (see [Domain names](#domain-names-on-the-exclude-list)). Applied to both Top and Bottom. The hosts an entry covers leave every analyst's map within 5 seconds; only the host a map was made for stays. Each case has its own (*Storage* under [Post-mortem mode](#post-mortem-mode-pcap-and-netflow-files)). The list says who added each entry. Up to 5,000 entries. Invalid entries from a hand edit are skipped with a warning; a file that is not valid JSON is reported and never overwritten. |
| Placement | A new map has the IOC host in the middle and the hosts connected to it in rings around it. New hosts go in free space next to the host they came from, on the side away from its other connections. After every change you make the hosts even out, about the same distance apart, and the view takes in the whole map; a host you dragged stays where you put it. Another analyst's marks move nothing on your map: hosts they bring outside the view are counted over it. *Tidy* (toolbar, or right-click the map's background) lays the whole map out again, asking first if you placed hosts by hand. *Fit* in the same menu brings the map back into view after you pan or zoom. Labels shrink as the map zooms out. The IOC host is a blue diamond, and addresses outside your networks (`TB_INTERNAL_NETS`) are yellow squares. The more bytes a connection carried, the wider it is. In post-mortem mode a host's name is above its address; a long outside name is cut at its front, so its real domain shows, but a name in evidence can still be the attacker's choice. Saved maps keep places, and which hosts you dragged. |
| Ordinary clients | Of a server's *Top N* clients, 20 or more that do what most of its clients do are drawn as one shape with their number; outside addresses as another. On its own stays every client that is marked, on a path, a beacon, a long connection, connected to anything else on the map, or unlike the others: rarely there, with far more bytes, on a port or protocol few of them use, or with a known account. Click the shape for the list of its hosts, each with *Show* to draw it on its own; double-click it to draw them all. *Group its ordinary clients* in the server's menu groups them again. The list of connections, the report and saved maps have every host. |
| List of connections | Under the map: every connection drawn, by first contact, with when it was active, its flows and its volume. A click on a column's title sorts by it, *Volume* with the most first. Selecting a host on the map limits the list to its connections (*All hosts* ends that); clicking a row is clicking the connection. Point at a bar to read its time and flows. Drag the list's upper edge to resize it, or close it with *Connections*; the browser remembers both. The first 500 are listed until you choose *Show all*. |
| Keeping the map | Enter in *Host / IOC IP* or *Anchor time* maps the host; in *Window*, *N* or the time range it changes only what is asked next. *Map* asks before discarding a map worked on. A new map, or the same one with other filters, replaces the one shown once every answer is there, so *Cancel* or an error leaves the map as it was. Reloading the page restores the map as it was (in that tab). What can't be undone asks first, saying what goes and whether for everyone: unmarking a host or flow, changing a mark's time, adding to or removing from the shared exclude list, replacing the shared marks, saving over or deleting a saved map, *Remove from map* (only your own map), and *Tidy* over hosts you placed. Marking a host again keeps its note. |
| Keyboard | On the map the arrow keys select the next host that way, and Escape clears the selection. *Find host* (toolbar) selects a host. Connections are selected in the list under the map: arrow keys, then Enter. The context-menu key or Shift+F10 opens the selected host's or connection's menu; the arrow keys move through it, Enter chooses, Escape closes. Enter on the map expands the selected host, or traces the selected connection's threat line. Path entries and saved maps open with Enter. |
| Time window | 24h by default: how far an expansion looks, and how long an attacker may wait at a host nobody marked. Adjustable on the map, up to `TB_MAX_WINDOW` (30d). |
| Time range | Optional *Range from* / *Range to* (UTC) on the map. It limits everything: expansions, the default anchor, flow lists, threat lines, attack paths and SOC pivots. In post-mortem mode it takes what was open in it; in Security Onion mode, what started in it. Kept in the map's URL. |
| Protocol highlight | Toolbar → *Highlight protocol* lists every protocol the connections on the map carry, by a one-word name (SMB, DNS, TLS, Kerberos, DCE-RPC, MSSQL, VNC, FTP, ICMP, Unknown, ...). Choosing one makes the connections carrying it glow and fades the rest: a preview. *Apply as filter* turns it into a filter. The choice holds as the map changes, until you choose another, *All*, or *Clear* (which resets only this); while no connection carries it, it says so. Security Onion mode uses Zeek's detection (`network.protocol`); case files are identified from the payload, then by port (see [Post-mortem mode](#post-mortem-mode-pcap-and-netflow-files)). |
| Filters | Toolbar → *Filter*: type an expression and press Enter, e.g. `(SMB \|\| TLS) && sport 42000` or `NOT DNS AND bytes > 10000`. Each one goes into a list beside the box, with an × to remove it; they combine with AND. Every query then uses only the flows that pass: the map is rebuilt from the queries it was made of (each expansion, threat line and path, with the Window, N and order it had), the hosts still on it in their places, and threat lines, attack paths, paths between hosts and flow lists use them too. Marked flows always pass, and marked hosts stay on the map even with no flow left. An expression that can't be read is not applied: the box turns light red and the status says what is wrong and where. See [Filter expressions](#filter-expressions). Both modes. Filters are saved with a map, not kept in the URL. |
| Who changed what | With certificates (the container), each mark, excluded entry and saved map has the name of the analyst who made it. Side panel → *Changes to shared work* lists the last 200 changes and who made them. All of them are in `changes.jsonl`, beside the marks (*Storage* under [Post-mortem mode](#post-mortem-mode-pcap-and-netflow-files)), with what each took away; of a saved map only its name, when it was saved and by whom. There is no undo. |
| Marks | Mark a host compromised (right-click, or the side panel), or a single flow: *Mark compromised* on a flow in a connection's list, or in the menu of a connection that holds one flow. A marked flow marks its two hosts. Marks are shared: every analyst's map shows them within 5 seconds. In post-mortem mode they also hide what isn't on a line to or from them (see [Threat lines, compromised hosts and attack paths](#threat-lines-compromised-hosts-and-attack-paths)). *Export CSV* saves the marked hosts and the marked and suspect flows on the map as two CSV files. |
| Beacons and long connections | Side panel → *Beacons and long connections* lists, in post-mortem mode, every source, destination, port and protocol whose flows recur at regular intervals with sizes alike (a beacon: scored 0 to 1 when the case is built, listed from `TB_BEACON_SCORE` over at least `TB_BEACON_MIN` flows), and the host pairs with flows lasting `TB_LONG_CONNECTION` or more. Those to outside addresses (not in `TB_INTERNAL_NETS`) come first. *Add* draws one. On the map, a beacon's connection carries a diamond halfway along and a long one a square; the details panel says why. The filter words `beacon` and `long` keep only such flows. |
| Machines behind addresses | With DHCP evidence (post-mortem mode), a host's details name the machine (host name, MAC address) that had its address at the host's time. A host whose address more than one machine held in the time range has a dashed orange outline, and its details list each machine with when it held the address. Hosts stay keyed by address. |
| Accounts | With Windows Security event logs (post-mortem mode), each flow in a connection's list names the account that made it (the events that say so in its tooltip), a connection's details list its accounts, each path in the side panel shows the account on each hop, with one that differs from the hop before it in orange, and the CSV export has an `accounts` column. Machine accounts (ending in `$`) are left out. Labels only: nothing is scored or ranked by account. |
| Timelines | Click a path in the side panel: its hops in time order, with the gap between them, ports, protocol, bytes and accounts. Click a connection: its threat line's connections in time order, folded under its details. *Copy* puts either on the clipboard as tab-separated text, for a spreadsheet or a report. A name that a spreadsheet would run as a formula gets a `'` before it, as in the CSV export. |
| Report | Side panel → *Report* saves the analysis as a self-contained HTML file (prints to PDF from any browser), the same in Markdown, and the map as a PNG with its legend. It opens with the marked hosts, the attack paths, the paths and the threat line shown, and the map. An appendix has each path hop by hop, the marked and suspect flows, every host's names, the queries the map was built from, the evidence files with their SHA-256, the clocks, what wasn't read and the settings. Each result says which Window, time range, filters and exclude list it was worked out with. The evidence files are hashed when the report is made: the status line shows progress and the time left, and if it will take more than 5 minutes it asks first. A file changed or missing since the case was built is marked so. |
| Who talked to it | Side panel → *Who talked to it*, or a host's menu: every inside host (`TB_INTERNAL_NETS`) that exchanged flows with an address, a network or a domain name (through the capture's DNS answers), either way, over the whole case or the time range. The first N go on the map, earliest contact first; the rest are listed, to add one at a time. Post-mortem mode. |
| Flow list | Clicking a connection lists its flows oldest first, 50 per page, with start, protocol, ports, duration, packets and bytes, and each flow's [Community ID](https://github.com/corelight/community-id-spec), the string Zeek, Suricata, Arkime and Security Onion record for the same connection (none for ICMP, whose type and code aren't kept). The CSV export has it too. Security Onion returns at most the first 10,000 flows of a connection; narrow the time range to page past them. |
| PCAP | Security Onion mode: each flow links to SOC's PCAP job for it, and with a SOC API client ThreatBridge downloads the PCAP itself. See [PCAP for a flow](#pcap-for-a-flow). |
| Side panel | The details of what is selected, then parts that fold under their titles, each with how much is in it: the marked hosts, attack paths, paths between two hosts, who talked to an address, beacons and long connections, clocks, unread files, saved maps, the exclude list, changes to shared work. It stays as you left it in that browser. The legend below explains what is on the map now. |
| Saved maps | Side panel → *Saved maps*: save the map under a name for every analyst, or to a JSON file to keep or pass on. Opening one brings back the hosts where they were, the connections, the highlights, the view, the toolbar, the filters, the queries it was built from, and its marks. An opened map shows its own marks, not the shared ones: marking and unmarking change only the map's, and other analysts' don't appear, until you choose *Share* (side panel), which replaces the shared marks with the map's after asking. *Map* goes back to the shared marks. A map made from other evidence than the server has now says so when it is opened, and in the report. Reloading the page brings the map back too, unless the evidence has changed: then a button opens it. Saving under a name that exists asks first, and says who saved it when; if it is saved again while you decide, it asks again. Maps saved before filters (version 1) open with no marks. |
| Progress | A request still running after a second shows its elapsed time and a *Cancel* button. Building a case shows each stage, the file being read, and the time left, on the terminal or in the log. |
| API | The JSON API behind the map is documented as a stable interface in [docs/API.md](docs/API.md), and for programs (MCP servers, data tools) in OpenAPI 3.1 at `/api/openapi.json`. `/api/config` gives the API version, every limit and the filter vocabulary; `/api/protocols` counts the flows of each protocol in a time range. |
| Auth | **Mutual TLS.** Connections without a client cert signed by the ThreatBridge CA fail at the TLS handshake. |

## Post-mortem mode (PCAP and NetFlow files)

```bash
uv sync --no-default-groups                           # the locked packages (uv: https://docs.astral.sh/uv/)
uv run python -m threatbridge --case /cases/incident-42/   # files or directories, in any mix
# --db /work/incident-42.db keeps the parsed flows and reuses them while the evidence is unchanged
# a build that will take more than 5 minutes asks first, with the time left; --yes doesn't ask
# a file or folder that can't be read asks first too; --skip-unreadable goes on without it
# open the address it prints when ready: http://127.0.0.1:5055/?token=...
```

Local mode serves plain HTTP, so it guards itself (D23):

- **Login.** At start-up it prints an address with a new random token. Opening it logs that browser
  in (a cookie) and drops the token from the address bar. Scripts send the token as
  `Authorization: Bearer <token>`. `TB_TOKEN` fixes the token instead of a new one at each start;
  `--no-login` turns login off, with a warning.
- **Host check.** A request is answered only if its `Host` header names `localhost`, `127.0.0.1`,
  `[::1]`, the address given with `--host`, or a name in `TB_ALLOWED_HOSTS`. This stops a web page
  that points its own name at 127.0.0.1 (DNS rebinding) from using the API through the analyst's
  browser. To let colleagues connect, listen on another address (`--host 0.0.0.0`) and put the
  name they use in `TB_ALLOWED_HOSTS`; they still need the token.

- **Inputs.** Packet captures in pcap (tcpdump) or pcapng (Wireshark) format, nfcapd files, Zeek logs, DHCP logs, and Windows Security event logs.
  - Zeek logs: `conn.log` gives the connections and `dns.log` the DNS answers (for domain names on the exclude list); `dhcp.log` is read as a DHCP log. Tab-separated (Zeek's default) or JSON. Other Zeek logs are skipped. Refused connections (`REJ`) stay off the map, as from captures. What two Zeek sensors both recorded is one flow. Give either the captures or Zeek's logs of the same traffic, not both: a connection in both would count twice.
  - DHCP logs say which machine (MAC address, host name) held which address when: Windows DHCP server audit logs (`DhcpSrvLog-*.log`, written in the server's local time: set `TB_DHCP_TIMEZONE`, or the times are read as UTC, and a host's details and the report say so), ISC dhcpd leases files (`dhcpd.leases`, and `dhcpd6.leases` for clients whose identifier holds their MAC address), and Zeek's `dhcp.log` (tab-separated or JSON). DHCP messages in the captures count too, those between a relay and the server included. They are recognised by their content, whatever their names.
  - Windows Security event logs say which account made a connection: `.evtx` files (export one with `wevtutil epl Security Security.evtx`), or JSON lines of the same records as `evtx_dump` writes them. Read: network logons (4624, types 3, 8 and 10), logons with explicit credentials (4648), and Kerberos tickets (4768, 4769); not failed logons. The computer names in them are turned into addresses through `TB_HOSTS_FILE`, then the DHCP logs, then the capture's DNS answers.
    - An event that tells the client's port labels the flow from that port that was open at the time, or none. Any other labels the flow between its two ends that started within `TB_LOGON_TOLERANCE` (2 minutes) of it, on the port the event implies if there is one (SMB, RDP, WinRM, Kerberos, ...).
    - Windows spells one user in several ways (`CORP\alice`, `alice@CORP.EXAMPLE`); the map shows one name, with the domain's short name if any event has it.
  - Supported link types: Ethernet, Linux `any` (SLL/SLL2), raw IP and loopback, with µs or ns timestamps. VLAN tags, MPLS labels, PPPoE sessions and LLC/SNAP are looked through. Tunnels (GRE, VXLAN, IP in IP) are not: the map shows their ends.
  - pcapng: every interface is read, each with its own link type and timestamp resolution. Simple packet blocks carry no timestamp, so they are left out.
  - Any of them may be gzip-compressed, except nfcapd and `.evtx` files. Logs may be UTF-8 or UTF-16.
  - Directories are searched recursively, links to directories included. A file named more than once (directly, through its directory, or through a symlink), or copied (`conn.log` beside `conn.log.gz`), is read once.
  - Packets cut by the snap length (`tcpdump -s`) still count, as long as the ports were captured. IPv4 and IPv6 fragments after the first are skipped.
  - nfcapd files are read with the `nfdump` binary (tested with 1.7.3 and 1.7.6). Set `TB_NFDUMP` if it is not on `PATH`. The file nfcapd is still writing (`nfcapd.current.*`) is not read.
  - Most NetFlow records are one-way, and the two halves of a connection are joined. A two-way record (an IPFIX biflow, RFC 5103, or a Cisco NSEL record) counts both directions; it is taken as a whole connection, from the side the exporter put first.
- **What can't be read is told, and stops nothing.** The status line counts it; the side panel (*Not read*), the report and `/api/config` list it: the file, why, and how many.
  - *Whole files and folders* (no permission, empty, an archive to unpack first, damaged from the start, `nfdump` missing): start-up names them and asks whether to go on. Where nobody can answer (a service), it stops, unless `--skip-unreadable` or `TB_SKIP_UNREADABLE=1` is set. A stray file that isn't evidence is listed without a question.
  - *Parts of a file* (a damaged packet or log line, a capture or `.gz` cut off, an impossible time, a frame or link type that isn't read): skipped and counted. After damage in a capture, reading goes on at the next packets that make sense. A log line longer than 1,048,576 characters is skipped too, and a DHCP server's log or leases file of more than 268,435,456 isn't read, so that a small compressed file can't use all memory.
- **One edge per connection,** from initiator to responder, like a Zeek conn record.
  - A TCP connection ends at a RST, at a new SYN after a FIN, or after 5 minutes idle. For 5 seconds after a RST, as in Zeek, whatever isn't a new SYN still belongs to it: data that was on its way, and further resets. UDP and ICMP end after 1 minute idle.
  - The packets of all captures are taken in time order, so a connection that spans rotated files (`tcpdump -C` / `-G`), or that several sensors saw, is one flow. A packet two sensors both saw counts once: for each side of a connection, the sensor (or NetFlow exporter) that saw the most of it counts. Where each saw another part of one side, that is too few.
- **Clocks that differ are corrected.** Where two sources (sensors, NetFlow exporters) saw the same TCP connections, three or more, the difference between their clocks is worked out from them, and one is corrected to the other. All times shown are then the reference's.
  - The status line counts what was corrected; the side panel (*Clocks*) and the report list each source, how far off it was and how many connections say so. The reference is the clock most sources agree with; nothing in the evidence tells which one is right.
  - Sources that share no connections can't be compared. The searches then allow two times to be up to 5 seconds the wrong way round (`TB_CLOCK_TOLERANCE`).
  - Captures whose clock is corrected are read a second time.
- **Several files are read at once,** one per CPU (`TB_READ_WORKERS`; `1` reads one at a time).
  - Worker processes decode the packets; the connections are then followed packet by packet in time order, so the flows are exactly those of reading one file at a time. One large file is read by one process. Until they are used, the decoded packets wait in temporary files (52 bytes each; `TMPDIR` says where).
  - In testing on 4 CPUs, 8 rotated captures of TCP traffic (541 MB) were read in 0.9 s instead of 2.2 s. With every packet a connection of its own (1.2M), 8.8 s instead of 11.7 s: following the connections is then most of the work.
  - While a case is built, the terminal shows the stage, the file, how far it has got and the time left, e.g. `Reading 8 evidence file(s): 41%, file 4 of 8, 612,330 packets, about 3 s left`. Without a terminal (gunicorn, Docker) the same goes to the log every 10 seconds.
- **NetFlow records are one-way,** so the two halves of a connection are merged into one flow.
- **Each connection's protocol** is named as Zeek names services (`dns`, `http`, `ssl` for TLS, `smb`, ...), so case files and Security Onion agree.
  - In a capture, from the first payload whose bytes show it: DNS, HTTP, TLS, SSH, SMB, RDP or DHCP, on any port.
  - Failing that, and always for NetFlow (no payload), from the server's well-known port (e.g. 445 SMB, 3389 RDP, 5985 HTTP): a guess, so a service on an unusual port, or something else on a well-known one, is named after the port.
  - FTP data connections are FTP, as Zeek names them. An FTP control connection (port 21 or 2811, or any port where the server greets with 120/220, the client sends `USER`, and the server answers 230/331) announces each data connection with the client's `PORT`/`EPRT` or the server's 227/229 reply to `PASV`/`EPSV`; the first connection to the announced address and port, from the side expected, within 5 minutes is FTP. FTP over TLS hides these, from Zeek too. NetFlow names ports 20 and 21 FTP; Security Onion's `ftp-data` reads as FTP.
  - ICMP is ICMP; anything else is Unknown.
- **Connections that never got through stay off the map,** so a port scan doesn't swamp it, and no path or threat line uses one. The case summary counts them, and a filter that says `refused` or `denied` shows them.
  - Refused: a SYN answered only by a RST, never a SYN-ACK (Zeek's `REJ`).
  - Denied: a firewall's NetFlow event says so (Cisco ASA's NSEL), or a router's forwarding status does (dropped, 128 to 191). A connection that another record saw get through isn't denied.
  - A SYN nobody answered, a scan's hit on an open port (SYN, SYN-ACK, then the scanner's RST) and a SYN-ACK scan's reset are mapped.
- **Bytes** are counted each way: what the initiator sent, and what came back. When NetFlow holds only one half of a connection, the other is unknown and only the total shows.
- **Who started a connection** (the initiator) is decided by TCP flags, then time, then ports:
  1. **TCP flags,** of each side's first packet, or of each NetFlow half. They come before time because two sensors' clocks can disagree by more than a reply takes.
     - A SYN without ACK is the client's.
     - A SYN-ACK answered by a RST without ACK is a SYN-ACK scan: its sender is the client.
     - In a capture, a SYN-ACK answered otherwise is the server's. One nobody answered can't be told from a scan, and a NetFlow half's flags are ORed over the whole connection, so neither decides.
     - ICMP echo requests count as a SYN, echo replies as a SYN-ACK.
  2. **Time,** when both sides were seen: the side whose first packet came first; in NetFlow, the half that started first. NetFlow keeps milliseconds, and softflowd gives both halves one start, so there time often can't tell.
  3. **Ports.** A well-known port (below 1024) facing a port of 1024 or above is the server's. Failing that, a port in the default ephemeral range facing one outside it is the client's.
  4. **Both ways.** When none of these tells, the connection is recorded as two identical flows, one each way: an edge in each direction, each with the connection's packets and bytes.
  - The ephemeral range is 32768–65535: Linux gives outgoing connections ports 32768–60999 (`net.ipv4.ip_local_port_range`), Windows since Vista 49152–65535. Older Windows used 1025–5000, which isn't counted: real services live there. A host whose range was changed, or a service on an ephemeral port (Windows RPC, for one), can defeat the ports step.
  - **Broadcasts and multicasts** are one flow, from the host that sent them, so no path goes through one. They are told by the frame (Ethernet and Linux "any" captures) or the address: multicast, 255.255.255.255, and an address ending in .255 when nothing else tells. In NetFlow, the broadcast address of a network smaller than a /24 looks like a host's.
  - When a capture missed the start of a TCP connection and begins mid-connection with the server talking, the server is taken as the initiator.
- **Default anchor.** With no anchor time, the map looks back from the end of the data (inbound) or forward from its start (outbound). With a time range set, from the range's end or start when it lies inside the data.
- **SOC pivots** are hidden in this mode.

### Domain names on the exclude list

Enter a name such as `updates.example.com` and it stands for every address it resolved to.

- **Capture answers:** what the name pointed to during the incident, taken from the DNS answers in the pcaps (port 53, UDP and TCP) and in Zeek's `dns.log`. CNAME chains are followed: a name and its aliases share all addresses in the answer. In a pcap, records for names outside the question's chain are ignored, as a resolver ignores them.
- **In Security Onion mode** the capture answers come from the sensors' Zeek DNS records in Elasticsearch (`event.dataset` `dns` or `zeek.dns`; the question in `dns.query.name`, the addresses in `dns.resolved_ip`; see `TB_DNS_DATASETS`, `TB_FIELD_DNS_QUERY`, `TB_FIELD_DNS_IP`). All domain entries are looked up in one request, cached for `TB_DNS_TTL`, up to 1,000 addresses each. Zeek records every address in an answer without its owner name, so the CNAME-chain check above can't be made there.
- **Live lookup:** done through the system resolver and cached for 5 minutes (`TB_DNS_TTL`, `TB_DNS_TIMEOUT`).
  - A name behind a CDN may resolve differently now than during the incident, which is why the capture answers come first.
  - Set `TB_LIVE_DNS=false` on an isolated analysis machine; otherwise each lookup waits for its timeout (2 s).
  - When a lookup fails, the name keeps the addresses it had; the side panel says that it failed.
- **Wildcards:** `*.example.com` matches subdomains in the capture answers only, since a live lookup can't expand a wildcard.
- **Where to see it:** the side panel lists every address each name resolved to and from which source. Hosts at those addresses leave the map, inside hosts too.
- **An attacker can hide this way.** Whoever can forge a DNS answer, or point a domain of their own at an excluded name, can tie that name to their address, and it leaves the map with the rest. ThreatBridge can't tell such an answer from a true one: look for addresses in the list that don't belong there.
- **Caution:** excluding a name excludes its addresses for all traffic. On shared hosting or a CDN that can hide unrelated hosts, attacker infrastructure included.

### Filter expressions

A filter is matched against each flow; a connection on the map then stands for the flows that pass every filter (and the marked ones).

| | |
|---|---|
| Protocols | `TCP`, `UDP` (as `proto tcp`), and as the map names them: `DNS`, `HTTP`, `TLS`, `SSH`, `SMB`, `RDP`, `DHCP`, `Kerberos`, `DCE-RPC`, `NTLM`, `GSSAPI`, `LDAP`, `NTP`, `SNMP`, `FTP`, `SMTP`, `POP3`, `IMAP`, `Telnet`, `Syslog`, `MSSQL`, `MySQL`, `PostgreSQL`, `VNC`, `RADIUS`, `ICMP`, `Unknown`; any other Zeek service in capitals, e.g. `QUIC`. `TLS` is TLS on any port. |
| Fields | `sport`, `dport`, `port` (either end), `src`, `dst`, `host` (either end), `proto` (`tcp`, `udp`, `icmp` or an IP protocol number: `proto 6` is `proto tcp`), `packets`, `bytes` (both ways), `bytes_sent` (by the source), `bytes_received`, `duration` (seconds, to the microsecond), `time` (the flow's start, ISO-8601, UTC unless it says; to the millisecond) |
| Comparisons | `==` (also when none is written: `sport 42000`), `!=`, `<`, `>`, `<=`, `>=` |
| Values | numbers; inclusive ranges `40000-42000` (with `==` or `!=`); IPs and CIDRs for `src`, `dst` and `host` (`==` inside, `!=` outside) |
| Flags | `beacon` (the flow's source, destination, port and protocol are a beacon; post-mortem mode), `long` (it lasted at least `TB_LONG_CONNECTION`), `refused` and `denied` (it never got through; left out unless a filter names it. `denied`: post-mortem mode) |
| Operators | `NOT` / `!`, then `AND` / `&&`, then `OR` / `\|\|`; parentheses |

- Words are case-sensitive: operators in capitals, fields in lower case, protocols as shown. A wrong case, or a name the map doesn't use (`SSL`, `HTTPS`, `FTP-DATA`), is refused with what to write instead.
- `port != 445` and `host != 10.0.0.5` mean neither end.
- A connection can carry several protocols (`SMB/NTLM/GSSAPI`). `SMB` keeps those that carry it, `NOT SMB` those that don't carry it at all.
- A flow missing a value (Security Onion records without a packet count, say) fails every comparison on it, `!=` too; `NOT packets 5` passes it.
- Examples: `(SMB || TLS) && sport 42000` (one flow that is SMB or TLS and has source port 42000); `NOT DNS AND bytes > 10000`; `host 10.0.0.0/8 AND NOT (port 53 OR port 123)`; `time >= 2024-05-01T12:00:00Z AND duration > 60`.
- In Security Onion mode `packets` and `bytes` add up `TB_FIELD_PACKETS` and `TB_FIELD_BYTES` with a script query, `bytes_sent` and `bytes_received` are the first and the second of `TB_FIELD_BYTES`, and protocols are matched in `network.protocol` whether it lists one service or several (`smb,ntlm`).
- SOC pivots are not filtered.

### Threat lines, compromised hosts and attack paths

These need the whole graph, so they work in post-mortem mode only. Filters apply to all of them: only flows that pass, and marked flows, are followed.

All of them follow one rule. A hop A → B counts if A opened the connection and it was open at some moment when the attacker could have been on A:

- at a host nobody marked, within the **Window** of their arrival;
- at a host marked compromised, at any later time: it stays compromised.

A session opened before the attacker arrived counts, as they can use it. Searches stop after 6 hops (`TB_THREAT_HOPS`). Excluded hosts are never crossed, and connections outside the time range are ignored.

The searches are exact under that rule. An attacker may have reached a host at several times, and a later arrival can allow a hop an earlier one can't (its Window ends later), so every arrival time is kept, not only the earliest.

- **Threat line: click a connection.**
  - *Earlier hosts (violet):* those that could have reached its source before the connection.
  - *Later hosts (teal):* those its destination could have reached afterwards.
  - Everything else is faded; clicking the background clears it. Hosts of the line that aren't on the map are counted, and a button under the connection's details adds them. The click itself never adds a host.
  - Each host is drawn with one hop: the fewest hops from the connection, then the earliest arrival going forward or the latest departure going back.
  - A line stops at 300 hosts per direction (`TB_THREAT_MAX_HOSTS`) and says so when it does.
- **Compromised hosts and flows (marks): right-click a host, or use the side panel; a flow from a connection's flow list, or from the menu of a connection that holds one flow.**
  - A mark has two times, both optional. *In by*: when the attacker was in at the latest, such as an alert's time. Ways into the host must fit it; what the attacker did there earlier stays visible. *Active from*: since when they could act from the host, if you know it. Moves out of the host must fit it.
  - The menu offers the host's first and last contact on the map as *in by*, or the time unknown; the side panel takes both times, and a note.
  - A mark's times are from 1970 to 2100. *Note*, beside each mark in the side panel, writes or changes its note; it asks before another note goes. Notes are in the host's details, beside a marked flow in its connection's flow list, in the CSV export and in the report.
  - Marking a flow locks it in (no filter hides it) and marks its two hosts, in by the flow's start. A host stays marked while anything marks it (its own mark, or a marked flow it is an end of: the side panel says how many). It shows the earliest time known; the searches allow for each mark's, so marking more evidence doesn't hide what was found.
  - *Unmark* on a host removes its own mark and every marked flow it is an end of; *Remove* on a marked flow (side panel) or *Unmark* in a flow list removes that flow only.
  - The list is shared, one for each case. Every analyst's map checks for changes every 5 seconds, to the marks and to the exclude list. If the server stops answering or the login expires, the map says since when they are out of date.
- **Suspect connections: what the marks keep.** In a part of the map (hosts joined by drawn connections) that holds a marked host, only connections on a line to or from a mark stay: a flow is *suspect* if it lies on a time-ordered line that ends at a marked host (how the attacker could have got there) or starts at one (where they could have gone next). The lines follow the rule above.
  - **Calls back.** In a reverse shell the victim connects to the attacker's host. So a host that connected to a marked host while the attacker was active on it stays too, possibly controlled through it, with a hollow arrow at its end of the connection. It is one step: nothing is followed from there until you mark that host. A connection that may have been the attacker's own way in isn't counted as a call back.
  - Marked connections are drawn solid, suspect ones dashed. Marked ones are red outlined light red, and so are suspect ones on an attack path between two marked hosts. The others keep their colour, so with one host marked no suspect connection is red. A connection that stays counts only its marked and suspect flows (its count, times, ports, protocols and flow list).
  - Every other connection in that part is hidden, and so is a host left with none, unless marked; the map's IOC host always stays. The status line says how many connections the marks hid. They come back when the marks change.
  - Parts of the map with no marked host are left as they are. Only what is drawn is used; filters apply first.
  - Every analyst's map hides by the shared marks.
  - **Post-mortem mode only.** In Security Onion mode marks are shown and shared, but hide nothing: following lines needs the whole graph, which only case files give. Making ThreatBridge a standalone tool that imports traffic from Security Onion would lift this; it is on the list of future work (FTODO-1 in [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md)).
- **Attack paths:** recomputed after every change to the compromised or exclude lists, and drawn in red.
  - A path from A to B leaves A once the attacker is active on A, and reaches B by the time they were in. A time that isn't known limits nothing.
  - A path may start with a call back (above): the list says so, as *X connected to A*. It is shown for every connection into A that isn't on a path to A already.
  - Every path counts, not just the best one. The side panel groups them by pair of hosts and lists the 3 shortest of each, with a button for the rest of the first 10; *Show all* opens every one in *Paths between two hosts*.
  - Click a path in the side panel to focus on it.
- **Searches have no time limit.** "No path" means there is none.
  - A search ends when it is done, or when nobody waits for it: *Cancel*, closing the map, or a newer search stops it on the server within a second. The same search asked for by two analysts is made once.
  - A search that didn't finish says *The search stopped early*. If the attack paths between marked hosts would take more than 5 minutes, the side panel says how long, with a button to search anyway.
  - With the default 6 hops, the slowest pair of hosts found in testing took 3.4 s (300,000 connections). More hops take longer: with 20, a dense network can keep a search busy for minutes.
- **Paths between two hosts: side panel, or right-click a host → *Find paths from / to this host*.**
  - For example: 10.4.0.2 is compromised, and later 10.5.0.3, on another subnet, matches a different IOC. Enter both and the map draws, in pink, every way an attacker on 10.4.0.2 could have reached 10.5.0.3 over connections in the evidence.
  - A path never visits a host twice. Each is listed with one chain of moves that proves it: the earliest arrival, and before each hop the latest move that leads to it. A connection that was open already says since when.
  - The attacker waits at most the Window at a host nobody marked.
  - The times are optional: *active from* for the first host, *in by* for the second.
  - Shortest paths first, up to 500 (`TB_MAX_PATHS`). When there are more, the panel says so; narrow them with the Window, the hop limit, the time range or the exclude list.
- **Timing in testing** (`TB_PERF=1 pytest -s tests/test_perf.py`, also run in CI) on an office-like week: 1M flows, 2,500 hosts, three servers everyone talks to, and one connection with 100k flows.
  - Expanding the busiest host took 0.2 s, and the last page of that connection's flows 0.2 s.
  - A threat line through that connection took 0.8 s; the first 500 paths between two busy hosts, 0.1 s.
  - Attack paths among the ten busiest hosts took 0.3 s. With a time on each they took 2.2 s, recomputed in the background while the map stays usable. Among 40 ordinary hosts, with both times on each and a 1-hour Window, 2.5 minutes.
  - The first query with a new filter builds a graph of the flows that pass it: 3.8 s when nearly all 1M do, 0.4 s for one port. Later queries with it reuse that graph (the last 4 are kept). Working out what the marks keep of a 300-connection map took 0.8 s (1.2 s with a filter).
- **Storage.** The flows go into a SQLite file. The map and searches use a graph holding one edge per host pair, with the start and end times of that pair's flows.
  - Without `--db` (`TB_CASE_DB`) the file is temporary. With it, the case reopens without re-reading the evidence until a file is added or changed.
  - **Marks, excludes and saved maps belong to the case**, in the folder `<file>.work` beside its database. To copy a case, copy both. A database file that holds other evidence isn't used for this case while there is work beside it.
  - Without `--db` they go in `threatbridge-<tag>.db.work` in the folder the server is started in (`TB_WORK_DIR`), with a tag of the evidence: the same evidence finds them again. When evidence is added the tag changes; `--db threatbridge-<tag>.db` keeps them. The start-up text names the folder.
  - `changes.jsonl` there is a log of every change to them: one JSON object a line, with the time, the analyst, and in `was` what was taken away or replaced (not a saved map's contents). ThreatBridge only adds to it.
  - A change is on the disk before the map says it is made. On a full disk, nothing is changed and the map says so.
  - Files from before 2026-12-25 (`exclude.json`, `compromised.json` and `sessions` in the start folder), which every case shared, are named at start-up and not used.
  - Nothing is written to the evidence directories, unless you put the database there. Keep the `--db` file with your working files. Next to it, `<file>.lock` lets several workers share it: one builds it, the others wait and reuse it.
  - A new one is built beside it (`<file>.new`) and takes its place when it is whole, so there must be room for both. A server that has the old one open goes on with the case it read.
- **Loading time and memory in testing** (same test): the worst case is every flow between a different pair of hosts. A 93 MiB capture of 1.25M minimum-size packets took 36 s to build and 15 s to reopen with `--db`. Memory peaked at 2.0 GiB, with the case open twice (the test builds it, then reopens it beside the first).
- **Don't load the same traffic in two forms.** A connection in a pcap and in NetFlow or a Zeek log is counted twice.
- **The command above serves plain HTTP on 127.0.0.1.** To share the map, run it under gunicorn with mutual TLS, as for Security Onion. Use `TB_BACKEND=case TB_CASE_PATHS=/cases/incident-42 TB_WORKERS=1`; each worker loads its own copy of the data (with `TB_CASE_DB` set, they share the parsed flows).

## Deploy on the Security Onion manager

```bash
git clone <this repo> /opt/threatbridge && cd /opt/threatbridge

# 1. PKI (private CA). Keep certs/ca.key safe, offline if possible.
scripts/make-certs.sh ca
scripts/make-certs.sh server so-manager.example.internal 192.0.2.10
scripts/make-certs.sh client alice      # -> certs/alice.p12 (prompts for an export password); alice is the name others see

# 2. Config
cp deploy/threatbridge.env.example deploy/threatbridge.env && chmod 600 deploy/threatbridge.env
$EDITOR deploy/threatbridge.env         # ES user/pass (existing SO account), TB_SOC_URL

# 3. Build and run (host networking, read-only rootfs, all caps dropped)
SO_CA=/etc/pki/ca.crt deploy/run.sh
```

Each analyst imports their `.p12` into the browser and trusts `certs/ca.crt`. Then they browse to `https://<manager>:5443/`.

**Only a trusted network may reach the port,** and only trusted analysts may have a certificate:

- Anyone who can reach the port can block the service, without a certificate: 32 connections that begin a TLS handshake and stop there keep every request waiting until they close. Allow the port from the analysts' workstations only.
- Every analyst can change and delete what all of them share. The log says who did.
- One certificate can't be revoked. They last 825 days. To shut one analyst out, make a new CA and new certificates for everyone else.

### Add the SOC actions

Edit `securityonion/soc-actions.json`: replace `THREATBRIDGE_HOST` with the server cert's DNS name. Then add both entries to SOC's action list (SOC → Administration → Configuration; search for `actions`). After that, clicking an IP value in Alerts, Hunt or Dashboards offers *ThreatBridge: inbound (past)* and *ThreatBridge: outbound (future)*.

### PCAP for a flow

Each flow in a connection's flow list has a **PCAP in SOC** link. It is SOC's own PCAP action (`/joblookup?esid=…&time=…`): SOC finds the connection log, has the sensor that saw it (`observer.name`) extract the packets, and shows them under the analyst's SOC login.

With a SOC API client, a **Download PCAP** button also appears: ThreatBridge has the sensor extract the packets through SOC's Connect API and hands the analyst the PCAP file.

1. This needs a Security Onion Pro licence with the API feature (2.4.120 or later) and Hydra enabled (SOC → Configuration → `hydra > enabled`).
2. Create the client in SOC → Administration → API Clients, with the permissions `events/read`, `jobs/read` and `jobs/write` only.
3. Put its ID and secret in `deploy/threatbridge.env` (`TB_SOC_CLIENT_ID`, `TB_SOC_CLIENT_SECRET`). `TB_SOC_CA` is the CA of SOC's certificate if it is not the one in `TB_ES_CA`. `TB_ES_VERIFY=false` doesn't turn off this check: only `TB_SOC_VERIFY=false` does.
4. A download waits for the sensor for up to `TB_PCAP_TIMEOUT` seconds (90). A job that takes longer may still finish in SOC; the message links to it. There are two downloads at once, over all analysts.

Anyone with a ThreatBridge client certificate can fetch PCAP through this API client.

### Partial answers

Elasticsearch may search only part of the records: a shard failed, a time limit was reached, a cluster was away. The map then says *The map may be incomplete* and why, for as long as it rests on such an answer, also in saved maps and the report. It says so, too, when no index has the name or a field of the name set in the configuration, and names the setting. Two sensors that both saw a connection each record it, so its flows count twice; its details name the sensors.

### Things to verify on your install

Deployment on a live Security Onion install has **not been tested**. These points came from memory of SO 2.4 and need checking:

1. **Where custom SOC actions are configured** in your 2.4.x release, and the `{:soc_timestamp}` placeholder in the action link. If the timestamp doesn't come through, the map falls back to "now".
2. **Whether SOC Dashboards accepts `@timestamp:[* TO "…"]`** in the `q=` URL parameter. The Dashboards time picker also still applies, so widen it to cover the history you want. Set `TB_PIVOT_TIME_CLAUSE=false` to drop the clause.
3. **`event.dataset` values** for Zeek conn logs (`TB_DATASETS`, default `conn,zeek.conn`). Also `TB_ES_INDEX` (default `logs-*`). The map says so if no record or index has the names set.
4. **The CA that signed Elasticsearch's cert** (`SO_CA`, default `/etc/pki/ca.crt`).
5. **The host firewall:** port 5443/tcp must be allowed from analyst workstations in SO's firewall configuration.
6. **Which existing SO Elasticsearch account to reuse.** It needs read access to the conn indices (`read` also covers the check of field names). A dedicated read-only role would limit the blast radius if the env file leaks.
7. **The fields the flow list reads:** `source.port`, `network.transport`, `event.duration` (seconds), `client.packets` + `server.packets`, and `client.ip_bytes` + `server.ip_bytes`. Values that are missing show as blank. Override with `TB_FIELD_SPORT`, `TB_FIELD_PROTO`, `TB_FIELD_DURATION`, `TB_FIELD_PACKETS` and `TB_FIELD_BYTES` (comma-separated, summed).
8. **Whether SOC Dashboards accepts `@timestamp:["…" TO "…"]` and `["…" TO *]`,** which pivots carry when a time range is set.
9. **The Zeek DNS records** (`event.dataset` `dns`, `dns.query.name`, `dns.resolved_ip`; taken from Security Onion's 2.4 ingest parser). The question name must be a keyword field: names are matched exactly and case-insensitively, `*.suffix` with a wildcard query.
10. **The PCAP links:** *PCAP in SOC* uses the same `/joblookup` link as SOC's own PCAP action. *Download PCAP* follows SOC's Connect API as published in its source (token, `/connect/joblookup/`, `/connect/job/{id}`, `/connect/stream/{id}`); it was tested against a stand-in, not a real SOC.
11. **Refused connections** are left out, unless a filter says `refused`, by Zeek's `connection.state` `REJ` (`TB_FIELD_CONN_STATE`). The field name is from Security Onion's 2.4 ingest pipeline (`zeek.conn`); whether it is indexed as keyword or text isn't known, so a `match` query is used, which finds it either way.
12. **Protocols** come from Zeek's `service` as Security Onion stores it, `network.protocol` (`TB_FIELD_SERVICE`; from the same pipeline). It must be aggregatable (a keyword field): if it isn't, expanding a host fails with an Elasticsearch error, and `TB_FIELD_SERVICE=` (empty) turns protocols off.
13. **Filters in Security Onion mode:** protocols are matched with `term` and `wildcard` queries on `network.protocol` with `case_insensitive` (Elasticsearch 7.10 and later); `packets` and `bytes` with a Painless script query adding up the packet and byte fields, which Security Onion's Elasticsearch must allow; `src`/`dst`/`host` CIDRs with `term` on the ip fields; `time` as `epoch_millis` ranges on `@timestamp`.
14. **The sensor's name and Zeek's connection ID:** `observer.name` (`TB_FIELD_SENSOR`) and `log.id.uid` (`TB_FIELD_UID`). If the index lacks them, connections show no sensors, and flows with the same time and ports may come in another order on each page.

## Configuration (env vars)

| Var | Default | |
|---|---|---|
| `TB_BACKEND` | `elastic` | `elastic` (Security Onion), `case` (files), `demo` |
| `TB_CASE_PATHS` | – | `case` backend: files/directories, separated by `:` |
| `TB_CASE_DB` | – (temporary) | `case` backend: SQLite file for the flows, reused while the evidence is unchanged; marks, excludes and saved maps are in `<file>.work` |
| `TB_SKIP_UNREADABLE` | `false` | `case` backend: go on without evidence files and folders that can't be read (`--skip-unreadable`). Unset, start-up asks; where nobody can answer, it stops |
| `TB_READ_WORKERS` | `0` (one per CPU) | `case` backend: evidence files read at once, in worker processes; `1` reads one at a time |
| `TB_NFDUMP` | `nfdump` | nfdump binary for nfcapd files |
| `TB_ES_URL` / `TB_ES_USER` / `TB_ES_PASS` | `https://localhost:9200` | Elasticsearch |
| `TB_ES_CA` / `TB_ES_VERIFY` | – / `true` | TLS verification for Elasticsearch |
| `TB_ES_TIMEOUT` | `30` | seconds per Elasticsearch request |
| `TB_ES_INDEX` | `logs-*` | |
| `TB_DATASETS` | `conn,zeek.conn` | empty = no dataset filter |
| `TB_FIELD_SRC/DST/TS/DPORT/DATASET` | ECS names | |
| `TB_FIELD_SPORT/PROTO/DURATION` | `source.port` / `network.transport` / `event.duration` | flow list |
| `TB_FIELD_PACKETS` / `TB_FIELD_BYTES` | `client.packets,server.packets` / `client.ip_bytes,server.ip_bytes` | flow list; the fields are summed. Bytes each way need two fields: the client's, then the server's |
| `TB_FIELD_SERVICE` | `network.protocol` | Zeek's `service`: the protocols it recognized, for the map's protocol filter; empty = all unknown |
| `TB_FIELD_COMMUNITY_ID` | `network.community_id` | the Community ID Zeek recorded, shown in the flow list; empty, or missing from a record = worked out from the flow |
| `TB_FIELD_SENSOR` / `TB_FIELD_UID` | `observer.name` / `log.id.uid` | the sensor that recorded a connection, and Zeek's ID of it, which puts flows of the same time in order; empty = not used |
| `TB_FIELD_CONN_STATE` | `connection.state` | Zeek's `conn_state`: records of refused connections (`REJ`) are left out unless a filter says `refused`; empty = keep them |
| `TB_DNS_DATASETS` | `dns,zeek.dns` | Zeek DNS records, for domain names on the exclude list; empty = no dataset filter |
| `TB_FIELD_DNS_QUERY` / `TB_FIELD_DNS_IP` | `dns.query.name` / `dns.resolved_ip` | their question name and answer addresses |
| `TB_SOC_URL` / `TB_SOC_PATH` | `https://securityonion` / `/#/dashboards?q={query}` | pivot target; also SOC's PCAP job links |
| `TB_SOC_CLIENT_ID` / `TB_SOC_CLIENT_SECRET` | – | SOC API client (Security Onion Pro): ThreatBridge downloads a flow's PCAP itself |
| `TB_SOC_CA` / `TB_SOC_VERIFY` | `TB_ES_CA` / `true` | TLS verification for SOC |
| `TB_PCAP_TIMEOUT` | `90` | seconds to wait for a sensor to extract a flow's PCAP |
| `TB_PIVOT_TIME_CLAUSE` | `true` | bound pivots at the IOC time and the time range |
| `TB_WINDOW` / `TB_MAX_WINDOW` | `24h` / `30d` | |
| `TB_LIMIT` / `TB_MAX_LIMIT` | `50` / `200` | |
| `TB_RARE_SCAN_CAP` | `10000` | most peers counted for Bottom N, Volume and, where needed, Top N (Security Onion) |
| `TB_WORK_DIR` | the start folder; `/data` (container) | where marks, excludes and saved maps are kept (`compromised.json`, `exclude.json`, `sessions`), and the log of their changes (`changes.jsonl`), in Security Onion mode, and for a case without `TB_CASE_DB` |
| `TB_EXCLUDE_FILE` | – | a file to use for the exclude list instead, whatever the case |
| `TB_LIVE_DNS` / `TB_DNS_TTL` / `TB_DNS_TIMEOUT` | `true` / `300` / `2` | live lookups of domain names on the exclude list |
| `TB_COMPROMISED_FILE` | – | the same for the marks |
| `TB_SESSIONS_DIR` | – | the same for the saved maps (a folder, one JSON file each) |
| `TB_THREAT_HOPS` / `TB_THREAT_MAX_HOSTS` | `6` / `300` | threat line and attack path limits |
| `TB_MAX_PATHS` | `500` | paths listed between two hosts |
| `TB_TLS_CERT` / `TB_TLS_KEY` / `TB_TLS_CLIENT_CA` | `/certs/…` | mTLS (gunicorn) |
| `TB_PORT` | `5443` (gunicorn) / `5055` (`python -m threatbridge`) | listening port |
| `TB_HOST` | `127.0.0.1` | listening address of `python -m threatbridge` (gunicorn binds all) |
| `TB_BEACON_SCORE` / `TB_BEACON_MIN` | `0.8` / `10` | a source, destination, port and protocol whose flows score at least this (0 to 1) over at least this many flows is a beacon |
| `TB_LONG_CONNECTION` | `1h` | a flow lasting this long or more is long |
| `TB_CLOCK_TOLERANCE` | `5s` | how far apart the clocks of two sources may be that share no connections to tell it from; `0s`: none |
| `TB_LOGON_TOLERANCE` | `2m` | how far apart in time a Windows Security event and the flow it labels may be |
| `TB_HOSTS_FILE` | – | a hosts file (`address name ...`) naming hosts that Windows events name; it comes before DHCP and the capture's DNS answers |
| `TB_DHCP_TIMEZONE` | – (`UTC`) | the time zone Windows DHCP server audit logs are written in (their server's local time), an IANA name such as `America/Chicago` |
| `TB_INTERNAL_NETS` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,fc00::/7,fe80::/10` | the client's own networks: inside hosts, as *Who talked to* lists them |
| `TB_ALLOWED_HOSTS` | – | `python -m threatbridge`: names the `Host` header may carry besides `localhost`, `127.0.0.1`, `[::1]` and the listening address |
| `TB_TOKEN` | – (new at each start) | `python -m threatbridge`: the login token, at least 20 characters |
| `TB_WORKERS` | `2` | gunicorn worker processes; each loads its own copy of a case |

## Requirements

Requirement IDs, current status and design decisions: [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md).
The manual tests, for what CI can't check (how the map looks, other browsers and real terminals, a real capture and real NetFlow against Zeek, a large case in a real browser, a real Security Onion), and where each requirement is tested: [docs/TEST_PLAN.md](docs/TEST_PLAN.md). A prompt for an agent to build a Security Onion test range for it on Proxmox (OpenTofu and Ansible): [docs/TEST_RANGE_PROMPT.md](docs/TEST_RANGE_PROMPT.md).

## Development

```bash
uv sync --all-groups                                       # the locked packages, test and lint tools included
uv run python -m pytest
TB_BACKEND=demo uv run python -m threatbridge --port 5055  # fake data, plain HTTP; open the address it prints
TB_PERF=1 uv run python -m pytest -s tests/test_perf.py   # PRF-1/2/3: 1.25M flows, a busy week; about a minute
uv run python -m threatbridge.apidoc                       # after changing the API: regenerate threatbridge/openapi.json
uv run python -m pyflakes threatbridge tests && uv run bandit -q -ll -r threatbridge && uv run actionlint
npm ci && npx playwright install chromium                  # for the browser tests (tests/ui_*.mjs)
```

The nfcapd test needs `nfdump` installed (`apt install nfdump`); without it, it is skipped locally.

### Measuring (D35)

How well the map finds an attack, from the indicators an analyst would have: injected attack
chains on a synthetic office case (`uv run python -m threatbridge.measure`; CI holds floors on
it in `tests/test_detection.py`), and LANL 2015's labelled red-team movement
(`uv run python -m threatbridge.lanl flows.txt.gz redteam.txt.gz`). Results are in
[docs/RESULTS.md](docs/RESULTS.md). To try it on a closed case of your own, see
[docs/PILOT.md](docs/PILOT.md).

### Dependencies (D24)

Everything installed is pinned, and Dependabot proposes updates weekly:

- Python packages: `pyproject.toml` lists them as ranges, `uv.lock` holds the exact versions and
  their hashes. The container and CI install only from the lock file (`uv sync --frozen`). After
  changing `pyproject.toml`, run `uv lock`. Without uv, export the lock file for pip:
  `uv export --frozen --no-default-groups --no-emit-project -o requirements.txt`, then
  `pip install --require-hashes -r requirements.txt`.
- Playwright, for the browser tests: `package.json` and `package-lock.json` (`npm ci`).
- The container's base images: pinned by digest in the `Dockerfile`.
- GitHub Actions: pinned to commit hashes, each with its release in a comment.

`tests/test_supply_chain.py` fails if any of these is left unpinned.

### Releases

All of CI runs on the tagged commit first; nothing is signed or published unless every check passes.

A tag `v<version>`, matching `version` in `pyproject.toml`, makes
`.github/workflows/release.yml` publish a GitHub release with:

- the source as `threatbridge-<version>.tar.gz` and `.zip`;
- `threatbridge-<version>-requirements.txt`: the locked Python packages with their hashes, for pip;
- `SHA256SUMS`;
- a Sigstore signature (`.sigstore.json`) for each of these, made keylessly through GitHub's
  identity for this repository's release workflow;
- a build provenance attestation for each, kept by GitHub.

No container image is published; build it from the source (`deploy/run.sh`).

To verify a download, either of:

```bash
gh attestation verify threatbridge-0.1.0.tar.gz --repo crashingstatic/ThreatBridge

pip install sigstore
sigstore verify identity threatbridge-0.1.0.tar.gz \
  --bundle threatbridge-0.1.0.tar.gz.sigstore.json \
  --cert-identity https://github.com/crashingstatic/ThreatBridge/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --cert-oidc-issuer https://token.actions.githubusercontent.com
```

and `sha256sum -c SHA256SUMS` for the sums.

### Mutation testing

[mutmut](https://github.com/boxed/mutmut) makes small changes to the code (a `<` becomes `<=`, a `continue` a `break`, an argument `None`) and checks that some test fails for each. Settings are in `setup.cfg`.

```bash
pip install mutmut
mutmut run --max-children 4        # ~17 minutes; results in mutants/ (ignored by git)
mutmut results                     # the survivors; `mutmut show <name>` for one
```

Last run on 2026-10-28, before beacons, DHCP logs, logon events, Zeek logs, clocks and most of what is shared were written: 8,130 of 8,656 mutants caught (93.9%). The figure says nothing about that later code, which was tested with faults planted by hand (`docs/FIX_PLAN.md`). The 526 survivors were reviewed. None is a missing test that matters; they change:

- text only: log messages and their arguments, error message wording, SQL keyword case, command-line help;
- performance only: caches, pruning in the path search, work skipped when the answer is already known, and whether files are read in worker processes or one at a time (both give the same flows, by design);
- the demo backend's random data;
- names nobody reads back: temporary files, and how a saved map's name is spelled on disk;
- nothing observable, e.g. a default value no caller relies on, a tie-break between equal choices, or an end point the interval code is allowed to repeat.

Run it again after changing the analysis or the readers, and look at the new survivors.

### CI

`.github/workflows/ci.yml` runs on every pull request, and on every push to `master`:

| Job | Checks |
|---|---|
| Unit tests | pytest on Python 3.11, 3.12 and 3.13, including reading a real nfcapd file (nfdump from apt), files read in parallel giving the same flows as one at a time, worker processes sharing files, the command line, SOC's Connect API against a stand-in, and the README, `docs/API.md`, the OpenAPI document, env example and SOC actions staying in step with the code; every API response the tests get is checked against the OpenAPI document |
| Performance | `TB_PERF=1 tests/test_perf.py`: 1.25M flows built within 5 minutes (PRF-1/2), and the interactive queries timed on a busy case (PRF-3) |
| Lint | `shellcheck` on the `scripts/`, `deploy/` and `tests/` shell scripts, `actionlint` on the workflows, `pyflakes` on the Python |
| Security scan | `pip-audit` on the locked packages the container installs (known-vulnerable dependencies), `bandit -ll` (medium+ Python security issues) |
| Docker build + mTLS | Generates a throwaway PKI, builds and starts the container with `deploy/run.sh` (demo backend), then `tests/mtls_check.sh`. No cert and foreign-CA certs must be refused, a valid cert accepted, and writes without the CSRF header rejected. `tests/ui_mtls.mjs` then opens the map in Chromium through the container: refused without a certificate, working with one. |
| UI tests | Headless Chromium. Every script fails on any unexpected console/CSP error, and on any question it did not expect, and screenshots are uploaded as an artifact. `tests/ui_smoke.mjs` (demo backend) checks the toolbar and its URL, loads the map as a SOC action would, Top and Bottom N, the SOC pivots (with the IOC time and the time range), the flows' PCAP links and download, the exclude list and what its entries resolved to, marking hosts compromised, the busy indicator, and the status line's messages. `tests/ui_case.mjs` runs post-mortem mode on a pcap made by `tests/make_case.py`: threat lines, compromised hosts and attack paths (with the Window, the time range and excludes), paths between two hosts with IOC times, and domain excludes. `tests/ui_actions.mjs` covers the rest: errors, slow writes kept in order, the details panel and layout, every menu and how menus close, time-chained hops, the compromised form, attack paths answered out of order, CIDRs, "Show all" paths, paging flows, threat lines cut short, saved maps (shared and as a file, including malformed files and markup in names), clicks after a resize or scroll, Fit and Clear. `tests/ui_list.mjs` covers the list of connections (order, sorting, selection both ways, bars, the keyboard, its size), names, outside addresses and widths. `tests/ui_groups.mjs` covers a busy server's ordinary clients drawn as one: who is in the group and who isn't, how hosts leave it, marks, filters, saved maps and the report. `tests/ui_onion.mjs` runs Security Onion mode against a stand-in for Elasticsearch and SOC (`tests/fake_onion.py`): partial answers, sensors, pages of flows, packet downloads. `tests/ui_marks.mjs` covers marks and filters: marking hosts and single flows, what the marks hide and how it looks, unmarking, typed filters (refused and applied), re-running the map's queries, Apply as filter, Clear, the CSV export, a second analyst seeing marks within seconds, an opened map's own marks and *Share*, and maps saved before filters. The maps the tests save are checked against the map document format, and the job ends with `tests/js_coverage.mjs`, which lists what of `app.js` no browser test ran. |

CI cannot reach a real Security Onion, so the items under *Things to verify on your install* still need a manual check: tests SO-01 to SO-07 in [docs/TEST_PLAN.md](docs/TEST_PLAN.md).

Layout:

| Path | Contents |
|---|---|
| `threatbridge/query.py` | Input validation, Elasticsearch and SOC query builders |
| `threatbridge/filters.py` | Filter expressions: read, matched in Python, and as SQL and Elasticsearch queries |
| `threatbridge/model.py` | The `Flow` record shared by the file readers |
| `threatbridge/sources/` | pcap and nfcapd readers; `workers.py` reads several files at once |
| `threatbridge/store.py` | The flows, in SQLite: counts, ports and details behind each edge |
| `threatbridge/graph.py` | The NetworkX `DiGraph`: one edge per host pair, with that pair's flow start times |
| `threatbridge/analysis.py` | Time-ordered searches: threat lines, attack paths and suspect flows |
| `threatbridge/excludes.py`, `compromised.py`, `jsonstore.py` | Shared lists (excludes; marked hosts and flows), stored as JSON files that several workers can write |
| `threatbridge/sessions.py` | Saved maps, one JSON file each |
| `threatbridge/history.py` | Who asks (the name in their certificate), and the log of changes to shared work |
| `threatbridge/soc.py` | SOC's Connect API: a flow's PCAP from its sensor |
| `threatbridge/progress.py` | Progress of building a case, on the terminal or in the log |
| `threatbridge/domains.py` | Domain names on the exclude list, resolved from the capture and live DNS |
| `threatbridge/backends.py` | The data backends behind the map: Elasticsearch, case (files) and demo |
| `threatbridge/config.py` | Settings from the `TB_*` environment variables |
| `threatbridge/app.py` | The HTTP API (documented in `docs/API.md` and `threatbridge/openapi.json`) and the command line |
| `threatbridge/apidoc.py` | The API's requests and responses as pydantic models, which generate `threatbridge/openapi.json`; for development only |
| `threatbridge/static/` | The Cytoscape.js UI, vendored so it works air-gapped |

## License

MIT. Cytoscape.js is MIT licensed; see `threatbridge/static/vendor/cytoscape.LICENSE`.
