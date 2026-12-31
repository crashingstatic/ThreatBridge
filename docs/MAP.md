# Using the map

- [Building a map](#building-a-map)
- [Reading it](#reading-it)
- [Following an attacker](#following-an-attacker): marks, threat lines, attack paths
- [Narrowing it](#narrowing-it): time range, filters, exclude list
- [Beacons, machines and accounts](#beacons-machines-and-accounts)
- [Keeping and sharing](#keeping-and-sharing): saved maps, export, report
- [Keyboard](#keyboard)

*Evidence files only* marks what Security Onion mode doesn't have.

## Building a map

Enter an address in *Host / IOC IP* and, if you know it, the time of the event in *Anchor time (UTC)*, such as `2024-05-01T12:00:00Z`; then *Map*. *Direction* chooses what is drawn:

- **Inbound:** hosts that connected to it in the window before the event.
- **Outbound:** hosts it connected to in the window after the event.
- **Both,** the default.

With no time given, *Inbound* and *Both* look back from the end of the evidence, or from now in Security Onion mode, and *Outbound* forward from the start.

If nobody is found, the status line says why: the address isn't in the evidence, the filters or the exclude list hide them, their connections never got through, or they connected at another time.

**Double-click a host** to expand it in the toolbar's direction. Its menu (right-click) expands four ways: *Expand inbound, before* and *Expand outbound, after* as above, *Expand outbound, before* and *Expand inbound, after* the other way in time, each from the host's own times on the map. *Outbound, before* shows what a host connected to before it was reached, as a phished host or a reverse shell does.

Expansions are chained in time. A peer found after a host's time is looked at from the moment it was first contacted, one found before it from the moment it was last seen. That follows lateral movement forward, or an entry backward.

**Window** (24 hours by default) is how far an expansion looks, and how long an attacker may wait at a host nobody marked. The most is `TB_MAX_WINDOW` (30 days).

***More*** has the settings used less often, and says how many of them are set: *Range from (UTC)* and *Range to (UTC)*, *Peers*, *N* and *Highlight protocol*. *Clear* there takes the highlighting back, nothing else.

**Peers** and **N** choose which hosts are drawn when there are many: those with the *Most connections*, the *Fewest connections* or the *Most bytes* (both ways), 50 by default. All three count every peer. Security Onion mode counts up to 10,000 (`TB_RARE_SCAN_CAP`); when there are more, or its answer leaves some out, the status line says that the list may be incomplete: a host that isn't listed may belong there.

**Who talked to it** (side panel, or *Inside hosts that talked to it* in a host's menu; *evidence files only*) lists every inside host that exchanged flows with an address, a network or a domain name, either way, over the whole case or the time range. A domain name stands for the addresses in the evidence's DNS answers. The first N go on the map, earliest contact first; the rest are listed, to add one at a time.

A request still running after a second shows its elapsed time and a *Cancel* button. A new map replaces the one shown once every answer is there, so *Cancel* or an error leaves the map as it was.

**Clocks** and **Not read** (side panel; *evidence files only*) are there when a sensor's clock seems off, or part of the evidence couldn't be used: see [Clocks](CASE_FILES.md#clocks) and [What can't be read](CASE_FILES.md#what-cant-be-read).

## Reading it

The legend beside the map names what is on it now:

| Legend | |
|---|---|
| IOC host | The host the map was made for: a blue diamond |
| clients | [Ordinary clients](#ordinary-clients) of a host, drawn as one, with their number |
| outside address | Not in your networks (`TB_INTERNAL_NETS`): a yellow square |
| more bytes | The wider an arrow, the more bytes it carried |
| compromised | A host marked [compromised](#marks) |
| marked connection | It holds a flow marked compromised |
| suspect | The attacker [could have used it](#what-the-marks-keep), going by the marks |
| suspect, on a path | The same, and it is on a path between two compromised hosts |
| suspect, calls back | Its source connected to a host that was compromised by then |
| attack path | On one of the [attack paths](#attack-paths) listed |
| path between two hosts | On one of the [paths asked for](#paths-between-two-hosts) |
| several machines | An address that more than one [machine](#machines) held |
| beacon, long connection | See [below](#beacons-and-long-connections) |
| threat line: earlier, later | See [Threat line](#threat-line) |

- An arrow is every connection one host opened to another. Select it, or a host at its end, to see how many there were and to which ports; the list under the map has that for all of them.
- With evidence files, a host's name is above its address. A long outside name is cut at its front, so that its real domain shows. A name in evidence can still be the attacker's choice.

**Click a host** for its details: its names, its first and last contact on this map, whether it is marked compromised. **Click a connection** for its flows, oldest first, 50 a page: start, protocol, ports, duration, packets, bytes, and its [Community ID](https://github.com/corelight/community-id-spec), the string Zeek, Suricata, Arkime and Security Onion record for the same connection (none for ICMP). Security Onion returns at most the first 10,000 flows of a connection; narrow the time range to get past them. Where several sensors saw a connection, a flow counts once for each in Security Onion mode. There each flow links to its packets too: see [Packets of a flow](SECURITY_ONION.md#packets-of-a-flow).

**The list under the map** has every connection drawn, by *First contact (UTC)*, with its *Port*, when it was active, its *Flows* and its *Volume* (bytes, both ways). Click a column's title to sort by it. Selecting a host limits the list to its connections, and *All hosts* brings the others back; clicking a row is clicking the connection. Drag the list's upper edge to resize it, or close it with *Connections*. The first 500 are listed until you choose *Show all*.

**Highlight protocol** makes the connections that carry a protocol glow and fades the rest. *Apply as filter* turns that into a filter.

### Where hosts are placed

A new map has its host in the middle and the hosts connected to it in rings around it. New hosts go in free space next to the host they came from. After every change you make, the hosts even out and the view takes in the whole map. A host you dragged stays where you put it.

*Tidy*, on the map and in its menu (right-click the background), lays the whole map out again; it asks first if you placed hosts by hand. *Fit*, in the map's menu, brings everything back into view. Another analyst's changes move nothing on your map; hosts they bring outside the view are counted over it.

### Ordinary clients

With *Peers* at *Most connections*, 20 or more of a server's clients that do what most of its clients do are drawn as one shape with their number, and outside addresses as another. A client stays on its own if it is marked, on a path, a beacon or a long connection, connected to anything else on the map, or unlike the others: rarely there, with far more bytes, on a port or protocol few of them use, or with a known account.

Click the shape for the list of its hosts, each with *Show* to draw it on its own; double-click it to draw them all. *Group its ordinary clients* in the server's menu groups them again. The list of connections, the report and saved maps have every host.

## Following an attacker

These follow the whole graph, so they need evidence files. Security Onion mode shows and shares marks, but hides nothing by them. (Lifting that is future work: FTODO-1 in [REQUIREMENTS.md](REQUIREMENTS.md).)

### The rule

An attacker moves from A to B over a connection that A opened and that was open at some moment when they could have been on A:

- at a host nobody marked, within the *Window* of their arrival;
- at a host marked compromised, at any later time.

A session opened before they arrived counts, as they can use it. Searches stop after 6 hops (`TB_THREAT_HOPS`). They never cross an excluded host, and use only connections inside the time range that pass the filters, and marked flows.

The searches are exact under this rule. An attacker may have reached a host at several times, and a later arrival can allow a hop that an earlier one can't, so every arrival time is kept.

### Marks

Mark a host compromised in its menu or in the side panel's *Compromised hosts*. Mark a single flow in its connection's flow list, or in the menu of a connection that holds one flow; that marks its two hosts, and no filter hides it.

A host's mark has two times, both optional:

- **In by:** when the attacker was in at the latest, such as an alert's time. Ways into the host must fit it.
- **Active from:** since when they could act from the host, if you know. Moves out of it must fit that.

A host stays marked while anything marks it: its own mark, or a marked flow it is an end of. The side panel says how many. The list shows the earliest time known; the searches allow for each mark's. *Unmark* on a host removes its own mark and every marked flow it is an end of; *Remove* on a marked flow removes that flow only. *Note* beside a mark writes or changes its note, which is also in the exports and the report.

Marks are shared: every analyst's map shows them within 5 seconds. If the server stops answering, the map says since when its marks and exclude list are out of date.

### What the marks keep

In a part of the map that holds a marked host, only *suspect* connections stay: those on a line in time that ends at a marked host (how the attacker could have got there) or starts at one (where they could have gone next). Every other connection there is hidden, and so is a host left with none; the status line counts them. They come back when the marks change. The map's own host always stays, and parts of the map with no marked host are left as they are.

- **Calls back.** In a reverse shell the victim connects to the attacker's host. So a host that connected to a marked host while the attacker was active on it stays too, with a hollow arrow at its end of the connection. Nothing is followed from there until you mark that host. A connection that may have been the attacker's own way in isn't counted as a call back.
- **How they are drawn.** Marked connections are solid, suspect ones dashed. Red means marked, or suspect and on an attack path between two marked hosts. A connection that stays counts only its marked and suspect flows.

### Attack paths

Every way an attacker could have gone from one marked host to another, worked out again after every change to the marks or the exclude list, and drawn in red. A path from A to B leaves A once the attacker is active on A, and reaches B by the time they were in. A time that isn't known limits nothing.

The side panel groups them by pair of hosts and lists the 3 shortest of each; *Show all* opens every one in *Paths between two hosts*. Click a path for its hops in time order, with the gap between them. A path may start with a call back: the list says so, as *X connected to A*.

### Paths between two hosts

Enter two hosts in the side panel, or choose *Find paths from* / *to this host* in a host's menu. The map draws, in pink, every way an attacker on the first could have reached the second. Both times are optional: *active from* for the first host, *in by* for the second.

Shortest first, up to 500 (`TB_MAX_PATHS`); when there are more, the panel says so: a shorter *Window*, a time range or the exclude list narrows them. No path visits a host twice. Each is listed with one chain of moves that proves it: the earliest arrival, and before each hop the latest move that leads to it.

### Threat line

Click a connection to see what could have led to it and followed from it:

- **Earlier hosts** (violet) could have reached its source before it.
- **Later hosts** (teal) could have been reached from its destination afterwards.

Everything else fades; click the background to clear it. The line keeps to [the rule](#the-rule): the *Window* at a host nobody marked, and at most 6 hops. The hosts of the line that aren't on the map are counted, with a button to add them. Its connections are listed in time order, folded under the connection's details. Each host is drawn with one hop: the fewest from the connection, then the earliest arrival (or the latest departure, going back). A line stops at 300 hosts each way (`TB_THREAT_MAX_HOSTS`), and the status line then says that it is incomplete.

### Long searches

A search has no time limit: "no path" means there is none. It ends when it is done, or when nobody waits for it: *Cancel*, closing the map or a newer search stops it on the server within a second, and the panel then says that it stopped early. If the attack paths would take more than 5 minutes, the panel says how long, with a button to search anyway.

With 6 hops, the slowest pair of hosts found in testing took 3.4 s (300,000 connections). With 20, a dense network can keep a search busy for minutes.

## Narrowing it

### Time range

*Range from* and *Range to* (UTC) limit everything: expansions, the default time, flow lists, threat lines, paths and links to SOC. With evidence files that is what was open in the range; with Security Onion, what started in it. The range is kept in the map's address.

### Filters

Type an expression in *Filter* and press Enter, such as `(SMB || TLS) && sport 42000` or `NOT DNS AND bytes > 10000`. Each goes into the list beside the box, and only flows that pass all of them are used, everywhere but in links to SOC. The map is rebuilt from the queries it was made of, its hosts in their places. Marked flows always pass, and marked hosts stay on the map. An expression that can't be read isn't applied: the box turns red and the status line says what is wrong and where.

| | |
|---|---|
| Protocols | `TCP`, `UDP` (as `proto tcp`), and as the map names them: `DNS`, `HTTP`, `TLS`, `SSH`, `SMB`, `RDP`, `DHCP`, `Kerberos`, `DCE-RPC`, `NTLM`, `GSSAPI`, `LDAP`, `NTP`, `SNMP`, `FTP`, `SMTP`, `POP3`, `IMAP`, `Telnet`, `Syslog`, `MSSQL`, `MySQL`, `PostgreSQL`, `VNC`, `RADIUS`, `ICMP`, `Unknown`; any other Zeek service in capitals, e.g. `QUIC`. `TLS` is TLS on any port. |
| Fields | `sport`, `dport`, `port` (either end), `src`, `dst`, `host` (either end), `proto` (`tcp`, `udp`, `icmp` or an IP protocol number), `packets`, `bytes` (both ways), `bytes_sent` (by the source), `bytes_received`, `duration` (seconds, to the microsecond), `time` (the flow's start, ISO-8601, UTC unless it says; to the millisecond) |
| Comparisons | `==` (also when none is written: `sport 42000`), `!=`, `<`, `>`, `<=`, `>=` |
| Values | numbers; inclusive ranges `40000-42000` (with `==` or `!=`); IPs and CIDRs for `src`, `dst` and `host` (`==` inside, `!=` outside) |
| Flags | `beacon` and `long` (see [below](#beacons-and-long-connections); `beacon`: evidence files only), `refused` and `denied` (it never got through; left out unless a filter names it. `denied`: evidence files only) |
| Operators | `NOT` / `!`, then `AND` / `&&`, then `OR` / `\|\|`; parentheses |

- Words are case-sensitive: operators in capitals, fields in lower case, protocols as shown. A wrong one is refused with what to write instead.
- `port != 445` and `host != 10.0.0.5` mean neither end.
- A connection can carry several protocols (`SMB/NTLM/GSSAPI`). `SMB` keeps those that carry it, `NOT SMB` those that don't carry it at all.
- A flow without a value (a Security Onion record without a packet count, say) fails every comparison on it, `!=` too; `NOT packets 5` passes it.
- More examples: `host 10.0.0.0/8 AND NOT (port 53 OR port 123)`; `time >= 2024-05-01T12:00:00Z AND duration > 60`.

### Exclude list

Hosts to leave out of every map, and that no threat line or path crosses: addresses, networks (CIDR) or domain names, added in the side panel's *Shared exclude list* or a host's menu. The list is shared, and says who added each entry; what it covers leaves every analyst's map within 5 seconds, except the host a map was made for. It holds up to 5,000 entries, one list for each case.

A domain name such as `updates.example.com` stands for every address it resolved to:

- **In the evidence:** DNS answers in the captures (port 53, UDP and TCP) and in Zeek's `dns.log`, or the sensors' DNS records in Security Onion mode (up to 1,000 addresses a name). Aliases (CNAME) are followed. In a capture, records for names the question didn't lead to are ignored, as a resolver ignores them; Zeek doesn't record which name an address belongs to, so there it can't be checked.
- **Now:** a live lookup, kept for 5 minutes (`TB_DNS_TTL`, `TB_DNS_TIMEOUT`). A name may resolve differently today than during the incident. If a lookup fails, the name keeps the addresses it had, and the side panel says so. Set `TB_LIVE_DNS=false` on an isolated machine; otherwise each lookup waits for its timeout.

`*.example.com` covers subdomains, in the evidence only. The side panel lists every address each name stands for, and where that came from.

**An attacker can hide this way.** Whoever can forge a DNS answer, or point a domain of their own at an excluded name, ties that name to their address, and it leaves the map with the rest. ThreatBridge can't tell such an answer from a true one: look for addresses in the list that don't belong there. Excluding a name also excludes its addresses for all traffic, which on shared hosting or a CDN can hide hosts that have nothing to do with it.

## Beacons, machines and accounts

*Evidence files only.*

### Beacons and long connections

The side panel lists every source, destination, port and protocol whose flows recur at regular intervals with sizes alike (a beacon: scored 0 to 1, listed from `TB_BEACON_SCORE` over at least `TB_BEACON_MIN` flows), and the pairs of hosts with flows lasting `TB_LONG_CONNECTION` or more. Those to outside addresses come first. *Add* draws one. On the map a beacon's connection carries a diamond halfway along, and a long one a square.

### Machines

With DHCP logs, a host's details name the machine (host name, MAC address) that had its address at the host's time. *Lease times: local, read as UTC* there means that the DHCP server wrote its local time without saying which: set [its time zone](CASE_FILES.md). A host whose address more than one machine held in the time range has a dashed orange outline, and its details list each machine with when it held the address.

### Accounts

With Windows Security event logs, each flow names the account that made it, with the events that say so in its tooltip. Connections list their accounts, and each path shows the account on each hop, in orange where it differs from the hop before. Machine accounts (ending in `$`) are left out. They are labels: nothing is scored by account.

## Keeping and sharing

**Saved maps** (side panel) are kept under a name for every analyst, or in a JSON file (*Save to file*, *Open file*). Opening one brings back the hosts where they were, the connections, the view, the toolbar, the filters and its marks. An opened map shows its own marks, not the shared ones, and what you mark stays in it, until you choose *Share*, which replaces the shared marks after asking. *Map* goes back to the shared ones. A map made from other evidence than the server has now says so. Reloading the page restores the map as it was, in that tab.

**Export CSV** saves the marked hosts, and the marked and suspect flows on the map, as two files. **Copy**, on a path or a threat line, puts its hops on the clipboard as tab-separated text. A name that a spreadsheet would run as a formula gets a `'` before it.

**Report** saves the analysis as one HTML file (print it to PDF from a browser), the same in Markdown, and the map as a PNG. First come the marked hosts, the paths and threat line shown, and the map. An appendix has each path hop by hop, the marked and suspect flows, every host's names, the queries the map was built from, the evidence files with their SHA-256, the clocks, what wasn't read, and the settings. Each result says which window, time range, filters and exclude list it was worked out with. The files are hashed when the report is made; if that will take more than 5 minutes, it asks first. A file changed or missing since the case was built is marked so.

**What can't be undone asks first,** and says whether it goes for everyone: unmarking, changing a mark's time or another's note, changing the exclude list, replacing the shared marks, saving over or deleting a saved map, *Remove from map* (only your own map), and *Tidy* over hosts you placed.

**Changes to shared work** (side panel) lists the last 200 changes and, where analysts log in with certificates, who made them. All of them are in `changes.jsonl`, with what each took away; of a saved map only its name, when it was saved and by whom.

## Keyboard

| Key | On the map |
|---|---|
| Arrow keys | select the next host that way |
| Enter | expand the selected host, or trace the selected connection's threat line |
| Menu key, Shift+F10 | open the selected host's or connection's menu; arrow keys and Enter choose |
| Escape | close the menu, or clear the selection |

*Find host* in the toolbar selects a host. In the list of connections, the arrow keys move and Enter selects. In *Host / IOC IP* and *Anchor time*, Enter maps the host; in *Window*, *N* and the time range it changes what is asked next.
