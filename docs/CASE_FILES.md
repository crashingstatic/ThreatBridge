# Evidence files

How ThreatBridge reads the files of a case (post-mortem mode, `python -m threatbridge --case PATH...`), and what it makes of them.

- [What is read](#what-is-read)
- [What can't be read](#what-cant-be-read)
- [How connections are made](#how-connections-are-made)
- [Clocks](#clocks)
- [Login and access](#login-and-access)
- [Where things are kept](#where-things-are-kept)
- [Speed and memory](#speed-and-memory)

With no anchor time, the map looks back from the end of the data (inbound) or forward from its start (outbound); with a time range, from the range's end or start when that lies inside the data.

## What is read

Name files or directories, in any mix. Directories are searched with everything under them, links included. Files are recognised by their content, whatever their names, and a file named twice or copied (`conn.log` beside `conn.log.gz`) is read once. Any of them may be gzip-compressed, except nfcapd and `.evtx` files. Logs may be UTF-8 or UTF-16.

| | |
|---|---|
| Packet captures | pcap (tcpdump) and pcapng (Wireshark). Ethernet, Linux `any` (SLL/SLL2), raw IP and loopback. VLAN tags, MPLS labels, PPPoE sessions and LLC/SNAP are looked through; tunnels (GRE, VXLAN, IP in IP) are not: the map shows their ends |
| NetFlow | nfcapd files, read with the `nfdump` binary (tested with 1.7.3 and 1.7.6; `TB_NFDUMP` if it isn't on `PATH`). Not the file nfcapd is still writing |
| Zeek | `conn.log` for connections, `dns.log` for names, `dhcp.log` for machines; tab-separated or JSON. Other logs are skipped |
| DHCP logs | Which machine held which address when: Windows DHCP server audit logs (`DhcpSrvLog-*.log`), ISC dhcpd leases files (`dhcpd.leases`; `dhcpd6.leases` for clients whose identifier holds their MAC address) and Zeek's. DHCP messages in captures count too, those of a relay included |
| Windows Security event logs | Which account made a connection: `.evtx` files (`wevtutil epl Security Security.evtx`), or JSON lines as `evtx_dump` writes them |

**Don't load the same traffic in two forms.** A connection in a capture and also in NetFlow or a Zeek log is counted twice.

Details worth knowing:

- **Captures.** Packets cut by the snap length (`tcpdump -s`) still count, as long as the ports were captured. IP fragments after the first are skipped. Every pcapng interface is read with its own link type and clock resolution; simple packet blocks carry no time, so they are left out.
- **Windows DHCP logs** are in the server's local time. Set `TB_DHCP_TIMEZONE`; otherwise they are read as UTC, and a host's details and the report say so.
- **Windows events read:** network logons (4624, types 3, 8 and 10), logons with explicit credentials (4648), and Kerberos tickets (4768, 4769); not failed logons.
  - An event that tells the client's port labels the flow from that port that was open at the time, or none. Any other labels the flow between its two ends that started within `TB_LOGON_TOLERANCE` (2 minutes) of it, on the port the event implies if there is one (SMB, RDP, WinRM, Kerberos, ...).
  - The computer names in them become addresses through `TB_HOSTS_FILE`, then the DHCP logs, then the evidence's DNS answers.
  - Windows spells one user in several ways (`CORP\alice`, `alice@CORP.EXAMPLE`); the map shows one name, with the domain's short name if any event has it.

## What can't be read

It is told, and stops nothing. The status line counts it; the side panel (*Not read*), the report and `/api/config` list each file, why, and how many.

- **Whole files and folders** (no permission, empty, an archive to unpack first, damaged from the start, `nfdump` missing): start-up names them and asks whether to go on. Where nobody can answer (a service), it stops, unless `--skip-unreadable` or `TB_SKIP_UNREADABLE=1` is set. A stray file that isn't evidence is listed without a question.
- **Parts of a file** (a damaged packet or log line, a capture or `.gz` cut off, an impossible time, a link type that isn't read): skipped and counted. After damage in a capture, reading goes on at the next packets that make sense.
- **Limits,** so that a small compressed file can't use all memory: a log line longer than 1,048,576 characters is skipped, and a DHCP server's log or leases file of more than 268,435,456 isn't read.

## How connections are made

Each connection is one flow, from the host that opened it to the one that answered, like a Zeek `conn` record.

- **TCP** ends at a reset, at a new SYN after a FIN, or after 5 minutes idle. For 5 seconds after a reset, as in Zeek, whatever isn't a new SYN still belongs to it. **UDP and ICMP** end after 1 minute idle.
- **Several captures** are read in time order as one, so a connection that spans rotated files (`tcpdump -C` / `-G`) or that several sensors saw is one flow. A packet two sensors saw counts once: for each side of a connection, the sensor or NetFlow exporter that saw the most of it counts. Where each saw another part of one side, that is too few.
- **NetFlow** records are mostly one-way; the two halves are joined. A two-way record (an IPFIX biflow, or a Cisco NSEL record) is a whole connection, from the side the exporter put first.
- **What two Zeek sensors** both recorded is one flow.
- **Bytes** are counted each way. When NetFlow holds only one half of a connection, the other is unknown and only the total shows.
- **Broadcasts and multicasts** are one flow, from the host that sent them, so no path goes through one. They are told by the frame or the address: multicast, 255.255.255.255, and an address ending in .255 when nothing else tells. In NetFlow, the broadcast address of a network smaller than a /24 looks like a host's.

### Connections that never got through

They stay off the map, so that a port scan doesn't swamp it, and no path or threat line uses one. The case summary counts them, and a filter that says `refused` or `denied` shows them.

- **Refused:** a SYN answered only by a reset (Zeek's `REJ`).
- **Denied:** a firewall's NetFlow event says so (Cisco ASA's NSEL), or a router's forwarding status does (dropped, 128 to 191). A connection that another record saw get through isn't denied.

A SYN nobody answered, a scan's hit on an open port and a SYN-ACK scan's reset are mapped.

### Who opened it

Decided by the first of these that tells:

1. **TCP flags** of each side's first packet, or of each NetFlow half. They come before time because two sensors' clocks can disagree by more than a reply takes.
   - A SYN without ACK is the client's.
   - A SYN-ACK answered by a RST without ACK is a SYN-ACK scan: its sender is the client. In a capture, a SYN-ACK answered otherwise is the server's. One nobody answered can't be told from a scan, and a NetFlow half's flags are combined over the whole connection, so neither decides.
   - ICMP echo requests count as a SYN, echo replies as a SYN-ACK.
2. **Time,** when both sides were seen: the side whose first packet came first. NetFlow keeps milliseconds, and softflowd gives both halves one start, so there time often can't tell.
3. **Ports.** A well-known port (below 1024) facing a higher one is the server's. Failing that, a port in the default ephemeral range (32768–65535, which covers Linux's and Windows' since Vista) facing one outside it is the client's. A host whose range was changed, or a service on an ephemeral port (Windows RPC, for one), can defeat this step.
4. **Neither way.** The connection is recorded as two identical flows, one each way: an arrow in each direction, each with the connection's packets and bytes.

When a capture missed the start of a TCP connection and begins with the server talking, the server is taken as the one that opened it.

### Which protocol it is

Named as Zeek names services, so that evidence files and Security Onion agree.

- In a capture, from the first payload whose bytes show it: DNS, HTTP, TLS, SSH, SMB, RDP or DHCP, on any port.
- Failing that, and always for NetFlow, from the server's well-known port (445 SMB, 3389 RDP, 5985 HTTP, ...). That is a guess: a service on an unusual port, or something else on a well-known one, is named after the port.
- FTP data connections are FTP: each is announced on the control connection, and the first connection to the announced address and port within 5 minutes is it. FTP over TLS hides these, from Zeek too.
- ICMP is ICMP; anything else is Unknown.

## Clocks

Where two sources (sensors, NetFlow exporters) saw the same TCP connections, three or more, the difference between their clocks is worked out from them, and one is corrected to the other. All times shown are then the reference's: the clock most sources agree with. Nothing in the evidence tells which one is right.

The status line counts what was corrected. The side panel (*Clocks*) and the report list each source, how far off it was and how many connections say so.

Sources that share no connections can't be compared. The searches then allow two times to be up to 5 seconds the wrong way round (`TB_CLOCK_TOLERANCE`).

## Login and access

`python -m threatbridge` serves plain HTTP on 127.0.0.1, so it guards itself:

- **Login.** At start-up it prints an address with a new random token. Opening it logs that browser in (a cookie) and drops the token from the address bar. Scripts send it as `Authorization: Bearer <token>`. `TB_TOKEN` fixes the token; `--no-login` turns login off, with a warning.
- **Host check.** A request is answered only if its `Host` header names `localhost`, `127.0.0.1`, `[::1]`, the address given with `--host`, or a name in `TB_ALLOWED_HOSTS`. That stops a web page that points its own name at 127.0.0.1 (DNS rebinding) from using the API through the analyst's browser.

To let colleagues connect, listen on another address (`--host 0.0.0.0`) and put the name they use in `TB_ALLOWED_HOSTS`; they still need the token. For anything longer, run it under gunicorn with client certificates, as [for Security Onion](SECURITY_ONION.md), with `TB_BACKEND=case TB_CASE_PATHS=/cases/incident-42 TB_WORKERS=1`. Each worker loads its own copy of the data; with `TB_CASE_DB` set they share the parsed flows.

## Where things are kept

Nothing is written to the evidence directories, unless you put the database there.

- **The flows** go into a SQLite file. Without `--db` (`TB_CASE_DB`) it is temporary. With it, the case reopens without reading the evidence again until a file is added or changed. A new one is built beside it (`<file>.new`) and takes its place when it is whole, so there must be room for both. `<file>.lock` lets several workers share one.
- **Marks, the exclude list and saved maps** belong to the case, in the folder `<file>.work` beside its database. To copy a case, copy both. A database that holds other evidence isn't used while there is work beside it.
- **Without `--db`** they go in `threatbridge-<tag>.db.work` in the folder the server is started in (`TB_WORK_DIR`), with a tag of the evidence: the same evidence finds them again. When evidence is added the tag changes; `--db threatbridge-<tag>.db` keeps them. The start-up text names the folder.
- **`changes.jsonl`** there logs every change to them: one JSON object a line, with the time, the analyst, and in `was` what was taken away or replaced. ThreatBridge only adds to it.

A change is on the disk before the map says it is made. On a full disk, nothing is changed and the map says so. A list edited by hand is checked when it is read: an entry that isn't valid is skipped with a warning, and a file that isn't valid JSON is reported and never overwritten.

Files from before 2026-12-25 (`exclude.json`, `compromised.json` and `sessions` in the start folder), which every case shared, are named at start-up and not used.

## Speed and memory

While a case is built, the terminal shows the stage, the file, how far it has got and the time left. Without a terminal (gunicorn, Docker) the same goes to the log every 10 seconds.

Several files are read at once, one per CPU (`TB_READ_WORKERS`), with the same result as one at a time. Until they are used, decoded packets wait in temporary files (52 bytes each; `TMPDIR` says where). One large file is read by one process. Captures whose clock is corrected are read a second time.

Measured on 4 CPUs (`TB_PERF=1 pytest -s tests/test_perf.py`, also run in CI):

| | |
|---|---|
| 8 rotated captures of TCP traffic, 541 MB | 0.9 s to read (2.2 s one at a time) |
| A 93 MiB capture of 1.25M flows, each between a different pair of hosts (the worst case) | 36 s to build, 15 s to reopen with `--db`; 2.0 GiB of memory with the case open twice |

And on an office-like week of 1M flows and 2,500 hosts:

| | |
|---|---|
| Expanding the busiest host; the last page of a connection with 100k flows | 0.2 s each |
| A threat line through that connection | 0.8 s |
| The first 500 paths between two busy hosts | 0.1 s |
| Attack paths among the ten busiest hosts | 0.3 s; 2.2 s with a time on each |
| Attack paths among 40 ordinary hosts, with both times on each and a 1-hour window | 2.5 minutes, in the background |
| The first query with a new filter | 3.8 s when nearly all flows pass, 0.4 s for one port; later ones reuse its graph (the last 4 are kept) |
| What the marks keep of a 300-connection map | 0.8 s; 1.2 s with a filter |
