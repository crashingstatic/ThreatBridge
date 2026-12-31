# Fix plan: the adversarial review of 2026-12-25

**All seven batches are done.** The owner answered the questions below on 2026-12-25. Each answer becomes a
requirement in `docs/REQUIREMENTS.md` when its item is built.

Eight reviewers attacked the design, the readers, the analysis, the server, the map, the tests and
the visual design at commit `0951d2d`; line numbers are for that commit. This is the only list of
open findings. It takes in what was still open from the review of 2026-11-10 and replaces
`docs/REVIEW_HANDOFF.md` (last version at `0951d2d`).

Each finding was run again after the reviewer reported it, except where it says *read* (found by
reading the code only) or *reported* (the reviewer ran it, and it was not run again). The evidence
was made for the review. None of it comes from a real intrusion.

## What is wrong, in short

1. **A host has only one time.** The search assumes the attacker leaves a marked host within one
   Window (24 h by default) of the earliest time known for it. So marking more evidence can hide
   the attack, and expanding a host can skip what the attacker did there. (Item 23)
2. **Things are dropped without saying so.** Damaged captures, unreadable files, long lists and
   searches that give up all look like complete answers. (Items 11 to 16, 27, 29, 42, 59)
3. **Some evidence is read wrong.** Broadcasts and late packets create connections that never
   happened, and an attacker can influence what is hidden or who is blamed. (Items 5 to 8, 17 to 19)
4. **The picture leaves out what matters.** Time, volume and names are not on the map, and the
   default layout can't be read. (Items 32 to 36)
5. **The tests miss a lot.** 24 bugs planted in copies of the code passed every suite. The attack
   measurement can't fail, because its attacks follow the search's own rule. (Items 1 to 4)

The search itself is sound: about 353,000 random cases agreed with an independent version written
from the documents (*reported*). The rule it follows is what misses attacks.

## The owner's answers (2026-12-25)

The items in brackets follow from the answer.

1. **When may an attacker leave a marked host?** At any later time. The Window applies only to hops
   through unmarked hosts. (23)
2. **What does a mark's time mean?** Two optional times, "in by" and "active from". A mark made from an
   alert sets only "in by", and connections that left earlier stay visible. (23)
3. **How should suspect connections look?** Two strengths: red only for connections on a path between
   marked hosts, a quieter dashed style for the rest. With one host marked, nothing is red. (31)
4. **May an attacker use a session that was already open?** Yes, at any time between its start and end. (24)
5. **Should connections back to the attacker's machine be followed?** Yes, one step only, into marked
   hosts, drawn as a different kind of step. (25)
6. **May existing cases be built again once?** Yes, for refused and denied connections, bytes per
   direction, and every protocol seen. Failed connections stay off the map and out of paths; the map
   says how many there were, and a filter shows them. (8, 9, 10)
7. **What may an excluded name hide?** Every address it resolves to, inside or outside, as today. An
   excluded update server (WSUS) must stay off the map. *Risk accepted by the owner:* a forged DNS
   answer, or an attacker's own domain pointing at an excluded name, can hide a host. The panel lists
   every address a name hides, so it can be seen. (17)
8. **Where do marks, excludes and saved maps live?** Beside each case's database. (48)
9. **What should a click do?** Click selects, double-click expands, and a click on a connection never
   adds hosts. (32)
10. **May the map get a new look?** Yes: rings around the host in place of the tree (changes D29), names
    beside addresses, colour for meaning only, and a strip under the map with connections in time order.
    The strip is open when a map opens, about five rows high; its size is remembered. (33, 34, 35)
11. **May a busy server's ordinary clients be drawn as one group with a count?** Yes, last, and never for
    a host that is marked, on a path, a beacon, rarely seen or carrying an account. (36)
12. **Do several analysts share one server?** Sometimes, few and trusted. Build the certificate's name on
    every change and a log of changes. No proxy and no way to revoke one person yet, so the documents
    must say that the server may be reachable only from a trusted network. (53, 54)

**Defaults the owner changed:**

- **Searches have no time limit.** Cancel must stop the search on the server, not only in the browser.
  The 10 s limit and the 20-mark limit are dropped. The existing rule still holds: a task projected to
  take more than 5 minutes asks first (D37). (27, 28)
- **Clock differences are measured.** Where two sources saw the same connections, the difference is worked
  out from them, corrected, and stated in the report. Where they share none, a setting applies, 5 s by
  default. (26)
- **Bad evidence.** Bad packets and lines are skipped, counted and listed. If a whole file or folder can't
  be read, start-up names it and asks before going on; an unattended start needs a flag. (14, 15, 16)

**Settled as proposed:**

- TCP flags decide direction before packet times do (changes D7). (7)
- Limits: 5,000 excludes, mark times from 1970 to 2100, two packet downloads at once. (56, 63, 65)
- Partial Security Onion answers are shown with a warning, not refused. (59)
- `proto 6` means `proto tcp`. Marks get a note field in the map. (64, 67)
- *Done* means run against the real thing; until then the status is *Unverified*. (69)

## Order of work

| Batch | Items | Why here |
|---|---|---|
| 1. Safety net | 1 to 4 | The next batches rewrite code the tests don't protect. |
| 2. Evidence is read right | 5 to 22 | A wrong or missing connection spoils everything after it. |
| 3. The attack is followed | 23 to 31 | The tool's main promise. Item 4 shows whether it got better, and how much noise it costs. |
| 4. The map and the report | 32 to 47 | What the analyst sees. Items 32, 33, 37 and 40 are small and could go first. |
| 5. Shared work and the server | 48 to 58 | Matters most when a team shares a server. Items 48 and 49 matter to everyone. |
| 6. Security Onion mode | 59 to 63 | The secondary mode, and it needs a live installation to finish. |
| 7. Smaller items and documents | 64 to 72 | Can be done alongside the rest. |

Three things to watch:

- **Items 8, 9 and 10 change the case database.** Do them together, so cases are built again once.
- **Items 23, 24 and 25 find more attacks and more noise.** Build item 4 first and publish both numbers.
- **Items 33 and 34 compete for space.** At 1400x850, rings alone give 10.7 px labels for 50 hosts;
  with the strip open, 6.1 px.

*Size* is code changed, without tests: **small** under 50 lines, **medium** 50 to 250, **large** more.

---

## Batch 1. Safety net

### 1. Tests for the 24 planted bugs (high, medium) — done, 2026-12-25
Each bug, planted alone, now fails a test.

Ten server bugs together in one copy: 1,761 tests passed. Fourteen map bugs in two copies: all four
browser suites passed. Each line below needs a test that fails with its bug planted.

- **Server:** a DHCP offer is not a lease; a machine's latest name wins; a DNS name with two
  addresses resolves to the one nearest in time; a 4648 event with no account gives no label; a
  lease begun before the time range still counts; contacts and beacons say when they are cut;
  the beacon list looks past excluded hosts; a threat line picks the latest departure; ports 135 and 139 have names.
- **Shared marks:** another analyst's flow mark, or a changed time, reaches every map; an opened map
  keeps its own marks through a poll and through a reload; an out-of-date suspect answer is dropped.
- **Questions:** opening a file over a worked map asks; changing a mark's time in an opened map asks.
- **Report and lists:** a changed evidence file is shown as changed; the time range is shown;
  "first N only" appears in the report, the export and contacts.

### 2. The browser tests accept questions nobody expected (medium, small) — done, 2026-12-25
A question no test expected fails the suite. Thirty-five were being answered unseen; each is now named.

`tests/ui_helpers.mjs:35` answers yes to every dialog. With "Expanding X deletes every shared mark. Go on?"
added to every expansion, all suites passed. **Fix:** fail on any question the test didn't queue.

### 3. Evidence that our own library didn't write (medium, medium) — done, 2026-12-25
`tests/rawbytes.py`, `tests/test_raw_evidence.py`. What is still read wrong is an expected failure that names
its item here, and the test says so once it is fixed.

Captures in `tests/` are written with dpkt and read with dpkt, so both share its blind spots.
**Fix:** packets built from raw bytes for items 5, 6, 11, 13 and 15, and a seeded test that mutates
packets and log lines and checks that nothing stops a case.

### 4. A measurement that can fail (high, medium) — done, 2026-12-25
Four attackers who break the search's rule: none of their chains is listed. Without any attack, 35 of 300 pairs
are joined by a path. Numbers in `docs/RESULTS.md`; item 26 has an expected failure waiting for it.

`measure.py`, `tests/test_detection.py`. The injected attacks move every 10 to 40 minutes, always
forward, so 100% is guaranteed. With 1 to 3 days between hops, 0 of 6 chains were listed. In an
office with no attack at all, 26 of 300 pairs of hosts were still joined by a path.
**Fix:** add attacks that wait for days, use open sessions, call back, and cross sensors with clock
differences, plus an office with no attack. Publish the misses and the false paths in `docs/RESULTS.md`.

---

## Batch 2. Evidence is read right

### Connections that never happened

**5. Broadcasts create attack paths (critical, small) — done, 2026-12-25.** `model.py:116`. Two hosts that only sent
broadcasts were joined by a path through `10.0.0.255`, because undecided direction is recorded both ways.
- *Test:* two hosts send UDP to a broadcast and a multicast address; no path joins them.
- *Fix:* one flow, from the sender; no hop ever goes through a broadcast or multicast address.
- *Left:* NetFlow has no frame to tell by, so the broadcast address of a network smaller than a /24 still looks like
  a host's there.

**6. Packets after a reset become new connections (critical, small) — done, 2026-12-25.** `sources/pcap.py:157`. A second
client reset turned 40 connections into 80 and the beacon was no longer found. Server data still in
flight made 40 connections *from* the control server *to* the victim.
- *Test:* both captures give 40 connections, all outward, and one beacon.
- *Fix:* remember a closed connection for a few seconds; late packets belong to it.

**7. Packet times outrank TCP flags (medium, small) — done, 2026-12-25.** `sources/pcap.py:88`, `sources/netflow.py:126`. When
two sensors disagree by milliseconds, a SYN-ACK that arrives "first" turns the connection round.
- *Test:* the SYN-ACK is stamped before the SYN; direction is still the SYN's.
- *Fix:* SYN and SYN-ACK decide first, then time, then ports.

**8. Refused and denied connections (high, medium) — done, 2026-12-25.** `model.py:89`, `sources/netflow.py:26`. Connections a
Cisco firewall denied are drawn as real RDP connections. In captures the opposite happens: data sent over
refused connections left no flow, and the summary didn't say so.
- *Test:* a denied record and a refused connection appear only with a filter that asks for them.
- *Fix:* store a state on each connection.

**9. One protocol per connection (medium, medium) — done, 2026-12-25.** `sources/zeek.py:184`. Zeek can name several; only one
is kept, so `NOT SMB` showed an SMB connection.
- *Fix:* store them all; `NOT SMB` means none of them is SMB.

**10. Bytes sent and received are added together (high, medium) — done, 2026-12-25.** `model.py:35`. A 5 GB upload can't be told
from a download.
- *Test:* a capture, a NetFlow file and a Zeek log of one upload each give the same two numbers.
- *Fix:* store both directions; where the source can't tell, say unknown.

### Evidence that goes missing

**11. A damaged capture loses the rest, silently (high, medium) — done, 2026-12-25.** `sources/pcap.py:256`. One damaged record
header: 11 of 1,000 connections survived and the log said "0 undecodable". Two captures joined with `cat`
lose the second; a file cut mid-packet gives no warning. A damaged nfcapd file can lose records while nfdump
reports success.
- *Fix:* look for the next plausible record and continue; count what was skipped. (Shown by item 16.)

**12. Overlapping captures aren't merged by time (high, medium) — done, 2026-12-25.** `sources/pcap.py:480`. Eight connections
seen by two sensors became two.
- *Fix:* read the files together in time order.

**13. Traffic we could read is dropped (high, medium) — done, 2026-12-25.** `sources/pcap.py:364`. VLAN tags in Linux "any"
captures, PPPoE, LLC/SNAP, and MPLS with IP options are dropped with "0 undecodable". DNS over TCP isn't read.
- *Fix:* decode them; count the rest by kind.

**14. Files are skipped or doubled without a word (high, medium) — done, 2026-12-25.** `sources/__init__.py:58`, `:80`.
Unreadable folders, linked folders, `.pcap.gz`, UTF-16 logs and IPv6 leases are skipped or misread.
`conn.log` beside `conn.log.gz` counts twice.
- *Fix:* every path given is read, or named with the reason, and start-up asks before going on without it.

**15. One bad packet, line or file stops the whole case (high, medium) — done, 2026-12-25.** Found so far:
- *Captures:* any IPv6 IPsec packet (`sources/pcap.py:386`); an IPv6 fragment with options after its fragment
  header (in dpkt; found by item 3's random test); a SYN using the newer congestion flag, read in
  parallel (`sources/pcap.py:453`, one struct letter); a bad pcapng time (`backends.py:501`).
- *NetFlow:* an empty file, not named in the error (`sources/netflow.py:75`).
- *Logs:* 14 kinds of bad line or file, among them a cut `.gz`, `NaN`, a huge number, millisecond times
  and a broken link. A named pipe hangs.
- *Fix:* catch per packet, per line and per file; count it; go on. Item 3's random test guards it.

**16. Show what wasn't read (high, medium) — done, 2026-12-25.** The base for 11 to 15.
- *Test:* each case above appears in `/api/config`, the map's case summary and the report.
- *Fix:* one list per case: file, how much was skipped, why.

### Evidence an attacker can edit

**17. A DNS answer can hide the attacker (high, medium) — done, 2026-12-25.** `sources/pcap.py:318`, `sources/zeek.py:229`,
`static/app.js:1149`. One forged answer ties an excluded name to the attacker's address, and they leave the
map. In Zeek logs an honest resolver is enough: every CNAME, MX or TXT value counts as a name.
`README.md:107` says this can't happen. The panel shows four addresses, then "+N more".
- *Not changed:* what a name hides (answer 7).
- *Test:* a name hiding six addresses lists all six; an answer holding one unknown record type still gives its
  addresses.
- *Fix:* list every address hidden; correct `README.md:107`; skip an unknown record instead of the whole answer
  (`sources/pcap.py:325`).

**18. A DHCP host name can hide the attacker's lease (high, small) — done, 2026-12-25.** `sources/dhcp.py:73`, `:166`. A special
line break, a quote or a comma in the name the client sends breaks the log line.
- *Fix:* split on real line ends only, read quotes as text, warn when the column count is wrong.

**19. Accounts land on the wrong connection or host (high, medium) — done, 2026-12-25.** `sources/logons.py`.
- The client port in the event is ignored, though Windows records it (`:251`).
- A name from DHCP beats the analyst's own hosts file (`:201`).
- Machine accounts written `WS01$@DOMAIN` aren't recognised (`:71`).
- In event 4648 the source is read as the destination (`:113`). Microsoft's page supports this; a real log
  is needed to be sure.
- One user spelled three ways shows as "account changed".

**20. Relayed DHCP is ignored (high, small) — done, 2026-12-25.** `sources/pcap.py:382`. Relays use port 67 on both sides, so most
large networks show no leases from captures.

**21. Leases end at the wrong time (medium, medium) — done, 2026-12-25.** `sources/dhcp.py:82`, `:88`, `:263`. Expiry rows without
a hardware address, ISC releases, the repeated hour when clocks go back, and a release and new lease in
the same second. An unset time zone says nothing.

**22. The case database can be overwritten in use (high, small) — done, 2026-12-25.** `store.py:120`. A second start with the same
`--db` rewrites it under the running server. A killed build leaves a file the next start refuses (*reported*).
- *Fix:* build a new file, then rename it into place.

---

## Batch 3. The attack is followed

**23. A host has only one time (high, large) — done, 2026-12-25.** `compromised.py:99`, `analysis.py:191`, `:260`,
`static/app.js:600`. D41. The cost in false paths is in `docs/RESULTS.md`.
- With a day-3 lateral move marked, the attacker's next connection shows. Also mark the same host's first
  contact with its control server on day 0: that connection is hidden and the path disappears.
- Marked at the times they were really compromised (day 0, day 3, day 3), three hosts give no path at all.
- On the map, a server reached at 22:14 kept 14:39 the next day as its time, from another query. Expanding
  it forward left out 4.7 GB read from the file server, and said "top 3 of 3".
- *Test:* each of the three; and a property: adding a correct mark never hides a connection.
- *Fix:* answers 1 and 2. Keep every mark's time. Expand forward from the host's earliest contact on the map.

**24. Sessions that were already open (high, large) — done, 2026-12-25.** `graph.py`, `analysis.py`. A remote desktop session opened
at 09:00, the host taken over at 10:00, the next hop at 11:00: both connections hidden, no path.
- *Fix:* answer 4: a connection can be used from its start to its end.

**25. Calls back to the attacker (high, medium) — done, 2026-12-25.** `analysis.py`. In a reverse shell the victim connects to the
attacker's host, so the map never leads to the victim.
- *Fix:* answer 5.

**26. Clock differences between sources (medium, medium) — done, 2026-12-25.** `sources/clocks.py`. Sensors 30 s apart lose the chain.
- *Test:* two captures sharing connections, 30 s apart: the chain is found and the report says 30 s. Two that
  share none: the setting applies.
- *Fix:* measure and correct per source; else one tolerance for every comparison.

**27. "No path" when the search gave up (high, small) — done, 2026-12-25.** `analysis.py:340`, `static/app.js:1677`, `:1731`. A real
six-hop chain among 60,000 connections: the map said "No time-consistent path between the marked hosts".
- *Fix:* the search runs to its end or until Cancel; if anything else cuts it short, say "The search stopped early".

**28. A few marks can take the service down (high, medium) — done, 2026-12-25.** `work.py`. `analysis.py`, `gunicorn.conf.py:8`. On 60,000
connections, two marks took 5 s and four took 31 s. Cancel stops only the browser. After four cancelled
searches, a server with one worker didn't answer for 40 s. The 120 s timeout doesn't stop a request, though
D31 says so.
- *Test:* after Cancel the server's search ends within a second; the same request twice searches once; two quick
  marks ask once; other requests are answered while a search runs.
- *Fix:* a search that checks whether it is still wanted, one cached answer per state, and fewer requests from the map.

**29. The beacon list hides the beacon (high, medium) — done, 2026-12-25.** `backends.py:711`, `static/app.js:1765`.
- Excluded hosts are removed after the list is cut. Excluding one busy server gave an empty list while a
  perfect-score beacon was in the case.
- The map asks for 200 and never says there were more.
- In the test intrusion the real control server ranked 315th of 350. Only two of the 350 went to outside
  addresses, and both were the attacker's.
- *Fix:* exclude first, then cut; say when it is cut; list outside destinations first. The same for long connections.

**30. The first connection can be left out of paths (medium, small) — done with 23, 2026-12-25.** `backends.py:944`. With nanosecond times the
start of the data is rounded past it: 12 of 40 captures.

**31. Suspect stops meaning anything (medium, medium) — done, 2026-12-25.** `static/app.js`. With one host marked and a 7-day Window,
40 of 40 drawn connections were suspect.
- *Fix:* answer 3, after 23 to 25 and with item 4's numbers.

---

## Batch 4. The map and the report

A working prototype of 32 to 36 exists outside the repository (about 190 lines, without tests).

**32. One click can ruin the map (high, medium) — done, 2026-12-25.** `static/app.js:1220`. A click on one connection took the map from
29 hosts to 317 and labels from 13 px to 0.5 px. Escape, Ctrl+Z, the background and *Tidy* don't undo it.
- *Test:* a click on any connection changes neither the hosts nor their places.
- *Fix:* answer 9: highlight the threat line among hosts drawn, count the rest, offer to add them.

**33. The default map can't be read (high, medium) — done, 2026-12-25.** `static/app.js:432`. Fifty peers make one row with 1.8 px labels;
200 peers, 0.5 px. The owner asked for even spacing, and GRA-5 is marked *Done*.
- *Test:* labels at least 9 px for 50 peers at 1400x850. (Rings alone: 10.7 px.)
- *Fix:* rings, for new maps and *Tidy*. New hosts with no free place go round, not further right.

**34. Time isn't on the map (high, medium) — done, 2026-12-25.** Working out which servers were reached, and in what order, took 17
actions and memory; with the prototype's strip, 10 (*reported*).
- *Fix:* a strip under the map, one row per connection by first contact: activity, count, volume. It can be
  closed and resized, follows the selected host, and works from the keyboard.
- *Watch:* the host that mattered was row 22 of 28, so the order needs thought.

**35. Names, volume and colour (high, medium) — done, 2026-12-25.**
- Hosts are identical grey dots though the case knows their names. Names come from evidence, so an attacker
  may choose them: always show the address too.
- Line width counts connections, so a 5.3 GB theft looks thinner than routine traffic. Needs item 10.
- Blue or orange shows which end was asked, not what happened; the arrow already gives direction.
- Two colours with different meanings are nearly the same to a colour-blind analyst (difference 1.2 and 3.9;
  under 10 is hard to tell on a line). Compromised red has 2.8:1 contrast; 3:1 is the minimum.
- *Test:* compute contrast and colour-blind difference for every pair that carries meaning.

**36. Groups for ordinary clients (medium, large) — done, 2026-12-25.** 200 peers become 18 shapes with 13 px labels. Saved maps, marks
and the report must understand groups. Answer 11; last in this batch.
- *Done:* D53. The 200 clients of the made-up intrusion's app02 are part of a map of 14 shapes with labels of 13.5 px (200 ungrouped: 5 px); the attacker's
  workstation is one of the 7 that stand on their own.
- *Not grouped:* dc01's 200 clients. Each calls it so regularly that it counts as a beacon, and the owner's rule leaves beacons on their own.
- *Found on the way, and fixed:* two quick clicks on two hosts counted as a double click on the second, and
  a click elsewhere just before a double click could undo it; a second line of status text
  pushed the map's lowest hosts out of view; a connection's label covered its beacon or long-connection marker.

**37. Expanding a host can shrink a connection (high, small) — done, 2026-12-25.** `static/app.js:606`, `:1827`. A connection drawn with 10
flows dropped to 1, and a mark then hid the attack.
- *Fix:* merge counts and times; never replace a wider answer with a narrower one.

**38. A filter change can destroy the map (high, medium) — done, 2026-12-25.** `static/app.js:633`, `:686`. The map is emptied before the
answers arrive, so Cancel or a server error leaves it empty. A failure is reported as "found nothing".
- *Fix:* build the new map aside and swap it in when every answer is there.

**39. Late answers land in a newer map (high, medium) — done, 2026-12-25.** `static/app.js:633`, `:681`, `:1332`.
- *Fix:* number each map state; drop answers to an older one.

**40. Hosts added from the beacon list expand around today (high, small) — done, 2026-12-25.** `static/app.js:584`, `:674`. They have no time,
so a 2024 case is searched in December 2026 and finds nothing.

**41. The report can be wrong, and buries its conclusion (high, medium) — done, 2026-12-25.** `static/app.js:1961`, `:2088`.
- It gave a 1-minute Window for a path with an 11-minute gap, and "Shared exclude list: None" when there was one.
  It doesn't mention hidden connections.
- The picture ignores its 4,000 px limit (43,876 px at 200 hosts) and came out empty at 400.
- Page one is file hashes; the attack paths start on page 19 of 20 (*reported*).
- *Fix:* record the settings with each result and print those. Open with marked hosts, paths and a map with a
  legend; put hashes and flows in an appendix.

**42. "Nothing found" never says why (medium, medium) — done, 2026-12-25.** The same "top 0 of 0" for: nobody connected, the address isn't in
the evidence, the time is outside it, a filter hides everything. The first map of a workstation is often one
host, because the default looks inward.

**43. The side panel buries things (medium, medium) — done, 2026-12-25.** `static/index.html`. Seven hint blocks remain, against the owner's
decision. In the test intrusion the panel was 13,000 px tall, most of it the
beacon list (*reported*).

**44. A reload shows the last case's map over a new case (medium, small) — done, 2026-12-25.** `static/app.js:2203`. *Fix:* the map remembers
which case it came from.

**45. The view moves, or doesn't, at the wrong time (medium, medium) — done, 2026-12-25.** `static/app.js:1493`. A teammate's mark moves the map
under the analyst's pointer; hosts that come back can be outside the view; after marks hide hosts the rest
stay tiny. (Changing *Window* left suspect lines from the old Window: done with 31.)
Hosts removed from the map can come back when anything is marked.

**46. Keyboard and screen readers (medium, medium) — done, 2026-12-25.** A connection can't be selected from the keyboard, and a screen
reader gets nothing from the map. The strip (34) solves most of it.

**47. Peers by volume (medium, medium) — done, 2026-12-25.** "Top 50" of the file server's clients left out the one that read 4.7 GB. *Fix:* a
third order beside most and rarest.

---

## Batch 5. Shared work and the server

**48. One client's data carries over to the next (high, medium) — done, 2026-12-25.** `config.py:79`. Client B's case, started from the same
folder, gets client A's excludes, marks and saved maps.
- *Fix:* answer 8. Old files in the start folder are named at start-up and not loaded.
- *Done (D54, SHR-1):* also closed: the same database file used for another client's evidence would have carried
  the work over, so that is refused; without `--db` the work goes with the evidence itself instead of being lost;
  and a server started inside the evidence folder wrote its lists there, so it now refuses.
- *Found on the way:* with `--db` inside the evidence folder, the case asked about its own lock file as damaged evidence.

**49. An unreadable request wipes every mark (high, small) — done, 2026-12-25.** `app.py:108`, `:476`. `PUT /api/compromised` with an empty, cut
or non-JSON body deletes all marks and answers 200.
- *Fix:* a body that isn't JSON is a 400 everywhere; replacing needs both lists present.
- *Done (D55, SHR-2).* The browser tests themselves cleared the marks this way, in seven places.

**50. *Share* overwrites marks made meanwhile (high, medium) — done, 2026-12-25.** `static/app.js:1431`, `compromised.py:178`. Marks a teammate made
while the question was open were lost.
- *Fix:* send the version the analyst saw; the server refuses an old one and the map asks again.
- *Done (D55, SHR-2):* the question also names the marks that would go, and those whose times or notes would change.

**51. Excludes don't reach other maps (medium, medium) — done, 2026-12-25.** `static/app.js:1171`, `:2351`. The question says the host goes "from every
analyst's map". Other maps never check, and a filter change brings it back on the analyst's own map.
- *Done (D55, SHR-3):* networks and names too, and at once on the analyst's own map; not back with a filter, a saved map or a late answer.
- *Found on the way:* one failed lookup brought an excluded name's hosts back for 5 minutes. It now keeps the addresses it had.

**52. Stale marks look current (medium, small) — done, 2026-12-25.** `static/app.js:1412`. With the server gone or the login expired, the map shows
old marks and says nothing.
- *Done (D55, SHR-3):* said over the map, with the time of the last answer.

**53. Idle connections block the service (high, medium) — documented, 2026-12-25.** `gunicorn.conf.py:6`. No certificate is needed: the TLS
handshake waits in a request thread. *Fix:* not now (answer 12); the documents say so.
- *Done (D56):* measured again on the server as shipped. 32 connections that send one byte and stop block it until they close (its 32
  threads); 64 that send nothing don't. The README says that only a trusted network may reach the port, and why.

**54. No identity, history or way to revoke access (high, large; *read*) — done but for undo and revoking, 2026-12-25.** Any certificate holder can change everything, and
nothing records who did. Certificates last 825 days. *Fix:* answer 12: names and a log. Undo and revoking can come later.
- *Done (D56, SHR-4):* the certificate's name on every mark, excluded entry and saved map, a log of every change with what it took away (not a saved map's contents),
  and a list of the latest in the side panel.

**55. Saving isn't safe on a full or failing disk (medium, small) — done, 2026-12-25.** `jsonstore.py:60`, `sessions.py:94`. A failed save leaves a
temporary file and later marks fail; nothing is flushed to disk before the rename (*read*). Two first saves of
one name: both reported success in 33 of 60 tries.
- *Done (D57, SHR-5):* flushed before it takes the old file's place, nothing left behind when that fails, and saves take turns.

**56. Requests with no limit (medium, medium) — done, 2026-12-25.** A 50 MB body is read whole; a 100-character accented map name gives an error page
and a stray file; deep JSON nesting gives a 500 (*reported*); long filter lists are refused by gunicorn because they travel in the
address. *Fix:* limits from the largest honest request, and POST for filters.
- *Done (D57, SEC-6):* 16 MB a request, 5,000 excludes, 50 levels in a map, names of 100 characters of any script, errors in JSON.

**57. The server's log is nearly silent (medium, small) — done, 2026-12-25.** `app.py:613`. Under gunicorn no change to marks or excludes is logged.
- *Done (D56):* a line for every change, with the analyst's name.

**58. Certificates and releases (low, small) — done, 2026-12-25.** `make-certs.sh client ca` destroys the certificate authority. The release
workflow signs a tag without running the tests (*read*).
- *Done (D57):* `client ca` and `client server` are refused, and the release job waits for all of CI. The release workflow has not run on
  a real tag.

---

## Batch 6. Security Onion mode

Checked against the tests' stand-in for Elasticsearch, not a real one.

**59. Partial answers look complete (high, medium) — done, 2026-12-25.** `backends.py:167`. Failed shards, a timeout, a missing index or a wrong field
name give a short or empty map with no warning.
- *Done (D58, ING-15):* each answer says what it lacks, the setting that names nothing too, and the map, the flow list and the report show it.
  Not yet seen on a real Security Onion.

**60. "Top" peers are approximate (high, medium) — done, 2026-12-25.** `query.py:214`. Across shards, 50 of 50 counts were wrong and the true first peer
was missing; the answer said it was complete. *Fix:* ask for more per shard, then ask again for exact counts of the peers shown.
"Rarest" is exact already.
- *Done (D58):* 1,000 per shard, then exact counts, then every peer where that isn't certain.

**61. Three smaller mismatches (medium, small) — done, 2026-12-25.** `::/0` also covers IPv4 (`filters.py:569`); pages can repeat or skip flows with equal
times (`query.py:245`); two sensors count a connection twice.
- *Done (D58):* networks of one family, flows of the same time in one order, and a connection's sensors named, with that each counts it.

**62. Turning off one certificate check turns off two (medium, small; *read*) — done, 2026-12-25.** `soc.py:33`. *Fix:* a separate `TB_SOC_VERIFY`, on by default.
- *Done (D58).*

**63. A packet download holds a request thread for up to 90 s (low, small; *read*) — done, 2026-12-25.** `soc.py:40`.
- *Done (D58):* two at once over all processes, and Cancel ends the wait.

---

## Batch 7. Smaller items and documents

| Item | What | Size |
|---|---|---|
| 64 — done | **Filters.** Duration comparisons fail on rounding (274 of 300 flows; `filters.py:475`). The words `TCP` and `UDP`, and `proto 6`, match nothing. `!=` passes when the value is missing, though the documents say it fails. *Done (D59, D17):* words and numbers for transports, durations in whole microseconds, `!=` fails on a missing value. | small |
| 65 — done | **Times.** A mark in the year 900 is accepted, then dropped. Millisecond times gave more rows than the count in 34 of 8,093 cases. Extreme times give an HTML error page. A map file with a position of 1e300 freezes the tab. *Done (D59):* counts follow the times told, times from 1970 to 9999 (marks 2100), and a place over 1,000,000 pixels out is none. No HTML error page is left: every endpoint is tested with 21 odd times. | medium |
| 66 — done | **Formulas.** *Copy* on a timeline puts account names from the evidence into a spreadsheet as formulas (`static/app.js:1602`). The CSV export is already safe. *Done (D59).* | small |
| 67 — done | **Notes on marks** exist in the API but not in the map (*from the last review, not run again*). *Done (D59):* a note with a mark, and *Note* beside each. | small |
| 68 — done | **Slow readers.** Large DHCP files and long CNAME chains take time that grows with the square of their size. *Done (D59):* six inputs, two of them new: one DNS packet that took 3 s and one that put 364,000 entries in memory. | small |
| 69 — done | **Documents that aren't true.** `README.md`: line 107 (forged DNS), the 93.9% mutation figure (it predates the beacon, DHCP, logon and Zeek code), "every push" (CI runs on pull requests and `master`). D31's 120 s. `RESULTS.md` and D35: the case reader does read Zeek logs. `PILOT.md` leaves out Zeek's connection and DNS logs. EVA-2 is *Done* but was never run on the full data. Security Onion rows are *Done* but unverified. No manual test has a recorded result. Requirements are missing for hostile evidence and for several analysts at once. *Done (D60; SEC-7, SHR-6):* all of these say what is so. 18 requirements that were *Done* are *Unverified* now, 20 in all. Writing the two missing requirements found four faults: a file name that isn't UTF-8 stopped the case; names could forge log lines and give the terminal orders; 13 MB of gzip used all memory; four analysts' first queries with new filters took 2 to 3 minutes (now about 20 s). A real capture was read as tshark reads it (RESULTS.md). The mutation figure is dated, not measured again. | medium |
| 70 — done | **Memory and CI.** Each filter keeps its own graph, 198 to 697 MB after four (*from the last review, not run again*). CI doesn't test Python 3.13. *Done (D60):* 534 MB after five filters, before 952 (1 million flows). CI tests 3.13. | medium |
| 71 — done | **Small map faults.** (Changing the time range left the old beacon list: done with 31.) "Held by" lists one holding twice. A time typed without a zone asks a needless question outside UTC. If the browser suppresses questions, *Map* does nothing and says nothing. A search for a /8 can draw 9,967 connections (*reported*). *Done (D60).* | small |
| 72 — done | **A connection two sensors saw has its packets and bytes counted twice** (known; `README.md` says so). Found with 26: if the second sensor saw only some of a beacon's connections, their sizes seem to vary and the beacon scores lower, or drops off the list. *Fix:* now that each capture's sensor is known, take the counts of the one that saw more. *Done (D60):* for each side of a connection; NetFlow exporters and Zeek sensors too. | medium |

---

## What can't be checked here

These need the owner, or a pilot:

- **A live Security Onion:** the type of `event.duration`, the Suricata fields, the time format of the packet link, and everything in batch 6.
- **Real Windows logs:** event 4648's address (19: read as Microsoft describes it, or as the server's when its
  port is a service's), DHCP expiry rows without a hardware address and what a real DHCP server writes for a
  name with commas or line breaks (18, 21), and ISC's blocks for released and abandoned leases (21).
- **A real capture and a real NetFlow archive.** Nobody has yet measured detection on a real intrusion.
- **Real analysts:** the action counts in batch 4 come from a reviewer who knew the answer.

## Checked and sound

No work needed: SQL and Elasticsearch queries can't be injected; no script or HTML from evidence runs in the map
or the report; host, token and certificate checks hold; 960 parallel writes and 75 kills lost no marks (the kills *reported*);
filters agree between SQL, Python and the Elasticsearch stand-in in about 2,300 random cases (*reported*); "rarest" order; the
attack-path view with its timeline; the questions asked before anything is lost.

## Where the 2026-11-10 findings went

H1 is 15; H2, 17; H3, 28; H4, 69; H5, 54. M2 is 8; M3, 38; M4, 59; M5 and M6, 56; M7, 62. L1 and L2 are 65; L3, 64;
L4, 67; L5, 63. U5 and U6 are partly fixed; the rest is 33 and 35. S1 to S4 are 69. C1 is 3; C2, 22 and 55; C4, 70;
C5, 3, 4 and 26. Fixed since: M1, U1 to U4, C3.

## How to work in this repository

- **Per item:** the owner's answer, then the requirement in `docs/REQUIREMENTS.md`, then a test that fails, then the code.
- **Branch:** `claude/hopeful-brahmagupta-53h6a6`. CI must be green before the next batch.
- **Before every push:**

  ```bash
  uv sync --all-groups && source .venv/bin/activate
  python -m pytest -q                                   # 1,768 passed, 4 skipped at 0951d2d
  python -m pyflakes threatbridge tests
  python -m bandit -q -ll -r threatbridge
  python -m threatbridge.apidoc                         # after any API change: regenerate openapi.json
  TB_PERF=1 python -m pytest -q -s tests/test_perf.py   # about 2 minutes
  ```

  The seven browser suites run as in `.github/workflows/ci.yml` (job *UI tests*).
- **API responses in the tests are checked against `threatbridge/openapi.json`.** Add a new status or field in
  `threatbridge/apidoc.py` first.
- **To try gunicorn without TLS,** start it from another folder with `PYTHONPATH` set to the repository.
- **Cross an item off here** when it is done, with its commit.
