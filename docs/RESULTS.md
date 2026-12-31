# Results

How well ThreatBridge finds an attack. How it is measured is in
[DECISIONS.md](DECISIONS.md#d35-measuring). Each run records the version, the date and the machine. Add runs at the top of
their section.

## How to read the tables

Each chain is looked for from two indicators an analyst could have: the victim's first contact
with its command-and-control address (the victim and that time), and an alert on the chain's
last hop.

- **Hops seen in flows**: the chain's hops with a flow of their host pair near their time.
  A hop not seen can't be found by anything.
- **Suspect hops / hosts**: with the victim marked compromised at its first contact, the
  chain's hops that are suspect at their times, and how many hosts the suspect connections
  touch. The second number is what the analyst is pointed at. The mark says *in by* only.
- **Path hops / chain listed / paths / path hosts**: attack paths from the victim at its first
  contact to the last hop's target at its time. A hop counts when its host pair is on a listed
  path (a path shows the earliest flow of a pair that keeps the order, which may not be the
  attacker's own). *Chain listed*: the chain's own route is one of the paths. A `+` after the
  paths means more than the limit (500).
- **Chain hosts on the line / line hosts**: the threat line through the alerted connection. The
  command-and-control address is reached only by the victim's own outbound flow, which that
  line doesn't follow back, so it is missing by design.
- **Active hosts**: hosts with a flow from a Window before the chain's first contact to a
  Window after its last hop.
- **Steps, every host marked**: all the chain's hosts marked, each at the time the attacker
  reached it. How many of the attacker's steps lie on a path between the two hosts they join.
- **Pairs joined by a path**: a workstation and a server marked compromised half an hour to two
  hours apart, 300 times, in an office nobody attacked. Every path found is a false one.
- **Marks say**: what the two marks tell. *In by*: when the attacker was in at the latest, as an
  alert does. *And active from then*: also that they could not have acted from the host before.

## A real capture, read by tshark too

2026-12-25: the traffic of a Linux container for 3.3 s while it installed a Python package and
fetched four web sites, captured with dumpcap (pcapng; 1,214 packets, 8.75 MB). ThreatBridge's 21
connections are tshark's 21 streams, the same in all ten values compared: protocol, both addresses
and ports, packets, bytes, bytes sent, first and last time. All 14 pairs of a name and an address in
the DNS answers are found. With a second copy 3.1 ms later, as another sensor would record it, the
connections are the same. An excluded name hid the two addresses it was reached at. It holds no
SMB, RDP or FTP, no attack and one inside host, so it says nothing about the searches.

## Synthetic case (CI)

`python -m evaluation.measure`; CI holds floors on it (`tests/test_detection.py`).

### 0.1.0, 2026-12-25: clocks measured

Now the clocks of two sensors are compared by the connections both saw, and corrected. The attacker's middle
hop is recorded by a second sensor, 30 seconds behind, that also saw 2% of the other connections. The other
attackers' numbers are those of the table below.

| Attacker | Suspect hops | Path hops | Chains listed | Steps, every host marked | Most suspect hosts | Most paths | Most line hosts |
|---|---|---|---|---|---|---|---|
| crosses sensors 30 s apart | 24/24 | 18/18 | 6/6 | 18/18 | 254 | 7 | 10 |

What the tolerance of 5 seconds costs, where sources share no connections: in the office nobody attacked, 80, 37,
168 and 52 of 300 pairs are joined by a path, against 80, 37, 168 and 51 without it (in the order of the
table below).

### 0.1.0, 2026-12-25: with the new search rule

The same cases after the search's rule changed: a connection can be used
while it is open, a marked host can be left at any later time, and a host that connected to a
marked one may be controlled through it. The clocks were still taken as right.

| Attacker | Suspect hops | Path hops | Chains listed | Steps, every host marked | Most suspect hosts | Most paths | Most line hosts |
|---|---|---|---|---|---|---|---|
| moves every 10 to 40 minutes | 24/24 | 18/18 | 6/6 | 18/18 | 254 | 8 | 10 |
| waits 1 to 3 days | 16/24 | 12/18 | 0/6 | 18/18 | 513 | 500 | 215 |
| waits 1 to 3 days, 4-day Window | 24/24 | 18/18 | 6/6 | 18/18 | 515 | 500 | 301 |
| uses open sessions | 24/24 | 18/18 | 6/6 | 18/18 | 255 | 10 | 5 |
| is called back | 14/24 | 18/18 | 6/6 | 18/18 | 252 | 10 | 5 |
| crosses sensors 30 s apart | 17/24 | 12/18 | 4/6 | 18/18 | 254 | 7 | 10 |

| No attack | Marks say | Pairs joined by a path | Most paths | Suspect hosts, one workstation marked |
|---|---|---|---|---|
| office | in by | 80/300 | 7 | 216 |
| office | in by, and active from then | 37/300 | 3 | 216 |
| office with a management server | in by | 168/300 | 131 | 498 |
| office with a management server | in by, and active from then | 51/300 | 9 | 496 |

What it says:

- With every host marked at its true time, **every step of every attacker is on a path** (it was 18, 5,
  18, 1, 12 and 12 of 18). Marking what is known no longer hides the attack.
- Attackers who use open sessions or are called back are found from the first two indicators alone:
  every chain is listed.
- Someone who waits longer than the Window at a host nobody marked is still lost there: none of those
  chains is listed until the Window is as wide as the wait, or that host is marked.
- With only the victim marked, a call back shows as one suspect step. The hops beyond it (10 of 24)
  become suspect once the host that called is marked too.
- Sensors 30 seconds apart still break two chains in six (fixed since: the section above).
- The price is more false paths where nobody attacked: 80 pairs in 300 joined (it was 35), and 168 (it was
  47) with a management server, whose sessions reach everything. When the marks also say since when the
  attacker was active, 37 and 51. A path between two marked hosts is a lead, not a finding.

The chains one by one:

| Chain | Active hosts | Hops seen in flows | Suspect hops | Suspect hosts | Path hops | Chain listed | Paths | Path hosts | Chain hosts on the line | Line hosts | Milliseconds (suspects, paths, line) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| busy 1 | 525 | 4/4 | 4/4 | 236 | 3/3 | yes | 4 | 5 | 4/5 | 4 | 2, 3, 0 |
| busy 2 | 525 | 4/4 | 4/4 | 226 | 3/3 | yes | 8 | 9 | 4/5 | 10 | 2, 3, 0 |
| busy 3 | 525 | 4/4 | 4/4 | 219 | 3/3 | yes | 3 | 4 | 4/5 | 4 | 2, 2, 0 |
| quiet 1 | 525 | 4/4 | 4/4 | 237 | 3/3 | yes | 1 | 4 | 4/5 | 5 | 2, 1, 0 |
| quiet 2 | 525 | 4/4 | 4/4 | 223 | 3/3 | yes | 1 | 4 | 4/5 | 4 | 1, 1, 0 |
| quiet 3 | 525 | 4/4 | 4/4 | 254 | 3/3 | yes | 2 | 5 | 4/5 | 6 | 2, 1, 0 |

Every hop is still found and every chain listed. The victim alone points at 219 to 254 hosts of 525; paths
at 4 to 9.

### 0.1.0, 2026-12-25: attackers who don't move by the search's rule, before the new one

The chains measured first (below) move forward every 10 to 40 minutes, which is what the search
assumes, so they could only be found. These are the same chains with one thing changed:

- *Waits 1 to 3 days* between hops, over 14 days of the same office.
- *Uses open sessions*: every hop goes over a connection that was open before the victim was
  taken over.
- *Is called back*: the first host taken over connects back to the victim (a reverse shell).
- *Crosses sensors 30 s apart*: hops 5 to 20 seconds apart, the middle one recorded by a sensor
  whose clock is 30 seconds behind.

| Attacker | Suspect hops | Path hops | Chains listed | Steps, every host marked | Most suspect hosts | Most paths | Most line hosts |
|---|---|---|---|---|---|---|---|
| moves every 10 to 40 minutes | 24/24 | 18/18 | 6/6 | 18/18 | 239 | 3 | 10 |
| waits 1 to 3 days | 7/24 | 2/18 | 0/6 | 5/18 | 343 | 42 | 215 |
| waits 1 to 3 days, 4-day Window | 24/24 | 18/18 | 6/6 | 18/18 | 515 | 500 | 301 |
| uses open sessions | 6/24 | 0/18 | 0/6 | 1/18 | 235 | 1 | 5 |
| is called back | 6/24 | 0/18 | 0/6 | 12/18 | 235 | 1 | 5 |
| crosses sensors 30 s apart | 12/24 | 0/18 | 0/6 | 12/18 | 237 | 0 | 5 |

| No attack | Pairs joined by a path | Most paths | Suspect hosts, one workstation marked |
|---|---|---|---|
| office | 35/300 | 3 | 213 |
| office with a management server | 47/300 | 5 | 496 |

What it says: **no chain of these four attackers is listed.** Even with every host marked at its
true time, 6 to 17 of the 18 steps are missed. (Of the suspect hops, 6 are only the victims'
first contacts, which were given.) A wider Window finds the one who waits, but
then 515 of about 525 hosts are suspect and a pair has 500 paths or more. And a path proves
little by itself: about one pair in nine is joined by one where nobody attacked, more with a
management server. [FIX_PLAN.md](history/FIX_PLAN.md) items 23 to 26 are to find these attackers; the run
above shows what the first three of them cost.

### 0.1.0, 2026-11-24, before the new search rule, Linux x86_64, 4 CPUs, Python 3.13 (cloud container)

A seeded day of office traffic: 300 workstations, a domain controller, DNS, a proxy, a file
server, ten application servers and five administrators' jump hosts, 30,000 flows. Three chains
through the busiest workstations on common ports (445, 3389) and three through the quietest on
rarer ones (5985, 22); each an outbound contact, then three hops 10 to 40 minutes apart. Window
24 h, at most 6 hops.

| Chain | Active hosts | Hops seen in flows | Suspect hops | Suspect hosts | Path hops | Chain listed | Paths | Path hosts | Chain hosts on the line | Line hosts | Milliseconds (suspects, paths, line) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| busy 1 | 525 | 4/4 | 4/4 | 232 | 3/3 | yes | 3 | 4 | 4/5 | 4 | 1, 1, 0 |
| busy 2 | 525 | 4/4 | 4/4 | 223 | 3/3 | yes | 3 | 4 | 4/5 | 10 | 1, 1, 0 |
| busy 3 | 525 | 4/4 | 4/4 | 216 | 3/3 | yes | 3 | 4 | 4/5 | 4 | 1, 1, 0 |
| quiet 1 | 525 | 4/4 | 4/4 | 236 | 3/3 | yes | 1 | 4 | 4/5 | 5 | 1, 0, 0 |
| quiet 2 | 525 | 4/4 | 4/4 | 222 | 3/3 | yes | 1 | 4 | 4/5 | 4 | 1, 0, 0 |
| quiet 3 | 525 | 4/4 | 4/4 | 239 | 3/3 | yes | 1 | 4 | 4/5 | 6 | 2, 0, 0 |

What it says: every hop is found, by suspect connections and by paths, and each chain is listed
as a path. Paths and threat lines point at a handful of hosts. Marking the victim alone points
at about 230 of 525 active hosts: with a 24-hour Window, a workstation's ordinary traffic to the
domain controller and the file server makes most of the network reachable. Paths between two
marked hosts are the sharp tool.

The same chains at shorter Windows (every hop still found, every chain still listed, since these
chains' hops are at most 40 minutes apart):

| Window | Suspect hosts (fewest to most) |
|---|---|
| 24 h | 216 to 239 |
| 6 h | 212 to 221 |
| 2 h | 172 to 201 |
| 1 h | 6 to 152 |

## LANL 2015

Kent (2015), *Comprehensive, Multi-Source Cyber-Security Events*, Los Alamos National
Laboratory, <https://csr.lanl.gov/data/cyber1/> (CC0). Download `flows.txt.gz` (1.1 GB) and
`redteam.txt.gz` from there; the site asks for an e-mail address and the intended use.

```bash
python -m evaluation.lanl flows.txt.gz redteam.txt.gz --hours 6 --details
```

It reads the flows from an hour before the first red-team logon to `--hours` after it, and
measures every host the red team reached from that first source within the slice. Logons are
authentication events, and LANL's flows are not every connection, so expect some hops not seen
in flows. A day of flows is a few million: allow several GB of memory for `--hours 24`.

Not yet run: it needs the data downloaded.

## DARPA OpTC

Not loaded. Its red-team ground truth is a written report (`OpTCRedTeamGroundTruth.pdf` in
<https://github.com/FiveDirections/OpTC-data>), not labels: they would have to be transcribed from
it first. Its network flows are Zeek logs, a format the case backend reads, within about a
terabyte of data.
