"""Which account made a connection (item 4, D28): Windows Security events 4624, 4648, 4768 and
4769, from samples written by hand in the shape evtx_dump and the evtx library give."""
import gzip
import json
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

from evidence import ACK, SYN, tcp, write_pcap
from threatbridge import filters, sources
from threatbridge.backends import CaseBackend, Scope
from threatbridge.config import Config
from threatbridge.model import Flow, SourceError
from threatbridge.sources import logons
from threatbridge.sources.unread import Unreadable

T = 1_714_564_800.0                       # 2024-05-01T12:00:00Z
WS, FS, DC = "10.0.0.5", "10.0.0.9", "10.0.0.2"
SMB = logons.NETWORK_LOGONS[3]


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")    # as Windows writes it


def event(number, computer, t, **data):
    return {"Event": {"#attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"},
                      "System": {"EventID": number, "TimeCreated": {"#attributes": {"SystemTime": iso(t)}},
                                 "Computer": computer},
                      "EventData": data}}


def logon(computer, t, user, ip, logon_type=3, domain="CORP", port="-"):
    return event(4624, computer, t, TargetUserName=user, TargetDomainName=domain, LogonType=logon_type,
                 IpAddress=ip, IpPort=port)


def test_network_logons():
    [c] = logons.claims_of(logon("FS01.corp.example", T, "alice", WS, port="50000"), "sec.evtx")
    assert c == (WS, ("name", "FS01.corp.example"), T, "CORP\\alice", 4624, 3, SMB, "sec.evtx", 50000, None)
    for port in ("-", "0", "", "x", None, "70000"):
        assert logons.claims_of(logon("FS01", T, "alice", WS, port=port))[0].client_port is None
    # Remote desktop, from an IPv4-mapped address; the event ID as the evtx library gives some.
    rdp = logon("DC01", T, "admin", "::ffff:10.0.0.9", 10)
    rdp["Event"]["System"]["EventID"] = {"#attributes": {"Qualifiers": 0}, "#text": 4624}
    assert logons.claims_of(rdp)[0][:7] == (FS, ("name", "DC01"), T, "CORP\\admin", 4624, 10, {3389})
    # Left out: an interactive logon, the host itself, no address, a machine account, an
    # anonymous logon, other events, and records without a time or host.
    for rec in (logon("FS01", T, "alice", WS, 2), logon("FS01", T, "alice", "127.0.0.1"),
                logon("FS01", T, "alice", "::1"), logon("FS01", T, "alice", "-"), logon("FS01", T, "WS-042$", WS),
                logon("FS01", T, "WS-042$@CORP.EXAMPLE", WS),
                logon("FS01", T, "ANONYMOUS LOGON", WS, domain="NT AUTHORITY"), logon("FS01", T, "-", WS),
                event(4625, "FS01", T, TargetUserName="alice", LogonType=3, IpAddress=WS),
                logon("", T, "alice", WS), {"Event": {"System": {"EventID": 4624}}}, {"Event": {"System": "x"}},
                {"Event": {"System": {"EventID": "x"}}}, {}):
        assert logons.claims_of(rec) == []
    bad_time = logon("FS01", T, "alice", WS)
    bad_time["Event"]["System"]["TimeCreated"]["#attributes"]["SystemTime"] = "yesterday"
    assert logons.claims_of(bad_time) == []


def test_explicit_credentials_and_kerberos():
    # 4648, on the host the credentials were used on: from there to the server named.
    explicit = event(4648, "FS01.corp.example", T, TargetUserName="admin", TargetDomainName="CORP",
                     TargetServerName="dc01", IpAddress="-")
    assert logons.claims_of(explicit)[0][:6] == (("name", "FS01.corp.example"), ("name", "dc01"), T, "CORP\\admin",
                                                 4648, None)
    # Its address is the client's that made it do so (a remote desktop session, say), unless its port is
    # a service's: then it is the server's.
    explicit["Event"]["EventData"].update(IpAddress=WS, IpPort="50000")
    assert [(c.src, c.dst, c.client_port) for c in logons.claims_of(explicit)] == [
        (("name", "FS01.corp.example"), ("name", "dc01"), None), (WS, ("name", "FS01.corp.example"), 50000)]
    explicit["Event"]["EventData"].update(IpAddress=DC, IpPort="445")
    assert [(c.src, c.dst, c.ports, c.client_port) for c in logons.claims_of(explicit)] == [
        (("name", "FS01.corp.example"), DC, {445}, None)]
    explicit["Event"]["EventData"].update(TargetServerName="localhost", IpAddress=WS, IpPort="0")
    assert [(c.src, c.dst, c.client_port) for c in logons.claims_of(explicit)] == [
        (WS, ("name", "FS01.corp.example"), None)]
    local = event(4648, "FS01", T, TargetUserName="admin", TargetServerName="localhost", IpAddress="127.0.0.1")
    assert logons.claims_of(local) == []
    nobody = event(4648, "FS01", T, TargetUserName="-", TargetDomainName="-", TargetServerName="dc01", IpAddress=DC)
    assert logons.claims_of(nobody) == []
    # 4768, a ticket-granting ticket from the domain controller to the client.
    tgt = event(4768, "DC01.corp.example", T, TargetUserName="alice", TargetDomainName="CORP.EXAMPLE",
                IpAddress="::ffff:10.0.0.5")
    assert logons.claims_of(tgt) == [(WS, ("name", "DC01.corp.example"), T, "CORP.EXAMPLE\\alice", 4768, None,
                                      {88}, "", None, None)]
    tgt["Event"]["EventData"].update(IpPort="50009", TargetSid="S-1-5-21-1-2-3-1104")
    assert logons.claims_of(tgt)[0][8:] == (50009, "S-1-5-21-1-2-3")
    # 4769, a service ticket: the client to the controller, and the client to the service's host.
    ticket = event(4769, "DC01", T, TargetUserName="alice@CORP.EXAMPLE", TargetDomainName="CORP.EXAMPLE",
                   ServiceName="FS01$", IpAddress=WS)
    assert [(c[1], c[3], c[6]) for c in logons.claims_of(ticket)] == [
        (("name", "DC01"), "alice@CORP.EXAMPLE", {88}), (("name", "FS01"), "alice@CORP.EXAMPLE", set())]
    ticket["Event"]["EventData"]["ServiceName"] = "cifs/fs01.corp.example"
    assert logons.claims_of(ticket)[1][1::5] == (("name", "fs01.corp.example"), {445, 139})
    ticket["Event"]["EventData"]["ServiceName"] = "krbtgt"
    assert len(logons.claims_of(ticket)) == 1
    ticket["Event"]["EventData"]["IpAddress"] = "::1"
    assert logons.claims_of(ticket) == []


def test_every_part_of_each_claim():
    ports, fs01, dc01 = logons.EXPLICIT_PORTS, ("name", "FS01"), ("name", "DC01")
    signed_on = logon("FS01", T, "alice", WS, port="50000")
    signed_on["Event"]["EventData"].update(TargetUserSid="S-1-5-21-1-2-3-1104", TargetSid="S-1-5-21-9-9-9-1")
    assert logons.claims_of(signed_on, "a") == [(WS, fs01, T, "CORP\\alice", 4624, 3, SMB, "a", 50000, "S-1-5-21-1-2-3")]
    who = {"TargetUserName": "admin", "TargetDomainName": "CORP"}
    assert logons.claims_of(event(4648, "FS01", T, **who, TargetServerName="DC01", IpAddress=WS, IpPort=50000), "a") == [
        (fs01, dc01, T, "CORP\\admin", 4648, None, ports, "a", None, None), (WS, fs01, T, "CORP\\admin", 4648, None, ports, "a", 50000, None)]
    assert logons.claims_of(event(4648, "FS01", T, **who, TargetServerName="-", IpAddress=DC, IpPort=445), "a") == [
        (fs01, DC, T, "CORP\\admin", 4648, None, {445}, "a", None, None)]
    assert logons.claims_of(event(4648, "FS01", T, **who, TargetServerName="-"), "a") == []
    for service, host, wants in (("HTTP/web01:8080", "web01", {80, 443}), ("cifs/fs01.corp.example/CORP", "CORP", {445, 139}),
                                 ("FS01$", "FS01", set()), ("other/x$", "x", set())):
        ticket = event(4769, "DC01", T, **who, ServiceName=service, IpAddress=WS, IpPort=50009, TargetUserSid="S-1-5-21-1-2-3-1104")
        assert logons.claims_of(ticket, "a") == [(WS, dc01, T, "CORP\\admin", 4769, None, {88}, "a", 50009, None),
                                                 (WS, ("name", host), T, "CORP\\admin", 4769, None, wants, "a", None, None)]
    assert len(logons.claims_of(event(4769, "DC01", T, **who, IpAddress=WS))) == 1          # names no service
    # A record without its wrapper, the time written without one, a user without a domain.
    bare = event(4624, "FS01", T, TargetUserName="alice", TargetDomainName="-", LogonType="3", IpAddress=WS)["Event"]
    bare["System"]["TimeCreated"] = {"SystemTime": iso(T)}
    assert logons.claims_of(bare)[0][:5] == (WS, fs01, T, "alice", 4624)


def test_events_that_lack_something_are_counted():
    left = {}
    timeless, homeless, empty = (logon("FS01", T, "alice", WS) for _ in range(3))
    del timeless["Event"]["System"]["TimeCreated"], homeless["Event"]["System"]["Computer"], empty["Event"]["EventData"]
    for rec in (timeless, homeless, empty, event(4625, "", T), logon("FS01", T, "alice", WS, 2)):         # the last two aren't asked for
        assert logons.claims_of(rec, "a", left) == logons.claims_of(rec) == []
    assert left == {logons.INCOMPLETE: 3}


# ---- names to addresses ----------------------------------------------------------------------

A, B = "00:11:22:33:44:55", "66:77:88:99:aa:bb"


def test_names_from_dhcp_dns_and_a_hosts_file(tmp_path):
    held = [(WS, A, "WS-042.corp.example", T, T + 3600, ["dhcpd.leases"]),
            (WS, B, "laptop-7", T + 3600, None, ["dhcpd.leases"]),
            ("10.0.0.6", A, "ws-042", T + 7200, None, ["dhcpd.leases"]),
            ("10.0.0.7", B, "LAPTOP-7", T + 7200, None, ["dhcpd.leases"])]       # two at once: unsure
    dns = {"fs01.corp.example.": {FS: [T, T + 60]},
           # Two addresses at once: the one answered throughout, not the one whose answer began or ended nearest.
           "both.corp.example": {"10.0.0.22": [T, T + 100], "10.0.0.23": [T + 50.5, T + 50.6]},
           "web.corp.example": {"10.0.0.20": [T, T + 10], "10.0.0.21": [T + 1000, T + 1010]}}
    hosts = tmp_path / "hosts"
    hosts.write_text("# the client's names\n10.0.0.2  dc01.corp.example dc01   # the controller\n"
                     "10.0.0.30 split\n10.0.0.31 split\nnot-an-address x\n\n")
    names = logons.Names(held, dns, logons.read_hosts(hosts))
    assert logons.read_hosts(hosts) == {"dc01.corp.example": [DC], "dc01": [DC], "split": ["10.0.0.30", "10.0.0.31"],
                                        }
    assert [names.resolve(n, t) for n, t in [
        ("ws-042", T + 60), ("WS-042.corp.example", T + 60), ("WS-042$", T + 60),   # its lease, by short name
        ("ws-042", T + 7300),                                                        # a later lease
        ("laptop-7", T + 4000), ("laptop-7", T + 7300),                              # held two at once
        ("FS01.corp.example", T + 9999), ("fs01", T),                                # DNS, at any time
        ("web.corp.example", T + 5), ("web", T + 1005), ("web", T + 600),           # the nearest answer
        ("both.corp.example", T + 50),
        ("DC01", T), ("dc01.corp.example.", T), ("split", T), ("nowhere", T)]] == [
        WS, WS, WS, "10.0.0.6", WS, None, FS, FS, "10.0.0.20", "10.0.0.21", "10.0.0.21", "10.0.0.22",
        DC, DC, None, None]


def test_the_hosts_file_comes_first():
    held = [(WS, A, "fs01", T, None, ["dhcpd.leases"]), ("10.0.0.40", A, "dc01.lab.example", T, None, ["dhcpd.leases"])]
    dns = {"fs01.corp.example": {"10.0.0.50": [T, T]}, "dc01.corp.example": {DC: [T, T]}}
    names = logons.Names(held, dns, {"fs01.corp.example": [FS], "dc01.lab.example": ["10.0.0.60"], "nas": ["10.0.0.70"], "san.lab.example.": ["10.0.0.73"],
                                     "two": ["10.0.0.71", "10.0.0.72"]})
    assert [names.resolve(n, T) for n in ("fs01", "FS01.corp.example.", "nas", "nas.corp.example")] == [
        FS, FS, "10.0.0.70", "10.0.0.70"]
    # Another domain's host with the same first label isn't the one meant.
    assert names.resolve("dc01.corp.example", T) != "10.0.0.60" and names.resolve("dc01.lab.example", T) == "10.0.0.60"
    assert names.resolve("two", T) is None and names.resolve("san.lab.example", T) == names.resolve("san", T) == "10.0.0.73"


def test_the_edges_of_what_names_a_host():
    held = [(WS, A, "ws", T, T + 10, ["x"]), (FS, B, "ws", T + 20, T + 30, ["x"]), (DC, B, None, T, None, ["x"])]
    names = logons.Names(held, {"Web.Corp.example.": {"10.0.0.20": [T, T + 10], "10.0.0.21": [T + 30, T + 40]}})
    assert [names.resolve("ws", T + t) for t in (-1, 0, 10, 11, 20, 30, 31)] == [None, WS, WS, None, FS, FS, None]
    for name in ("web", "WEB.corp.example", "web.corp.example."):
        assert [names.resolve(name, T + t)[-2:] for t in (-50, 0, 10, 19, 21, 30, 40, 90)] == ["20"] * 4 + ["21"] * 4
    # In the middle of two answers of one time each, the nearer; "corp" names nothing.
    names = logons.Names((), {"web": {"10.0.0.20": [T, T], "10.0.0.21": [T + 30, T + 30]}})
    assert [names.resolve("web", T + t)[-2:] for t in (14, 16)] == ["20", "21"] and names.resolve("corp", T) is None


def test_a_hosts_file_as_people_write_them(tmp_path):
    hosts = tmp_path / "hosts"
    hosts.write_bytes(b"\n10.0.0.2 dc01 # was 10.0.0.3 # until May\n\nfe80::zz bad\n10.0.0.4\n10.0.0.5 caf\xe9 Ws#x y\n::1 localhost\n")
    assert logons.read_hosts(hosts) == {"dc01": [DC], "caf\ufffd": [WS], "ws": [WS], "localhost": ["::1"]}


def test_an_event_labels_the_connection_from_the_port_it_tells():
    # (start, source port, destination port, protocol, end): the session of port 50001 has been open for hours.
    flows = [(T - 9000, 50001, 445, "tcp", T + 50), (T - 5000, 50002, 445, "tcp", T - 4000), (T, 50003, 445, "tcp", T + 9)]

    def between(src, dst, lo, hi):
        return [f[:4] for f in flows if lo <= f[0] <= hi]

    def from_port(src, dst, sport, lo, hi):
        return [f[:4] for f in flows if f[1] == sport and f[0] <= hi and f[4] >= lo]

    def label(port, t=T):
        claim = logons.Claim(WS, FS, t, "CORP\\alice", 4624, 3, SMB, "a", port)
        return [found[3] for found in logons.match([claim], logons.Names(), between, from_port, 120)]

    assert label(50001) == [50001] and label(None) == [50003]
    assert label(50002) == [] and label(50009) == []         # over by then, or not in the evidence: not another one
    assert label(50002, T - 3950) == [50002]


SID, OTHER = "S-1-5-21-1-2-3", "S-1-5-21-4-5-6"


def shown(*accounts):
    """one_name for accounts, or (account, domain SID) pairs, in the order they were seen."""
    pairs = [a if isinstance(a, tuple) else (a, None) for a in accounts]
    return logons.one_name([logons.Claim(WS, FS, T + n, name, 4624, 3, SMB, "a", None, sid)
                            for n, (name, sid) in enumerate(pairs)])


def test_one_user_has_one_name():
    spelled = ["alice@CORP.EXAMPLE", "corp.example\\Alice", "CORP\\alice", "corp\\ALICE"]
    assert set(shown(*spelled).values()) == {"CORP\\alice"}
    # Only the DNS name seen: the first spelling.
    assert set(shown(*spelled[:2]).values()) == {"alice@CORP.EXAMPLE"}
    assert shown("CORP\\a\\b", "corp\\A\\B") == {"CORP\\a\\b": "CORP\\a\\b", "corp\\A\\B": "CORP\\a\\b"}      # not a name Windows allows
    # A short name that isn't the DNS name's first label: the SID says whose it is.
    named = shown(("CONTOSO\\alice", SID), ("corp.contoso.example\\alice", SID), "bob@corp.contoso.example", "CONTOSO\\bob")
    assert named["corp.contoso.example\\alice"] == "CONTOSO\\alice" and named["bob@corp.contoso.example"] == "CONTOSO\\bob"
    # The SID may be known of one spelling only, and the short name of another user only.
    assert set(shown(("CORP\\alice", SID), "alice@corp.example").values()) == {"CORP\\alice"}
    assert shown("CORP\\bob", "alice@corp.example", "corp.example\\Alice") == {
        "CORP\\bob": "CORP\\bob", "alice@corp.example": "alice@corp.example", "corp.example\\Alice": "alice@corp.example"}


def test_users_who_only_look_alike_keep_their_names():
    for accounts in (["CORP\\alice", "LAB\\alice"], ["CORP\\alice", "CORP\\bob"], ["CORP\\alice", "alice"],
                     ["FS01\\administrator", "CORP\\administrator"],
                     # Machines installed from one image have one SID; two domains may share a first label.
                     [("FS01\\administrator", SID), ("FS02\\administrator", SID)],
                     [("CORP\\alice", SID), ("alice@corp.other.example", OTHER)]):
        named = shown(*accounts)
        assert len(set(named.values())) == 2 and all(name == spelled for spelled, name in named.items())


def test_each_claim_labels_the_flow_that_fits_it_best():
    flows = {(WS, FS): [(T + 5, 50001, 80, "tcp"), (T + 30, 50002, 445, "tcp"), (T + 200, 50003, 445, "tcp")],
             (FS, DC): [(T + 50, 50010, 3389, "tcp")]}

    def between(src, dst, lo, hi):
        return [f for f in flows.get((src, dst), []) if lo <= f[0] <= hi]

    names = logons.Names(hosts={"fs01": [FS], "dc01": [DC], "ws-042": [WS]})
    claims = [(WS, ("name", "FS01"), T, "CORP\\alice", 4624, 3, SMB, "a"),          # SMB, though further
              (WS, ("name", "FS01"), T + 0.01, "CORP\\alice", 4624, 3, SMB, "b"),   # logged twice: one label
              (WS, ("name", "FS01"), T, "CORP\\bob", 4769, None, set(), "c"),      # no port: the nearest
              (("name", "fs01"), ("name", "dc01"), T + 45, "CORP\\admin", 4648, None, {3389}, "d"),
              (WS, ("name", "FS01"), T - 500, "CORP\\carol", 4624, 3, SMB, "e"),   # no flow near it
              (WS, ("name", "nowhere"), T, "CORP\\dave", 4624, 3, SMB, "f"),       # a name not known
              (WS, ("name", "ws-042"), T, "CORP\\erin", 4624, 3, SMB, "g")]        # to itself
    claims = [logons.Claim(*c) for c in claims]
    assert logons.match(claims, names, between, None, 120) == [
        (WS, FS, T + 30, 50002, 445, "tcp", "CORP\\alice", 4624, 3, T, "FS01", "a"),
        (WS, FS, T + 5, 50001, 80, "tcp", "CORP\\bob", 4769, None, T, "FS01", "c"),
        (FS, DC, T + 50, 50010, 3389, "tcp", "CORP\\admin", 4648, None, T + 45, "fs01", "d")]
    # Closer in time, the only flow near alice's logon is not on a port it prefers: still hers.
    assert [m[2:7] for m in logons.match(claims, names, between, None, 10)][:2] == [
        (T + 5, 50001, 80, "tcp", "CORP\\alice"), (T + 5, 50001, 80, "tcp", "CORP\\bob")]


def test_the_nearest_flow_of_the_host_that_had_the_name_then():
    flows = {(WS, FS): [(T - 30, 1, 445, "tcp"), (T + 20, 2, 445, "tcp")], (WS, DC): [(T + 1000, 3, 445, "tcp")]}

    def between(src, dst, lo, hi):
        return [f for f in flows.get((src, dst), []) if lo <= f[0] <= hi]

    names = logons.Names([(FS, A, "srv", T - 60, T + 60, []), (DC, A, "srv", T + 900, None, [])])
    claims = [logons.Claim(WS, ("name", "srv"), T + t, "CORP\\alice", 4624, 3, SMB, "a") for t in (0, -10, 1000)]
    assert [(m[1], m[3], m[10]) for m in logons.match(claims, names, between, None, 120)] == [(FS, 1, "srv"), (FS, 2, "srv"), (DC, 3, "srv")]
    [label] = logons.match([logons.Claim(WS, FS, T, "a", 4624, 3, SMB, "x")], names, between, None, 120)
    assert label[10] == ""                                              # neither end was named


# ---- reading files ---------------------------------------------------------------------------

def jsonl(*records):
    return "".join(json.dumps(r) + "\n" for r in records)


def test_json_lines_and_evtx_files(tmp_path, monkeypatch):
    path = tmp_path / "security.jsonl"
    path.write_text(jsonl(logon("FS01", T, "alice", WS), event(4672, "FS01", T)) + "{broken\nnot json\n")
    assert logons.kind(path.read_bytes()[:4096]) == "jsonl"
    left = {}
    assert [c[3] for c in logons.read_file(path, left)] == ["CORP\\alice"] and left == {logons.UNREADABLE: 2}
    # .evtx through the evtx library, here a stand-in that gives records as the library does.
    evtx = tmp_path / "Security.evtx"
    evtx.write_bytes(logons.MAGIC + bytes(4088))

    class Parser:
        def __init__(self, path):
            assert path == str(evtx)

        def records_json(self):
            yield {"event_record_id": 1, "timestamp": iso(T), "data": json.dumps(logon("FS01", T, "bob", WS))}
            yield {"event_record_id": 2, "data": "{not json"}
            yield {"event_record_id": 3}

    monkeypatch.setitem(sys.modules, "evtx", types.SimpleNamespace(PyEvtxParser=Parser))
    left = {}
    assert [c[3] for c in logons.read_file(evtx, left)] == ["CORP\\bob"] and left == {logons.UNREADABLE: 2}

    class Broken(Parser):
        def __init__(self, path):
            raise RuntimeError("bad header")

    monkeypatch.setitem(sys.modules, "evtx", types.SimpleNamespace(PyEvtxParser=Broken))
    with pytest.raises(Unreadable, match="not a readable .evtx file"):
        logons.read_file(evtx, {})

    class Empty(Parser):
        def records_json(self):
            return iter(())

    monkeypatch.setitem(sys.modules, "evtx", types.SimpleNamespace(PyEvtxParser=Empty))
    with pytest.raises(Unreadable, match="no event in it can be read"):
        logons.read_file(evtx, {})
    evtx.write_bytes(logons.MAGIC + bytes(16) + b"\1" + bytes(4071))       # its next event is its first: a cleared log
    assert logons.read_file(evtx, {}) == []
    other = tmp_path / "notes.txt"
    other.write_text('{"Event": 1}\n')
    with pytest.raises(Unreadable, match="not a Windows event log"):
        logons.read_file(other, {})


def test_blank_lines_and_incomplete_events_in_json_lines(tmp_path):
    path, left = tmp_path / "security.jsonl", {}
    path.write_text(jsonl(logon("FS01", T, "alice", WS)) + "\n  \n[1]\n" + jsonl(logon("", T, "alice", WS), logon("FS01", T, "bob", WS)))
    assert [(c.account, c.source) for c in logons.read_file(path, left)] == [("CORP\\alice", path), ("CORP\\bob", path)]
    assert left == {logons.INCOMPLETE: 1, logons.UNREADABLE: 1}
    whole, left = gzip.compress(path.read_bytes(), mtime=0), {}
    (tmp_path / "cut.jsonl.gz").write_bytes(whole[:-6])
    assert len(logons.read_file(tmp_path / "cut.jsonl.gz", left)) == 2 and "its compressed data is cut off" in left


def test_evtx_files_cut_off_or_compressed(tmp_path, monkeypatch):
    """An .evtx file's header says how many parts of 64 KiB follow its first 4 KiB; the library doesn't say when some are missing."""
    path = tmp_path / "Security.evtx"

    class Parser:
        def __init__(self, path):
            pass

        def records_json(self):
            return iter([{"data": json.dumps(logon("FS01", T, "bob", WS))}])

    monkeypatch.setitem(sys.modules, "evtx", types.SimpleNamespace(PyEvtxParser=Parser))
    head = logons.MAGIC + bytes(34) + (2).to_bytes(2, "little")
    whole = 4096 + 2 * 65536
    for data, cut in ((head + bytes(whole - 44), False), (head + bytes(whole - 45), True), (head, True), (head[:43], False)):
        path.write_bytes(data)
        left = {}
        assert len(logons.read_file(path, left)) == 1 and left == ({"the file is cut off": None} if cut else {})
    path.write_bytes(gzip.compress(head + bytes(whole - 44)))
    with pytest.raises(Unreadable, match="^a compressed .evtx file: unpack it first$"):
        logons.read_file(path, {})


def test_the_real_evtx_library_reads_what_it_can():
    pytest.importorskip("evtx")
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".evtx") as fh:
        fh.write(logons.MAGIC + bytes(8192))                 # a header and nothing readable
        fh.flush()
        with pytest.raises(Unreadable, match="no event in it can be read"):
            logons.read_file(fh.name, {})


# ---- a case ----------------------------------------------------------------------------------

def handshake(t, src, dst, sport, dport):
    return [(t, tcp(src, dst, sport, dport, SYN)), (t + 0.001, tcp(dst, src, dport, sport, SYN | ACK))]


def case_dir(tmp_path):
    """WS-042 to FS01 over SMB as alice, then FS01 to DC01 over remote desktop as admin."""
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", handshake(T + 60, WS, FS, 50000, 445) + handshake(T + 600, FS, DC, 50100, 3389)
               + handshake(T + 3000, FS, DC, 50101, 3389))
    (d / "Security-FS01.jsonl").write_text(jsonl(logon("FS01.corp.example", T + 61, "alice", WS)))
    (d / "Security-DC01.jsonl").write_text(jsonl(
        logon("DC01.corp.example", T + 605, "admin", FS, 10),
        event(4648, "FS01.corp.example", T + 598, TargetUserName="admin", TargetDomainName="CORP",
              TargetServerName="dc01", IpAddress="-")))
    hosts = tmp_path / "hosts"
    hosts.write_text(f"{FS} fs01.corp.example\n{DC} dc01.corp.example\n")
    return d, hosts


def test_a_case_labels_each_hop_with_its_account(tmp_path):
    d, hosts = case_dir(tmp_path)
    found = sources.find([str(d)])
    assert [p.rsplit("/", 1)[1] for p in found["events"]] == ["Security-DC01.jsonl", "Security-FS01.jsonl"]
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"), hosts_file=str(hosts))
    backend = CaseBackend(cfg)
    assert backend.summary()["logons"] == 3
    [path] = backend.paths_between(WS, DC, None, None, timedelta(hours=1), 6, [])["paths"]
    assert [(h["source"], h["dport"], h["accounts"]) for h in path["hops"]] == [
        (WS, 445, ["CORP\\alice"]), (FS, 3389, ["CORP\\admin"])]
    page = backend.flows(FS, DC, datetime.fromtimestamp(T, timezone.utc),
                         datetime.fromtimestamp(T + 3600, timezone.utc), 0, 10)
    assert [f["accounts"] for f in page["flows"]] == [[
        {"account": "CORP\\admin", "event": 4648, "logon_type": None, "time": "2024-05-01T12:09:58.000Z",
         "host": "FS01.corp.example"},
        {"account": "CORP\\admin", "event": 4624, "logon_type": 10, "time": "2024-05-01T12:10:05.000Z",
         "host": "DC01.corp.example"}], []]                # the second session: no event near it
    # Reopened while the evidence is unchanged: the same; a changed hosts file rebuilds the case.
    assert CaseBackend(cfg).summary()["logons"] == 3
    tight = Config(**{**cfg.__dict__, "logon_tolerance": "3s"})        # a changed tolerance rebuilds it
    assert CaseBackend(tight).summary()["logons"] == 2
    assert CaseBackend(cfg).summary()["logons"] == 3
    hosts.write_text(f"{FS} fs01.corp.example\n")
    assert CaseBackend(cfg).summary()["logons"] == 1         # DC01's name is no longer known
    hosts.unlink()
    with pytest.raises(SourceError, match="TB_HOSTS_FILE: can't read"):
        CaseBackend(cfg)


def test_each_connection_of_a_threat_line_has_its_accounts(tmp_path):
    from threatbridge import filters
    from threatbridge.backends import Scope
    d, hosts = case_dir(tmp_path)
    backend = CaseBackend(Config(backend="case", case_paths=[str(d)], hosts_file=str(hosts)))
    when = datetime.fromtimestamp(T + 60, timezone.utc)

    def line(scope=None):
        r = backend.threat_line(WS, FS, when, when, timedelta(hours=1), 6, [], 300, scope=scope)
        return {(e["source"], e["target"]): (e["role"], e["count"], e["accounts"]) for e in r["edges"]}

    assert line() == {(WS, FS): ("selected", 1, ["CORP\\alice"]), (FS, DC): ("down", 2, ["CORP\\admin"])}
    # Only the flows that pass the filters count: without the labelled session, no account.
    assert line(Scope(filters.parse("NOT sport 50100")))[(FS, DC)] == ("down", 1, [])
    # A case without Windows events: no accounts field.
    plain = CaseBackend(Config(backend="case"), flows=[Flow(WS, FS, 50000, 445, "tcp", T + 60, T + 61, 2, 120, "x", "smb")])
    [edge] = plain.threat_line(WS, FS, when, when, timedelta(hours=1), 6, [], 300)["edges"]
    assert "accounts" not in edge


def test_a_tighter_tolerance_labels_fewer_flows(tmp_path):
    d, hosts = case_dir(tmp_path)
    cfg = Config(backend="case", case_paths=[str(d)], hosts_file=str(hosts), logon_tolerance="3s")
    assert CaseBackend(cfg).summary()["logons"] == 2          # the remote desktop logon came 5 s after


# ---- the accounts API ------------------------------------------------------------------------

def accounts_client(tmp_path):
    from threatbridge.app import create_app
    flows = [Flow(WS, FS, 50000, 445, "tcp", T + 60, T + 61, 2, 120, "x.pcap", "smb"),
             Flow(WS, FS, 50001, 445, "tcp", T + 900, T + 901, 2, 120, "x.pcap", "smb"),
             Flow(WS, FS, 50002, 445, "tcp", T + 7200, T + 7201, 2, 120, "x.pcap", "smb")]
    events = [logon("FS01", T + 61, "alice", WS), logon("FS01", T + 902, "alice", WS),
              event(4769, "DC01", T + 899, TargetUserName="alice@CORP.EXAMPLE", ServiceName="cifs/fs01", IpAddress=WS),
              logon("FS01", T + 7200, "bob", WS)]
    cfg = Config(backend="case", live_dns=False, compromised_file=str(tmp_path / "c.json"),
                 exclude_file=str(tmp_path / "ex.json"))
    backend = CaseBackend(cfg, flows=flows, dns={"fs01.corp.example": {FS: [T, T + 9000]}}, events=events)
    return create_app(cfg, backend).test_client()


def test_the_accounts_that_made_a_connections_flows(tmp_path):
    c = accounts_client(tmp_path)
    assert c.get("/api/config").get_json()["case"]["logons"] == 4
    q = f"/api/accounts?src={WS}&dst={FS}&from=2024-05-01T12:00:00Z&to=2024-05-01T14:00:00Z"
    assert c.get(q).get_json() == {
        "src": WS, "dst": FS, "start": "2024-05-01T12:00:00.000Z", "end": "2024-05-01T14:00:00.000Z", "accounts": [
            {"account": "CORP\\alice", "flows": 2, "first_seen": "2024-05-01T12:01:00.000Z",
             "last_seen": "2024-05-01T12:15:00.000Z", "events": [4624, 4769]},
            {"account": "CORP\\bob", "flows": 1, "first_seen": "2024-05-01T14:00:00.000Z",
             "last_seen": "2024-05-01T14:00:00.000Z", "events": [4624]}]}
    # The 4624 at 12:15:02 and the 4769 at 12:14:59 both name the flow at 12:15.
    r = c.get(f"/api/flows?src={WS}&dst={FS}&from=2024-05-01T12:10:00Z&to=2024-05-01T12:20:00Z").get_json()
    assert [(a["account"], a["event"]) for a in r["flows"][0]["accounts"]] == [
        ("CORP\\alice", 4769), ("CORP\\alice", 4624)]
    # A time range narrows the answer; POST takes the same.
    r = c.post("/api/accounts", json={"src": WS, "dst": FS, "from": "2024-05-01T12:00:00Z",
                                      "to": "2024-05-01T14:00:00Z", "range_to": "2024-05-01T12:10:00Z"},
               headers={"X-ThreatBridge": "1"}).get_json()
    assert [a["account"] for a in r["accounts"]] == ["CORP\\alice"]
    assert c.get(f"/api/accounts?src={FS}&dst={WS}&from=2024-05-01T12:00:00Z&to=2024-05-01T14:00:00Z"
                 ).get_json()["accounts"] == []
    assert c.get(f"/api/accounts?src=x&dst={FS}&from=2024-05-01T12:00:00Z&to=2024-05-01T14:00:00Z"
                 ).status_code == 400


def test_a_logon_over_a_session_open_for_hours(tmp_path):
    flows = [Flow(WS, FS, 50000, 445, "tcp", T, T + 9000, 2, 120, "x.pcap", "smb"),
             Flow(WS, FS, 50001, 445, "tcp", T + 8000, T + 8001, 2, 120, "x.pcap", "smb")]
    backend = CaseBackend(Config(backend="case"), flows=flows, dns={"fs01": {FS: [T, T]}},
                          events=[logon("FS01", T + 8000, "alice", WS, port="50000")])
    page = backend.flows(WS, FS, datetime.fromtimestamp(T, timezone.utc), datetime.fromtimestamp(T + 9000, timezone.utc), 0, 10)
    assert [(f["sport"], [a["account"] for a in f["accounts"]]) for f in page["flows"]] == [
        (50000, ["CORP\\alice"]), (50001, [])]


def test_a_client_with_an_account_is_not_ordinary(tmp_path):
    """D53: one whose flows carry an account, in the time searched and passing the filters, stands on its own."""
    flows = [Flow(f"10.0.1.{i}", FS, 50000 + i, 445, "tcp", T + i, T + i + 5, 2, 100, "x.pcap", "smb") for i in range(1, 25)]
    flows += [Flow("10.0.1.3", FS, 60000, 445, "tcp", T + 9000, T + 9005, 2, 100, "x.pcap", "smb"),
              Flow("10.0.1.4", FS, 60001, 445, "tcp", T + 30, T + 35, 2, 900, "x.pcap", "smb"),
              Flow("10.0.1.5", DC, 60002, 445, "tcp", T + 30, T + 35, 2, 100, "x.pcap", "smb")]
    d = tmp_path / "case"
    d.mkdir()
    write_flows = [json.dumps({"ts": f.start, "uid": f"C{i}", "id.orig_h": f.src, "id.orig_p": f.sport, "id.resp_h": f.dst,
                               "id.resp_p": f.dport, "proto": "tcp", "service": "smb", "duration": 5, "orig_bytes": f.bytes, "resp_bytes": 0,
                               "orig_pkts": 1, "resp_pkts": 1, "orig_ip_bytes": f.bytes, "resp_ip_bytes": 0, "conn_state": "SF"})
                   for i, f in enumerate(flows)]
    (d / "conn.log").write_text("\n".join(write_flows))
    (d / "sec.jsonl").write_text("\n".join(json.dumps(e) for e in (
        logon("FS01", T + 3, "alice", "10.0.1.2", port="50002"), logon("FS01", T + 9001, "bob", "10.0.1.3", port="60000"),
        logon("FS01", T + 31, "carol", "10.0.1.4", port="60001"), logon("DC01", T + 31, "dave", "10.0.1.5", port="60002"))))
    (tmp_path / "hosts").write_text(f"{FS} fs01\n{DC} dc01\n")
    be = CaseBackend(Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"), hosts_file=str(tmp_path / "hosts")))
    assert be.summary()["logons"] == 4

    def apart(until, **k):
        r = be.neighbors(FS, "in", datetime.fromtimestamp(T, timezone.utc), datetime.fromtimestamp(T + until, timezone.utc), 50, "top", [], **k)
        assert len(r["peers"]) == 24
        return {p["peer"] for p in r["peers"] if not p["ordinary"]}
    assert apart(3600) == {"10.0.1.2", "10.0.1.4"} and apart(10000) == {"10.0.1.2", "10.0.1.3", "10.0.1.4"}
    assert apart(3600, scope=Scope(filters.parse("bytes < 500"))) == {"10.0.1.2"}


def test_accounts_need_the_case_backend(tmp_path):
    from threatbridge.app import create_app
    from threatbridge.backends import DemoBackend
    cfg = Config(backend="demo", live_dns=False, compromised_file=str(tmp_path / "c.json"))
    demo = create_app(cfg, DemoBackend(cfg)).test_client()
    assert demo.get(f"/api/accounts?src={WS}&dst={FS}&from=2024-05-01T12:00:00Z&to=2024-05-01T14:00:00Z"
                    ).status_code == 501
