"""Which machine held which address when (item 5, D27): Windows DHCP server audit logs, ISC
dhcpd leases, Zeek's dhcp.log, and DHCP messages in captures, from samples written by hand."""
import gzip
import json
import logging
from datetime import datetime, timezone

import pytest

from evidence import ACK, SYN, dhcp_message, soon, tcp, udp, write_pcap
from threatbridge import sources
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.model import SourceError
from threatbridge.sources import dhcp

T = 1_714_564_800.0                       # 2024-05-01T12:00:00Z
A, B = "00:11:22:33:44:55", "66:77:88:99:aa:bb"
UTC = dhcp.timezone_named("UTC")


def at(text):
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()


WINDOWS = """\t\tMicrosoft DHCP Service Activity Log


Event ID  Meaning
00\tThe log was started.
10\tA new IP address was leased to a client.

ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult,Probationtime, CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError.
24,05/01/24,00:00:15,Database Cleanup Begin,,,,,0,6,,,,,,,,,0
10,05/01/24,07:00:00,Assign,10.0.0.5,WS-042.corp.example,001122334455,,3141592653,0,,,,0x4D53465420352E30,MSFT 5.0,,,,0
11,05/01/24,09:30:00,Renew,10.0.0.5,WS-042.corp.example,001122334455,,3141592654,0,,,,,,,,,0
12,05/01/24,10:00:00,Release,10.0.0.5,WS-042.corp.example,001122334455,,3141592655,0,,,,,,,,,0
10,05/01/24,10:05:00,Assign,10.0.0.5,LAPTOP-7.corp.example,66778899AABB,,3141592656,0,,,,,,,,,0
30,05/01/24,10:05:01,DNS Update Request,10.0.0.5,LAPTOP-7.corp.example,,,0,6,,,,,,,,,0
"""

ISC = """# The format of this file is documented in the dhcpd.leases(5) manual page.
# This lease file was written by isc-dhcp-4.4.1

lease 10.0.0.7 {
  starts 3 2024/05/01 08:00:00;
  ends 3 2024/05/01 20:00:00;
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "ws-042";
}
lease 10.0.0.7 {
  starts epoch 1714575600; # Wed May 01 15:00:00 2024
  ends never;
  hardware ethernet 66:77:88:99:aa:bb;
}
lease 10.0.0.8 {
  starts 3 2024/05/01 08:00:00;
  ends 3 2024/05/01 09:00:00;
}
"""

ZEEK_TSV = """#separator \\x09
#set_separator\t,
#path\tdhcp
#fields\tts\tuids\tclient_addr\tserver_addr\tmac\thost_name\tclient_fqdn\tdomain\trequested_addr\tassigned_addr\tlease_time\tclient_message\tserver_message\tmsg_types\tduration
#types\ttime\tset[string]\taddr\taddr\tstring\tstring\tstring\tstring\taddr\taddr\tinterval\tstring\tstring\tvector[string]\tinterval
1714564800.000000\tCx\t-\t10.0.0.1\t00:11:22:33:44:55\tws-042\t-\tcorp.example\t10.0.0.9\t10.0.0.9\t3600.000000\t-\t-\tREQUEST,ACK\t0.01
1714570000.000000\tCy\t10.0.0.9\t10.0.0.1\t00:11:22:33:44:55\t-\t-\t-\t-\t-\t-\t-\t-\tRELEASE\t0
"""


def test_windows_audit_log_in_its_servers_time_zone():
    obs = dhcp.read_windows(WINDOWS, dhcp.timezone_named("America/Chicago"))      # CDT: UTC-5
    assert [(o[0], o[1], o[2], o[3], o[5]) for o in obs] == [
        ("10.0.0.5", A, "WS-042.corp.example", at("2024-05-01T12:00:00"), "assign"),
        ("10.0.0.5", A, "WS-042.corp.example", at("2024-05-01T14:30:00"), "assign"),
        ("10.0.0.5", A, "WS-042.corp.example", at("2024-05-01T15:00:00"), "release"),
        ("10.0.0.5", B, "LAPTOP-7.corp.example", at("2024-05-01T15:05:00"), "assign")]
    held = dhcp.holdings([o + ("win.log",) for o in obs])
    assert [(h[1], h[2], h[3], h[4]) for h in held] == [
        (A, "WS-042.corp.example", at("2024-05-01T12:00:00"), at("2024-05-01T15:00:00")),      # released
        (B, "LAPTOP-7.corp.example", at("2024-05-01T15:05:00"), None)]                          # still open
    with pytest.raises(SourceError, match="TB_DHCP_TIMEZONE: unknown time zone 'Mars/Olympus'"):
        dhcp.timezone_named("Mars/Olympus")


HEADER = "\t\tMicrosoft DHCP Service Activity Log\n\nID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, " \
    "TransactionID, QResult,Probationtime, CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex)," \
    "UserClass(ASCII),RelayAgentInformation,DnsRegError.\r\n"


def windows(*rows, tz=UTC):
    """What read_windows gives for (event, date, time, host name, MAC address) rows about 10.0.0.5."""
    left = {}
    text = HEADER + "".join(f"{e},{date},{clock},Assign,10.0.0.5,{name},{mac},,77,0,,,,,,,,,0\r\n"
                            for e, date, clock, name, mac in rows)
    return dhcp.read_windows(text, tz, left), left


def test_a_name_the_client_chose_cannot_hide_its_lease():
    # Line breaks that aren't the log's own, quotes, a comma: the lease is still the machine's.
    for name in ("a\x85b", "a\x0bb", "a\x1cb", "a\u2028b", '"a', 'a"b"', "a,b", '"a,b', ",", "a,,b,"):
        obs, left = windows((10, "05/01/24", "12:00:00", name, "001122334455"), (10, "05/01/24", "13:00:00", "x", "66778899AABB"))
        assert obs == [("10.0.0.5", A, name.strip() if name != "," else ",", T, None, "assign"),
                       ("10.0.0.5", B, "x", T + 3600, None, "assign")] and left == {}, name
    # A name that looks like the columns after it: nobody can tell, so nobody is named, the machine
    # before it doesn't keep the address, and it is counted.
    obs, left = windows((10, "05/01/24", "12:00:00", "x", "66778899AABB"),
                        (10, "05/01/24", "13:00:00", "x,66778899AABB,,1,0", "001122334455"))
    assert left == {dhcp.AMBIGUOUS: 1}
    [held] = dhcp.holdings(obs)
    assert held[1:5] == (B, "x", T, T + 3600)


def test_a_name_that_is_a_mac_address():
    """As printers and phones are often named; and a user may be, where machines log on by theirs."""
    text = HEADER + "10,05/01/24,12:00:00,Assign,10.0.0.5,66778899AABB,001122334455,001122334455,77,0,,,,,,,,,0\r\n"
    left = {}
    assert dhcp.read_windows(text, UTC, left) == [("10.0.0.5", A, "66778899AABB", T, None, "assign")] and left == {}


def test_older_windows_logs_have_fewer_columns():
    text = "Microsoft DHCP Service Activity Log\nID Date,Time\nID,Date,Time,Description,IP Address,Host Name,MAC Address\n" \
        "10,05/01/24,12:00:00,Assign,10.0.0.5,ws,001122334455,\n10,05/01/24,12:00:01,Assign,10.0.0.6\n"
    left = {}
    assert dhcp.read_windows(text, UTC, left) == [("10.0.0.5", A, "ws", T, None, "assign")]
    assert left == {dhcp.UNREADABLE: 1}
    assert dhcp.read_windows("Microsoft DHCP Service Activity Log\n10,05/01/24,12:00:00,Assign,10.0.0.5,ws,001122334455,\n", UTC) == []


def test_an_expiry_that_names_no_machine_ends_the_lease():
    obs, _ = windows((10, "05/01/24", "12:00:00", "ws", "001122334455"), (17, "05/01/24", "20:00:00", "", ""),
                     (10, "05/01/24", "20:00:00", "other", "66778899AABB"), (18, "05/01/24", "23:00:00", "", ""))
    assert [h[1:5] for h in dhcp.holdings(obs)] == [(A, "ws", T, T + 8 * 3600), (B, "other", T + 8 * 3600, T + 11 * 3600)]
    # Written the other way round in the same second, it isn't of the lease just given.
    assert [h[1:5] for h in dhcp.holdings([obs[0], obs[2], obs[1]])] == [
        (A, "ws", T, T + 8 * 3600), (B, "other", T + 8 * 3600, None)]


def test_a_release_and_a_new_lease_in_one_second_come_in_their_order():
    given, over = ("10.0.0.5", A, "ws", T, None, "assign", "x"), ("10.0.0.5", A, "ws", T + 60, None, "release", "x")
    again = ("10.0.0.5", A, "ws", T + 60, None, "assign", "x")
    assert [h[3:5] for h in dhcp.holdings([given, over, again])] == [(T, T + 60), (T + 60, None)]
    assert [h[3:5] for h in dhcp.holdings([given, again, over])] == [(T, T + 60)]


def test_the_hour_that_comes_twice():
    chicago = dhcp.timezone_named("America/Chicago")            # 2024-11-03: 01:59:59 CDT, then 01:00:00 CST
    obs, _ = windows((10, "11/03/24", "01:10:00", "ws", "001122334455"), (24, "11/03/24", "01:50:00", "", ""),
                     (11, "11/03/24", "01:05:00", "ws", "001122334455"), (11, "11/03/24", "01:55:00", "ws", "001122334455"),
                     (12, "11/03/24", "02:05:00", "ws", "001122334455"), tz=chicago)
    assert [o[3] for o in obs] == [at(f"2024-11-03T{t}:00") for t in ("06:10", "07:05", "07:55", "08:05")]
    # On other days a line out of order keeps its time.
    obs, _ = windows((10, "05/01/24", "01:10:00", "ws", "001122334455"), (11, "05/01/24", "01:05:00", "ws", "001122334455"),
                     tz=chicago)
    assert [o[3] for o in obs] == [at("2024-05-01T06:10:00"), at("2024-05-01T06:05:00")]


def test_a_minute_out_of_order_is_not_an_hour_gone_by():
    """Lines of one minute may come in any order. Which of the two hours it is, is only asked when the line before is later."""
    chicago = dhcp.timezone_named("America/Chicago")

    def read(*clocks):
        obs, _ = windows(*((10, "11/03/2024", clock, "ws", "001122334455") for clock in clocks), tz=chicago)       # a year in full
        return [datetime.fromtimestamp(o[3], timezone.utc).strftime("%H:%M:%S") for o in obs]
    assert read("01:30:00", "01:29:00") == ["06:30:00", "06:29:00"]
    assert read("01:30:00", "01:28:59") == ["06:30:00", "07:28:59"]
    assert read("01:30:00", "01:10:00", "01:09:00", "01:07:59") == ["06:30:00", "07:10:00", "07:09:00", "06:07:59"]
    assert read("01:30:00", "01:10:00", "01:05:00") == ["06:30:00", "07:10:00", "06:05:00"]      # neither fits: the first


def test_what_a_windows_log_line_lacks():
    obs, left = windows((10, "05/01/24", "12:00:00", "ws", ""), (10, "05/01/24", "12:00:01", " ws ", " 001122334455 "),
                        (10, "05/01/99", "12:00:00", "ws", "001122334455"), (10, "05/01/1999", "12:00:00", "ws", "001122334455"),
                        (10, "05/01/24", "noon", "ws", "001122334455"), (16, "05/01/24", "12:00:02", "x", "0011"))
    assert obs == [("10.0.0.5", A, "ws", T + 1, None, "assign"), ("10.0.0.5", A, "ws", at("2099-05-01T12:00:00"), None, "assign"),
                   ("10.0.0.5", A, "ws", at("1999-05-01T12:00:00"), None, "assign"), ("10.0.0.5", None, "x", T + 2, None, "release")]
    assert left == {"lease(s) without a MAC address": 1, dhcp.UNREADABLE: 1}


def isc(*blocks):
    """The holdings of a leases file for 10.0.0.7: (start, end, state, MAC address) in the order written."""
    left = {}
    text = "".join(f"lease 10.0.0.7 {{\n  starts 3 2024/05/01 {start};\n  ends 3 2024/05/01 {end};\n  binding state {state};\n"
                   "  next binding state free;\n" + (f"  hardware ethernet {mac};\n" if mac else "") + "}\n"
                   for start, end, state, mac in blocks)
    held = dhcp.holdings([o + ("dhcpd.leases",) for o in dhcp.read_isc(text, left)])
    assert left == {}
    return [(h[1], *(datetime.fromtimestamp(t, timezone.utc).strftime("%H:%M") for t in h[3:5])) for h in held]


def test_isc_releases_end_the_lease():
    given, renewed = ("08:00:00", "12:00:00", "active", A), ("10:00:00", "14:00:00", "active", A)
    assert isc(given, ("08:00:00", "09:00:00", "free", A)) == [(A, "08:00", "09:00")]             # released
    assert isc(given, renewed, ("10:00:00", "11:00:00", "free", A)) == [(A, "08:00", "11:00")]
    assert isc(given, ("08:00:00", "12:00:00", "free", A)) == [(A, "08:00", "12:00")]             # ran out
    assert isc(given, ("08:00:00", "09:00:00", "free", None), ("09:00:00", "13:00:00", "active", B)) == [
        (A, "08:00", "09:00"), (B, "09:00", "13:00")]
    assert isc(given, ("08:00:00", "09:00:00", "released", A), ("09:30:00", "13:30:00", "active", A)) == [
        (A, "08:00", "09:00"), (A, "09:30", "13:30")]
    # Taken out of use, as when another machine is found to use it: over from then, whatever its end says.
    assert isc(given, ("10:00:00", "23:00:00", "abandoned", None)) == [(A, "08:00", "10:00")]


def test_isc_names_are_read_as_written():
    text = 'lease 10.0.0.7 {\n  starts 3 2024/05/01 08:00:00;\n  ends never;\n  client-hostname "a;b\\"}\\\\\\303\\251";\n' \
        '  hardware ethernet 00:11:22:33:44:55;\n}\n'
    assert [(o[1], o[2]) for o in dhcp.read_isc(text)] == [(A, 'a;b"}\\\u00e9')]


def test_what_an_isc_lease_lacks():
    def read(*statements):
        left = {}
        text = "lease 10.0.0.7 {\n" + "".join(f"  {s};\n" for s in statements) + "}\n"
        after = "lease 10.0.0.8 {\n  starts epoch 1714564800;\n  hardware ethernet %s;\n}\n" % B
        *found, last = dhcp.read_isc(text + after, left)
        assert last == ("10.0.0.8", B, None, T, None, "assign")             # whatever the one before it is like
        return found, left
    who, start = f"hardware ethernet {A}", "starts 3 2024/05/01 12:00:00"
    assert read(who, start) == ([("10.0.0.7", A, None, T, None, "assign")], {})                 # no end: it doesn't end
    assert read(who, start, "ends epoch 1714564860") == ([("10.0.0.7", A, None, T, T + 60, "assign")], {})
    assert read(who, start, "ends soon") == read(who) == read(who, "starts 3 2024/13/01 12:00:00") == ([], {dhcp.INCOMPLETE: 1})
    assert read(start) == ([], {})                                          # nobody's
    # Over: what it says of the end counts, even without a start; without an end, it says nothing of one.
    assert read(who, "ends 3 2024/05/01 12:01:00", "binding state free") == ([("10.0.0.7", A, None, T + 60, None, "release")], {})
    assert read(who, start, "binding state free") == ([("10.0.0.7", A, None, T, None, "assign")], {})
    # A name of bytes that aren't UTF-8, and one of characters a file read as bytes can't hold.
    assert [read(who, start, f'client-hostname "{n}"')[0][0][2] for n in ("a\\377", "a\u2028")] == ["a\ufffd", "a?"]


def test_what_an_ipv6_lease_lacks():
    """Each lacks one thing, is counted, and costs only itself: a good one follows it, in its client's block and after."""
    client = r"\001\000\000\000\000\003\000\001\000\021\"3DU"                       # its MAC address: A
    address = "  iaaddr %s {\n    binding state %s;\n    ends %s;\n  }\n"
    good = address % ("2001:db8::9", "active", "never")
    given = ("2001:db8::9", A, None, T, None, "assign")

    def read(lease, start="cltt 3 2024/05/01 12:00:00;", name=client):
        left, block = {}, 'ia-na "%s" {\n  %s\n%s}\n'
        found = dhcp.read_isc(block % (name, start, lease + good) + block % (client, "cltt epoch 1714564800;", good), left)
        assert found[-1] == given
        return found[:-1], left
    end = "3 2024/05/01 12:01:00"
    assert read(address % ("2001:db8::1", "active", end)) == ([("2001:db8::1", A, None, T, T + 60, "assign"), given], {})
    assert read(address % ("2001:db8::1", "released", end)) == ([("2001:db8::1", A, None, T + 60, None, "release"), given], {})
    assert read(address % ("2001:db8::1", "released", "never")) == ([given], {})                     # says of no time
    assert read("  iaaddr 2001:db8::1 {\n  }\n") == ([("2001:db8::1", A, None, T, None, "assign"), given], {})
    for lease in (address % ("nowhere", "active", end), address % ("2001:db8::1", "active", "soon")):
        assert read(lease) == ([given], {dhcp.INCOMPLETE: 1})
    # Without a start only an end that has come says something.
    assert read(address % ("2001:db8::1", "expired", end), start="") == (
        [("2001:db8::1", A, None, T + 60, None, "release")], {dhcp.INCOMPLETE: 1})
    assert read("", name="not a MAC address") == ([], {dhcp.UNKNOWN_CLIENT: 1})


def test_isc_leases():
    held = dhcp.holdings([o + ("dhcpd.leases",) for o in dhcp.read_isc(ISC)])
    assert [(h[0], h[1], h[2], h[3], h[4]) for h in held] == [
        ("10.0.0.7", A, "ws-042", at("2024-05-01T08:00:00"), at("2024-05-01T15:00:00")),   # handed over
        ("10.0.0.7", B, None, at("2024-05-01T15:00:00"), None)]          # ends never; 10.0.0.8 has no MAC


def test_a_lease_cut_short_costs_only_itself():
    """As when the server stopped while it wrote one, and went on after it: it isn't closed. It used to take in the
    next one, and to be read as that one's with its own address."""
    whole = "lease 10.0.0.%d {\n  starts 3 2024/05/01 08:00:00;\n  ends never;\n  hardware ethernet %s;\n}\n"
    six = 'ia-na "%s" {\n  cltt 3 2024/05/01 08:00:00;\n%s}\n'
    client, one = r'\001\000\000\000\000\003\000\001\000\021\"3DU', "  iaaddr 2001:db8::%d {\n    ends never;\n  }\n"
    left = {}
    found = dhcp.read_isc("lease 10.0.0.7 {\n  starts 3 2024/05/01 07:00:00;\n" + whole % (8, B) + "lease 10.0.0.9 {\n" + whole % (10, A) +
                          "}\n" + six % (client, "  iaaddr 2001:db8::1 {\n" + one % 2) + "lease 10.0.0.11 {\n  starts\n" + 'ia-na "%s" {\n  cltt' % client, left)
    assert [(o[0], o[1]) for o in found] == [("10.0.0.8", B), ("10.0.0.10", A), ("2001:db8::2", A)]
    assert left == {dhcp.INCOMPLETE: 5}


def test_large_dhcp_files_take_time_in_step_with_their_size():
    """Each took time with the square of its size: a minute and more for these."""
    lease = "lease 10.0.0.5 {\n  starts 3 2024/05/01 08:00:00;\n  hardware ethernet 00:11:22:33:44:55;\n"
    for text, cut in ((lease * 20_000, 20_000), ("lease 10.0.0.5 {\n" * 50_000, 50_000), ('ia-na "a" {\n' + "\n" * 300_000 + "}\n", 0),
                      ('ia-na "a" {\n' + " iaaddr 2001:db8::1 {\n" * 40_000 + "\n}\n", 40_000)):
        left = {}
        with soon():
            dhcp.read_isc(text, left)
        assert left.get(dhcp.INCOMPLETE, 0) == cut, text[:40]
    n = 60_000
    names = [(None, A, f"h{i}", float(i), None, "name", "x") for i in range(n)]
    with soon():
        found = dhcp.named(names[::-1] + [("10.0.0.5", A, None, i + 0.5, None, "assign", "x") for i in range(-1, n)])
    assert [o[2] for o in found] == ["h0"] + [f"h{i}" for i in range(n)]


def test_zeek_dhcp_log_as_tsv_and_json():
    tsv = dhcp.read_zeek(ZEEK_TSV)
    rec = {"ts": "2024-05-01T12:00:00.000000Z", "mac": A, "host_name": "ws-042", "assigned_addr": "10.0.0.9",
           "lease_time": 3600.0, "msg_types": ["REQUEST", "ACK"]}
    assert dhcp.read_zeek(json.dumps(rec) + "\n") == [tsv[0]]
    assert tsv == [("10.0.0.9", A, "ws-042", T, T + 3600, "assign"), ("10.0.0.9", A, None, T + 5200, None, "release")]
    [h] = dhcp.holdings([o + ("dhcp.log",) for o in tsv])
    assert (h[3], h[4]) == (T, T + 3600)                    # released after the lease had ended
    renewal = dict(rec, client_addr="10.0.0.9", ts=T + 1800)            # the client has the address already, and keeps it
    assert dhcp.read_zeek(json.dumps(renewal) + "\n") == [("10.0.0.9", A, "ws-042", T + 1800, T + 5400, "assign")]
    # An address only offered is nobody's. A client may give its full name alone.
    offered = dict(rec, msg_types=["DISCOVER", "OFFER"])
    named = dict(rec, host_name="-", client_fqdn="ws-042.corp.example", lease_time="-")
    left = {}
    assert dhcp.read_zeek("\n".join(json.dumps(r) for r in (offered, dict(rec, mac="-"), dict(rec, ts="-"), dict(rec, msg_types=5), named)), left) == [
        ("10.0.0.9", A, "ws-042.corp.example", T, None, "assign")]
    assert left == {"record(s) without a time or a MAC address": 3}


def test_a_compressed_log_cut_short_is_read_as_far_as_it_goes_and_told(tmp_path):
    rec = {"ts": T, "mac": A, "assigned_addr": "10.0.0.9", "msg_types": ["ACK"]}
    whole = gzip.compress((json.dumps(rec) + "\n").encode(), mtime=0)
    left = {}
    for name, data in (("whole.log.gz", whole), ("cut.log.gz", whole[:-6])):
        (tmp_path / name).write_bytes(data)
        path = str(tmp_path / name)
        assert dhcp.read_file(path, UTC, left) == [("10.0.0.9", A, None, T, None, "assign", path)]
        assert len(left) == (name == "cut.log.gz"), left


def test_holdings_renewals_expiry_and_handover():
    obs = [("10.0.0.5", A, "a", T, T + 100, "assign", "x"), ("10.0.0.5", A, None, T + 50, T + 150, "assign", "y"),
           ("10.0.0.5", A, "a", T + 400, T + 500, "assign", "x"),       # after the lease ended: a new holding
           ("10.0.0.5", B, "b", T + 450, None, "assign", "z")]          # another machine: the first ends
    assert dhcp.holdings(obs) == [("10.0.0.5", A, "a", T, T + 150, ["x", "y"]),
                                  ("10.0.0.5", A, "a", T + 400, T + 450, ["x"]),
                                  ("10.0.0.5", B, "b", T + 450, None, ["z"])]
    # A release by a machine that no longer has the address ends nobody else's lease.
    assert [h[1:5] for h in dhcp.holdings([("10.0.0.5", A, None, T, None, "assign", "x"), ("10.0.0.5", B, None, T + 5, None, "assign", "x"),
                                           ("10.0.0.5", A, None, T + 9, None, "release", "x")])] == [(A, None, T, T + 5), (B, None, T + 5, None)]
    # Earliest first, whoever they are; what has no end known gets one from a renewal that tells it.
    assert [h[1:5] for h in dhcp.holdings([("10.0.0.5", B, None, T, None, "assign", "x"), ("10.0.0.5", B, None, T + 5, T + 50, "assign", "x"),
                                           ("10.0.0.5", A, None, T + 60, T + 90, "assign", "x"), ("10.0.0.5", A, None, T + 70, None, "assign", "x")])] == [
        (B, None, T, T + 50), (A, None, T + 60, T + 90)]
    held = dhcp.holdings(obs)
    assert dhcp.at(held, T + 120)[1] == A and dhcp.at(held, T + 300) is None and dhcp.at(held, T + 9999)[1] == B


@pytest.mark.parametrize("workers", [1, 2])
def test_dhcp_in_a_capture(tmp_path, workers):
    packets = [(T, udp("0.0.0.0", "255.255.255.255", 68, 67, dhcp_message(3, A, hostname="WS-042"))),
               (T + 0.01, udp("10.0.0.1", "10.0.0.5", 67, 68, dhcp_message(5, A, yiaddr="10.0.0.5", lease=86400))),
               (T + 60, tcp("10.0.0.5", "10.0.0.9", 50000, 445, SYN)),
               (T + 60.001, tcp("10.0.0.9", "10.0.0.5", 445, 50000, SYN | ACK)),
               (T + 900, udp("10.0.0.5", "10.0.0.1", 68, 67, dhcp_message(7, A, ciaddr="10.0.0.5"))),
               (T + 901, udp("10.0.0.1", "10.0.0.6", 67, 68, dhcp_message(5, B, yiaddr="10.0.0.5", lease=600))),
               (T + 902, udp("10.0.0.1", "10.0.0.7", 67, 68, b"\x02junk")),           # not DHCP: ignored
               # A renewal ends nothing, and a client that only looks for a server says its name too.
               (T + 1000, udp("10.0.0.5", "10.0.0.1", 68, 67, dhcp_message(3, B, ciaddr="10.0.0.5"))),
               (T + 1001, udp("0.0.0.0", "255.255.255.255", 68, 67, dhcp_message(1, B, hostname="LAPTOP-7")))]
    path = tmp_path / "cap.pcap"
    write_pcap(path, packets)
    write_pcap(tmp_path / "other.pcap", [(T + 60, tcp("10.0.0.8", "10.0.0.9", 50000, 445, SYN))])
    obs = []
    sources.read(sources.find([str(tmp_path)]), None, workers, None, obs)
    assert dhcp.holdings(dhcp.named(obs)) == [
        ("10.0.0.5", A, "WS-042", T + 0.01, T + 900, [str(path)]),
        ("10.0.0.5", B, "LAPTOP-7", T + 901, T + 1501, [str(path)])]


def test_a_message_of_the_protocol_before_dhcp_is_still_a_packet(tmp_path):
    """BOOTP has no message type; and a client may have a hardware address of another length, or none."""
    typeless = dhcp_message(1, A, hostname="WS-042").replace(b"\x63\x82\x53\x63\x35\x01\x01", b"\x63\x82\x53\x63")
    nameless = dhcp_message(5, A, yiaddr="10.0.0.5", lease=600)
    write_pcap(tmp_path / "cap.pcap", [(T, udp("10.0.0.5", "10.0.0.1", 68, 67, typeless)),
                                       (T + 1, udp("10.0.0.1", "10.0.0.6", 67, 68, nameless[:2] + b"\0" + nameless[3:]))])
    obs = []
    flows = sources.read(sources.find([str(tmp_path / "cap.pcap")]), None, 1, None, obs)
    assert {f.dst for f in flows if f.src == "10.0.0.1"} == {"10.0.0.5", "10.0.0.6"} and obs == []


def test_dhcp_through_a_relay(tmp_path):
    """A relay and the server talk from port 67 to port 67."""
    relay, server = "10.0.5.1", "10.0.0.2"
    packets = [(T, udp(relay, server, 67, 67, dhcp_message(3, A, hostname="WS-042"))),
               (T + 0.01, udp(server, relay, 67, 67, dhcp_message(5, A, yiaddr="10.0.5.9", lease=600))),
               (T + 60, udp(relay, server, 67, 67, dhcp_message(7, A, ciaddr="10.0.5.9"))),
               (T + 61, udp(server, relay, 67, 4011, dhcp_message(5, B, yiaddr="10.0.5.9", lease=600)))]     # not DHCP's ports
    write_pcap(tmp_path / "cap.pcap", packets)
    obs = []
    sources.read(sources.find([str(tmp_path / "cap.pcap")]), None, 1, None, obs)
    assert [h[:5] for h in dhcp.holdings(dhcp.named(obs))] == [("10.0.5.9", A, "WS-042", T + 0.01, T + 60)]


def test_only_an_ack_in_a_capture_is_a_lease(tmp_path):
    """A server offering an address it then gives to nobody, or refusing one, ends no lease."""
    packets = [(T, udp("10.0.0.1", "10.0.0.5", 67, 68, dhcp_message(5, A, yiaddr="10.0.0.5", lease=86400))),
               (T + 600, udp("10.0.0.2", "255.255.255.255", 67, 68, dhcp_message(2, B, yiaddr="10.0.0.5", lease=86400))),
               (T + 601, udp("10.0.0.2", "255.255.255.255", 67, 68, dhcp_message(6, B, yiaddr="10.0.0.5"))),
               (T + 602, udp("10.0.0.1", "10.0.0.8", 67, 68, dhcp_message(5, B, yiaddr="10.0.0.8")))]        # for no length told
    path = tmp_path / "cap.pcap"
    write_pcap(path, packets)
    obs = []
    sources.read(sources.find([str(path)]), None, 1, None, obs)
    assert dhcp.holdings(dhcp.named(obs)) == [("10.0.0.5", A, None, T, T + 86400, [str(path)]),
                                              ("10.0.0.8", B, None, T + 602, None, [str(path)])]


def test_a_lease_takes_the_name_its_client_last_sent():
    def said(name, t):
        return (None, A, name, t, None, dhcp.NAME, "x")

    def given(t):
        return ("10.0.0.5", A, None, t, None, dhcp.ASSIGN, "x")
    out = dhcp.named([said("old-name", T), said("new-name", T + 100), given(T + 200), said("later", T + 300)])
    assert [o[2] for o in out] == ["new-name"]
    assert [o[2] for o in dhcp.named([given(T - 5), said("first", T), said("second", T + 1)])] == ["first"]


def test_a_case_keeps_who_held_each_address(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", "10.0.0.9", 50000, 445, SYN)),
                                (T + 0.001, tcp("10.0.0.9", "10.0.0.5", 445, 50000, SYN | ACK))])
    (d / "DhcpSrvLog-Wed.log").write_text(WINDOWS)
    (d / "dhcpd.leases").write_text(ISC)
    (d / "dhcp.log").write_text(ZEEK_TSV)
    found = sources.find([str(d)])
    assert [p.rsplit("/", 1)[1] for p in found["dhcp"]] == ["DhcpSrvLog-Wed.log", "dhcp.log", "dhcpd.leases"]
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"), dhcp_timezone="America/Chicago")
    leases = CaseBackend(cfg).store.leases()
    assert [(ip, mac) for ip, mac, *_ in leases] == [("10.0.0.5", A), ("10.0.0.5", B), ("10.0.0.7", A),
                                                     ("10.0.0.7", B), ("10.0.0.9", A)]
    assert leases[0][5] == [str(d / "DhcpSrvLog-Wed.log")]
    # Reopened while the evidence is unchanged: the same, without reading again; a changed DHCP
    # log rebuilds the case.
    assert CaseBackend(cfg).store.leases() == leases
    utc = Config(**{**cfg.__dict__, "dhcp_timezone": "UTC"})            # another time zone rebuilds it
    assert CaseBackend(utc).store.leases()[0][3] == leases[0][3] - 5 * 3600
    (d / "dhcpd.leases").write_text(ISC.replace("ws-042", "ws-043"))
    assert any(name == "ws-043" for _, _, name, *_ in CaseBackend(cfg).store.leases())


def test_a_time_zone_nobody_set_is_told(tmp_path, caplog):
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", "10.0.0.9", 50000, 445, SYN))])
    (d / "DhcpSrvLog-Wed.log").write_text(WINDOWS)
    (d / "dhcpd.leases").write_text(ISC)
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"))
    assert CaseBackend(cfg).summary()["dhcp_read_as_utc"] == [str(d / "DhcpSrvLog-Wed.log")]
    assert "TB_DHCP_TIMEZONE isn't set" in caplog.text and "dhcpd.leases" not in caplog.text
    assert CaseBackend(cfg).summary()["dhcp_read_as_utc"] == [str(d / "DhcpSrvLog-Wed.log")]      # reopened
    caplog.clear()
    for zone in ("UTC", "America/Chicago"):
        assert CaseBackend(Config(**{**cfg.__dict__, "dhcp_timezone": zone})).summary()["dhcp_read_as_utc"] == []
    assert "TB_DHCP_TIMEZONE" not in caplog.text


# ---- the machines API (D27) ----------------------------------------------------------------

def machines_client(tmp_path):
    from threatbridge.app import create_app
    from threatbridge.model import Flow
    obs = [("10.0.0.5", A, "WS-042", T, None, "assign", "win.log"), ("10.0.0.5", B, "LAPTOP-7", T + 3600, None,
                                                                      "assign", "dhcp.log"),
           ("10.0.0.6", A, "WS-042", T + 7200, T + 9000, "assign", "dhcp.log")]
    flows = [Flow("10.0.0.5", "10.0.0.9", 50000, 445, "tcp", T + 60, T + 61, 2, 120, "x.pcap", "smb")]
    cfg = Config(backend="case", live_dns=False, compromised_file=str(tmp_path / "c.json"),
                 exclude_file=str(tmp_path / "ex.json"))
    return create_app(cfg, CaseBackend(cfg, flows=flows, leases=obs)).test_client()


def test_every_machine_that_held_an_address(tmp_path):
    c = machines_client(tmp_path)
    assert c.get("/api/config").get_json()["case"]["leases"] == 3
    r = c.get("/api/machines?ip=10.0.0.5").get_json()
    assert r == {"ip": "10.0.0.5", "held_by": [
        {"mac": A, "name": "WS-042", "from": "2024-05-01T12:00:00.000Z", "until": "2024-05-01T13:00:00.000Z",
         "sources": ["win.log"]},
        {"mac": B, "name": "LAPTOP-7", "from": "2024-05-01T13:00:00.000Z", "until": None, "sources": ["dhcp.log"]}]}
    r = c.get("/api/machines?ip=10.0.0.5&range_to=2024-05-01T12:30:00Z").get_json()
    assert [h["mac"] for h in r["held_by"]] == [A]
    # A lease that began before the time range and ran into it counts; one that ended before it doesn't.
    r = c.get("/api/machines?ip=10.0.0.5&range_from=2024-05-01T12:30:00Z&range_to=2024-05-01T12:40:00Z").get_json()
    assert [h["mac"] for h in r["held_by"]] == [A]
    r = c.get("/api/machines?ip=10.0.0.5&range_from=2024-05-01T13:30:00Z").get_json()
    assert [h["mac"] for h in r["held_by"]] == [B]
    # At the moment it changed hands, both; a range that is a moment, too.
    r = c.get("/api/machines?ip=10.0.0.5&range_from=2024-05-01T13:00:00Z&range_to=2024-05-01T13:00:00Z").get_json()
    assert [h["mac"] for h in r["held_by"]] == [A, B]
    assert c.get("/api/machines?ip=10.0.0.99").get_json()["held_by"] == []
    assert c.get("/api/machines?ip=nope").status_code == 400


def test_the_machine_behind_each_host_at_its_time(tmp_path):
    c = machines_client(tmp_path)
    r = c.post("/api/machines", json={"hosts": [{"ip": "10.0.0.5", "time": "2024-05-01T12:30:00Z"},
                                                {"ip": "10.0.0.5", "time": "2024-05-01T14:00:00Z"},
                                                {"ip": "10.0.0.6"}, {"ip": "10.0.0.9", "time": None}]},
               headers={"X-ThreatBridge": "1"}).get_json()["hosts"]
    assert [(h["ip"], h["machine"] and h["machine"]["name"], h["machines"]) for h in r] == [
        ("10.0.0.5", "WS-042", 2), ("10.0.0.5", "LAPTOP-7", 2), ("10.0.0.6", None, 1), ("10.0.0.9", None, 0)]
    assert [(h["time"], [n["name"] for n in h["names"]]) for h in r] == [
        ("2024-05-01T12:30:00.000Z", ["WS-042"]), ("2024-05-01T14:00:00.000Z", ["LAPTOP-7"]), (None, ["WS-042"]), (None, [])]
    # In a time range before the hand-over, one machine held 10.0.0.5.
    r = c.post("/api/machines", json={"hosts": [{"ip": "10.0.0.5"}], "range_to": "2024-05-01T12:30:00Z"},
               headers={"X-ThreatBridge": "1"}).get_json()["hosts"]
    assert r[0]["machines"] == 1
    # After it, one; at that very moment, both.
    for start, end, many in (("13:00:01", "14:00:00", 1), ("13:00:00", "13:00:00", 2)):
        body = {"hosts": [{"ip": "10.0.0.5"}], "range_from": f"2024-05-01T{start}Z", "range_to": f"2024-05-01T{end}Z"}
        assert c.post("/api/machines", json=body, headers={"X-ThreatBridge": "1"}).get_json()["hosts"][0]["machines"] == many
    for bad in ({"hosts": "10.0.0.5"}, {"hosts": [5]}, {"hosts": [{"ip": "x"}]}, {}):
        assert c.post("/api/machines", json=bad, headers={"X-ThreatBridge": "1"}).status_code == 400


def test_holders_need_the_case_backend(tmp_path):
    from threatbridge.app import create_app
    from threatbridge.backends import DemoBackend
    cfg = Config(backend="demo", live_dns=False, compromised_file=str(tmp_path / "c.json"))
    demo = create_app(cfg, DemoBackend(cfg)).test_client()
    assert demo.get("/api/machines?ip=10.0.0.5").status_code == 501
    hosts = [{"ip": "10.0.0.5", "time": "2024-05-01T12:00:00Z"}, {"ip": "203.0.113.66"}]
    r = demo.post("/api/machines", json={"hosts": hosts}, headers={"X-ThreatBridge": "1"}).get_json()
    assert r == {"hosts": [
        {"ip": "10.0.0.5", "time": "2024-05-01T12:00:00.000Z", "machine": None, "machines": 0, "names": [], "outside": False, "excluded": False},
        {"ip": "203.0.113.66", "time": None, "machine": None, "machines": 0, "names": [], "outside": True, "excluded": False}]}
