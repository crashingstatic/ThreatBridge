"""Zeek logs as evidence (D36): conn.log and dns.log, tab-separated or JSON lines, plain or
gzip-compressed, from samples written in the format real Zeek output has (headers copied from
Zeek 6 logs). Checked by hand on a real Zeek conn.log of 1,021,950 records (Brim's sample data):
223,175 refused connections and 798,775 others."""
import gzip
import json
import logging

import pytest

from threatbridge import sources
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.model import SourceError
from threatbridge.sources import finding, zeek
from threatbridge.sources.unread import Unread
from threatbridge.sources.workers import in_order

HEADER = """#separator \\x09
#set_separator\t,
#empty_field\t(empty)
#unset_field\t-
#path\t{path}
#open\t2024-05-01-12-00-00
#fields\t{fields}
#types\t{types}
"""
CONN_FIELDS = ("ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state "
               "local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents")
CONN_TYPES = ("time string addr port addr port enum string interval count count string bool bool count string count "
              "count count count set[string]")
CONN_ROWS = [
    "1714564800.255387 CMwJl820SlYyy434c8 10.0.0.5 50000 10.0.0.9 445 tcp smb,ntlm,gssapi 1.5 97 19 SF T T 0 ShADadFf 10 730 6 342 -",
    "1714564801.411148 CCVM7z3Nk2qYvqMtU9 10.0.0.5 50817 10.0.0.9 23189 tcp - 0.000486 0 0 REJ T T 0 Sr 2 104 2 80 -",
    "1714564802.000000 C3 10.0.0.5 8 10.0.0.1 0 icmp - 0.001 64 64 OTH T T 0 - 1 92 1 92 -",
    "1714564803.000000 C4 2001:db8::5 50001 2001:db8::9 3389 tcp - - - - S0 T T 0 S 1 80 0 0 -",
    "1714564804.000000 C5 10.0.0.5 50002 203.0.113.7 443 tcp gssapi,ntlm 2 1 1 SF T F 0 ShADadFf - - - - (empty)",
    "1714564805.000000 C6 not-an-address 1 10.0.0.9 445 tcp - - - - S0 T T 0 S 1 60 0 0 -",
]
DNS_FIELDS = ("ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto trans_id rtt query qclass qclass_name qtype qtype_name "
              "rcode rcode_name AA TC RD RA Z answers TTLs rejected")
DNS_TYPES = ("time string addr port addr port enum count interval string count string count string count string bool "
             "bool bool bool count vector[string] vector[interval] bool")
DNS_ROWS = [
    "1714564700.865716 Cq 10.0.0.5 41772 10.0.0.53 53 udp 36329 0.000870 Updates.Example.COM 1 C_INTERNET 1 A 0 NOERROR "
    "F F T T 0 cdn.example.net,10.0.0.77,10.0.0.78 2230.000000,41830.000000,41830.000000 F",
    "1714564900.000000 Cr 10.0.0.5 41773 10.0.0.53 53 udp 36330 0.000870 updates.example.com. 1 C_INTERNET 1 A 0 NOERROR "
    "F F T T 0 10.0.0.77 60.000000 F",
    "1714564728.388994 CG 10.0.0.5 29644 10.0.0.53 53 udp 7183 - nowhere.example 1 C_INTERNET 1 A 3 NXDOMAIN "
    "F F T F 0 - - T",
]


def tsv(path, rows, fields, types):
    tab = lambda s: s.replace(" ", "\t")
    return HEADER.format(path=path, fields=tab(fields), types=tab(types)) + "".join(tab(r) + "\n" for r in rows) + \
        "#close\t2024-05-01-13-00-00\n"


def conn_json(rows):
    """The same records as Zeek's JSON lines (unset fields left out, numbers as numbers)."""
    out = []
    for row in rows:
        rec = {}
        for name, value, typ in zip(CONN_FIELDS.split(), row.split(), CONN_TYPES.split()):
            if value == "-":
                continue
            if typ in ("time", "interval"):
                value = float(value)
            elif typ in ("count", "port"):
                value = int(value) if value.isdigit() else value
            elif typ.startswith("set["):
                value = [] if value == "(empty)" else value.split(",")
            rec[name] = value
        out.append(json.dumps(rec))
    return "\n".join(out) + "\n"


def flows_of(path):
    found, refused, left = zeek.conn_flows(str(path))
    return [(f.src, f.dst, f.sport, f.dport, f.proto, f.start, round(f.end - f.start, 6), f.packets, f.bytes, f.service)
            for f in found], refused, left


EXPECTED = ([
    ("10.0.0.5", "10.0.0.9", 50000, 445, "tcp", 1714564800.255387, 1.5, 16, 1072, "smb,ntlm,gssapi"),
    ("10.0.0.5", "10.0.0.9", 50817, 23189, "tcp", 1714564801.411148, 0.000486, 4, 184, "unknown"),  # refused
    ("10.0.0.5", "10.0.0.1", 0, 0, "icmp", 1714564802.0, 0.001, 2, 184, "icmp"),                # ICMP: no ports
    ("2001:db8::5", "2001:db8::9", 50001, 3389, "tcp", 1714564803.0, 0.0, 1, 80, "rdp"),        # by its port
    ("10.0.0.5", "203.0.113.7", 50002, 443, "tcp", 1714564804.0, 2.0, None, None, "gssapi,ntlm")],   # only helpers
    1, {zeek.INCOMPLETE: 1})                                                                      # REJ, a bad address


def test_conn_log_as_tsv(tmp_path):
    p = tmp_path / "conn.log"
    p.write_text(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    assert flows_of(p) == EXPECTED
    assert zeek.conn_flows(str(p))[0][0].source == str(p)


def test_conn_log_as_json_lines_dotted_nested_and_iso_times(tmp_path):
    p = tmp_path / "conn.json"
    p.write_text(conn_json(CONN_ROWS))
    assert flows_of(p) == EXPECTED
    nested = tmp_path / "nested.log"
    rec = {"ts": "2024-05-01T12:00:00.255387Z", "uid": "C1", "id": {"orig_h": "10.0.0.5", "orig_p": 50000,
                                                                     "resp_h": "10.0.0.9", "resp_p": 445},
           "proto": "tcp", "service": "smb", "duration": 1.5, "conn_state": "SF", "orig_pkts": 10, "orig_ip_bytes": 730,
           "resp_pkts": 6, "resp_ip_bytes": 342}
    nested.write_text(json.dumps(rec) + "\n{not json\n")
    assert flows_of(nested) == ([EXPECTED[0][0][:5] + (1714564800.255387, 1.5, 16, 1072, "smb")], 0, {zeek.UNREADABLE: 1})


def test_gzip_as_zeek_archives_its_logs(tmp_path):
    p = tmp_path / "conn.12:00:00-13:00:00.log.gz"
    with gzip.open(p, "wt") as fh:
        fh.write(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    assert flows_of(p) == EXPECTED
    assert finding.looked_at(str(p))[0] == "zeek"


def test_dns_log_answers(tmp_path):
    p = tmp_path / "dns.log"
    p.write_text(tsv("dns", DNS_ROWS, DNS_FIELDS, DNS_TYPES))
    found = {}
    zeek.dns_answers(str(p), found, {})
    t1, t2 = 1714564700.865716, 1714564900.0
    assert found == {"updates.example.com": {"10.0.0.77": [t1, t2], "10.0.0.78": [t1, t1]},      # the query, twice
                     "cdn.example.net": {"10.0.0.77": [t1, t1], "10.0.0.78": [t1, t1]}}        # the CNAME on the way
    j = tmp_path / "dns.json"
    j.write_text(json.dumps({"ts": t1, "uid": "Cq", "id.orig_h": "10.0.0.5", "id.orig_p": 1, "id.resp_h": "10.0.0.53",
                             "id.resp_p": 53, "proto": "udp", "query": "a.example", "rcode_name": "NOERROR",
                             "answers": ["10.0.0.80"]}) + "\n")
    assert finding.looked_at(str(j))[0] == "zeek_dns"
    found = {}
    zeek.dns_answers(str(j), found, {})
    assert found == {"a.example": {"10.0.0.80": [t1, t1]}}
    # More names and addresses than a real answer has: every name would have every address.
    record = {"ts": t1, "uid": "Cq", "id.orig_h": "10.0.0.5", "query": "a.example", "rcode_name": "NOERROR"}
    names, ips = [f"n{i}.example" for i in range(99)], [f"10.0.{i >> 8}.{i & 255}" for i in range(101)]
    for answers, added in ((names + ips[:100], 100), (names + ips, 0), (names + ["one.more"] + ips[:1], 0)):
        found, left = {}, {}
        j.write_text(json.dumps({**record, "answers": answers}) + "\n")
        zeek.dns_answers(str(j), found, left)
        assert (len(found), left) == (added, {} if added else {"DNS answer(s) with too many names and addresses": 1})


@pytest.mark.parametrize("sep, head", [("\t", []), ("\t", ["#separator \\x09"]), ("|", ["#separator \\x7C"]), ("|", ["#separator \\x7c"]),
                                       (" ", ["#separator \\x20"])])
def test_a_log_s_header_says_how_it_is_written(sep, head):
    """Its separators and its marks of an unset and an empty field, without which they are Zeek's own; and a line that
    can't be read costs only itself."""
    def read(set_sep, unset, empty, says):
        line = lambda *fields: sep.join(fields)
        text = [*head, *(line(*s) for s in says), line("#fields", "ts", "query", "answers", "TTLs", "note"),
                line("#types", "time", "string", "set[string]", "vector[interval]", "string"), "",
                line("1", "a", f"x{set_sep}y", "5", "p,q") + "\r\n", line("2", unset, empty, unset, empty)]
        left = {}
        return list(zeek.parsed(text, left)), left
    want = [{"ts": "1", "query": "a", "answers": ["x", "y"], "TTLs": ["5"], "note": "p,q"}, {"ts": "2", "answers": [], "note": ""}]
    assert read(",", "-", "(empty)", []) == (want, {})
    assert read(";", "~", "<none>", [("#set_separator", "\\x3b"), ("#unset_field", "~"), ("#empty_field", "<none>")]) == (want, {})


def test_a_line_that_can_t_be_read_costs_only_itself():
    left = {zeek.UNREADABLE: 1}
    text = ["1\ta", "2\tb", "", "#fields\tts\tquery", "3\tc", '{"ts": 4', '{"ts": 5}', '{"ts": 6, "id": {"orig_h": "h"}}', "7\t\n"]
    assert list(zeek.parsed(text, left)) == [{"ts": "3", "query": "c"}, {"ts": 5}, {"ts": 6, "id.orig_h": "h"}, {"ts": "7", "query": ""}]
    assert left == {zeek.UNREADABLE: 4}
    left = {}
    assert list(zeek.parsed(["1\ta", "{", "{"], left)) == [] and left == {zeek.UNREADABLE: 3}


def test_a_file_is_a_zeek_log_by_its_header():
    for text, kind in (("#separator \\x09\n#path\tconn\n", "conn"), ("#separator \\x09\n#path\tdns\n", "dns"), ("#separator \\x09\n#path\thttp\n", "other"),
                       ("#separator \\x09\n#fields\tts\n", None), ("# a comment\n#path\tconn\n", None)):
        assert zeek.kind(text.encode()) == kind, text


def test_a_conn_log_that_fails_costs_only_itself(tmp_path, caplog):
    """The others are read, what they refused is counted together, and the log says how far it is."""
    logs = [tmp_path / name for name in ("a.log", "b.log", "c.log")]
    for log in logs[::2]:
        log.write_text(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    unread, told, seen = Unread(), [], {}
    with caplog.at_level(logging.INFO):
        flows = zeek.read_conn([str(p) for p in reversed(logs)], 1, lambda size, what: told.append((size, what)), in_order, unread, seen)
    assert (len(flows), sorted(seen)) == (10, [str(logs[0]), str(logs[2])])
    assert "2 refused connection(s) kept off the map" in caplog.messages
    size = logs[0].stat().st_size
    assert told == [(size, "Zeek log 1 of 3, 5 connections"), (0, "Zeek log 2 of 3, 5 connections"), (size, "Zeek log 3 of 3, 10 connections")]
    assert [(i.file, i.reason, i.count) for i in unread.items] == [
        (str(logs[0]), zeek.INCOMPLETE, 1), (str(logs[1]), "can't be read (No such file or directory)", None), (str(logs[2]), zeek.INCOMPLETE, 1)]
    with pytest.raises(SourceError, match="b.log: can't be read"):              # nowhere to say it
        zeek.read_conn([str(logs[1])], 1, lambda *_: None, in_order)


def answers_of(tmp_path, *records):
    path, found, left = tmp_path / "answers.json", {}, {}
    path.write_text("".join(json.dumps({"id.orig_h": "10.0.0.5", "query": "a.example", "rcode_name": "NOERROR", **r}) + "\n"
                            for r in records))
    zeek.dns_answers(str(path), found, left)
    return found, left


def test_dns_log_answers_in_every_form(tmp_path):
    """What an answer means doesn't depend on how the record says it, and one that says nothing costs only itself."""
    one = {"10.0.0.80": [100.0, 100.0]}
    assert answers_of(tmp_path, {"ts": 100, "answers": "b.example.,10.0.0.80"}) == ({"a.example": one, "b.example": one}, {})
    path = tmp_path / "coded.json"                       # the answer's code as a number, without its name
    for rcode, names in ((0, ["a.example"]), (3, []), ("NOERROR", ["a.example"])):
        path.write_text(json.dumps({"id.orig_h": "10.0.0.5", "query": "a.example", "ts": 100, "answers": ["10.0.0.80"],
                                    "rcode": rcode}))
        found = {}
        zeek.dns_answers(str(path), found, {})
        assert list(found) == names, rcode


def test_dns_log_records_that_say_nothing_cost_only_themselves(tmp_path):
    good = {"ts": 100, "answers": ["10.0.0.80"]}
    nothing = [{"ts": 1, "answers": [], "query": "b.example"}, {"ts": 1, "answers": ["10.0.0.81"], "query": ""},
               {"ts": 1, "answers": ["10.0.0.81"], "rcode_name": "NXDOMAIN"}]
    odd = [{"answers": ["10.0.0.81"]}, {"ts": 1, "answers": {"0": "10.0.0.81"}}, {"ts": "?", "answers": ["10.0.0.81"]}]
    many = {"ts": 1, "answers": [f"n{i}.example" for i in range(99)] + [f"10.0.1.{i}" for i in range(101)]}
    found, left = answers_of(tmp_path, *nothing, *odd, many, many, good)
    assert (found, left) == ({"a.example": {"10.0.0.80": [100.0, 100.0]}}, {
        "DNS record(s) without a time or answers": 3, "DNS answer(s) with too many names and addresses": 2})
    path = tmp_path / "answers.json"
    path.write_text("{not json\n" + path.read_text())
    zeek.dns_answers(str(path), {}, left)
    assert left[zeek.UNREADABLE] == 1


def test_dns_log_first_and_last_time_of_an_answer(tmp_path):
    seen = [{"ts": t, "answers": ["10.0.0.80", ""]} for t in (300, 100, 200, 400, 250)]
    assert answers_of(tmp_path, *seen) == ({"a.example": {"10.0.0.80": [100.0, 400.0]}}, {})


@pytest.mark.parametrize("record,kind", [
    ({"_path": "conn"}, "conn"), ({"_path": "dns"}, "dns"), ({"_path": "http", "id.orig_h": "10.0.0.5"}, "other"),
    ({"id.orig_h": "10.0.0.5", "conn_state": "SF"}, "conn"), ({"id": {"orig_h": "10.0.0.5"}, "conn_state": "SF"}, "conn"),
    ({"id.orig_h": "10.0.0.5", "orig_pkts": 1}, "conn"), ({"id.orig_h": "10.0.0.5", "resp_pkts": 1}, "conn"),
    ({"id.orig_h": "10.0.0.5", "orig_ip_bytes": 1}, "conn"), ({"id.orig_h": "10.0.0.5", "query": "a.example"}, "dns"),
    ({"id": {"orig_h": "10.0.0.5"}, "answers": ["10.0.0.80"]}, "dns"), ({"id.orig_h": "10.0.0.5", "uri": "/"}, "other"),
    ({"id": None, "id.orig_h": "10.0.0.5", "query": "a.example"}, "dns"), ({"id": {}, "conn_state": "SF"}, None),
    ({"query": "a.example"}, None), ({"id": 7, "query": "a.example"}, None)])
def test_which_json_logs_are_zeek_s(record, kind):
    """By what a record holds; a first line longer than what is looked at, by the keys it shows."""
    line = json.dumps(record)
    assert zeek.kind(("  " + line + "\n{}\n").encode()) == kind
    if "id.orig_h" in record and not {"_path", "resp_pkts", "orig_ip_bytes"} & set(record):
        assert zeek.kind((line[:-1] + ', "more": "' + "x" * 99).encode()) == kind


def test_zeek_records_without_a_protocol_or_an_end(tmp_path):
    path = tmp_path / "conn.json"
    base = {"ts": 100, "id.orig_h": "10.0.0.5", "id.orig_p": 445, "id.resp_h": "10.0.0.9", "id.resp_p": 50000, "conn_state": "SF"}
    path.write_text("".join(json.dumps({**base, **r}) + "\n" for r in ({}, {"proto": "tcp"}, {"proto": "tcp", "duration": 1e300},
                                                                      {"proto": "UDP", "duration": -1})))
    found, refused, left = zeek.conn_flows(str(path))
    assert [(f.proto, f.sport, f.start, f.end) for f in found] == [("tcp", 445, 100, 100), ("tcp", 445, 100, 100), ("udp", 445, 100, 100)]
    assert (found[0].service, refused, left) == ("smb", 0, {zeek.INCOMPLETE: 1})          # its client's port tells


def test_a_connection_whose_service_zeek_didn_t_name():
    """By its server's port, then its client's: the ends can be the wrong way round."""
    assert zeek.service("", "tcp", 445, 50000) == zeek.service("", "tcp", 50000, 445) == zeek.service([], "tcp", 445, 1) == "smb"
    assert zeek.service("", "tcp", 50001, 50000) == "unknown" and zeek.service("", "icmp", 0, 0) == "icmp"
    assert zeek.service(["ntlm", "smb"], "tcp", 445, 50000) == zeek.service("ntlm,smb", "tcp", 445, 50000) == "smb,ntlm"


def test_which_files_are_zeek_logs(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    d = tmp_path / "logs"
    d.mkdir()
    (d / "conn.log").write_text(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    (d / "dns.log").write_text(tsv("dns", DNS_ROWS, DNS_FIELDS, DNS_TYPES))
    (d / "http.log").write_text(tsv("http", [], "ts uid id.orig_h", "time string addr"))
    (d / "ssl.json").write_text(json.dumps({"ts": 1.0, "uid": "C1", "id.orig_h": "10.0.0.5", "version": "TLSv12"}) + "\n")
    with gzip.open(d / "dhcp.log.gz", "wt") as fh:
        fh.write("#separator \\x09\n#path\tdhcp\n#fields\tts\tmac\tassigned_addr\tmsg_types\n"
                 "#types\ttime\tstring\taddr\tvector[string]\n1714564800.0\t00:11:22:33:44:55\t10.0.0.5\tREQUEST,ACK\n")
    found = sources.find([str(d)])
    names = {k: [p.rsplit("/", 1)[1] for p in v] for k, v in found.items() if v}
    assert names == {"zeek": ["conn.log"], "zeek_dns": ["dns.log"], "dhcp": ["dhcp.log.gz"]}
    assert "skipping" in caplog.text and "http.log: a Zeek log ThreatBridge doesn't use" in caplog.text
    # Named directly, a Zeek log the map doesn't use is skipped too, not refused; alone, it's no case.
    with pytest.raises(SourceError, match="no pcap, pcapng, nfcapd or Zeek conn log files found"):
        sources.find([str(d / "http.log")])
    assert sources.find([str(d / "http.log"), str(d / "conn.log")])["zeek"] == [str(d / "conn.log")]
    obs = []
    sources.read(found, {}, 1, None, obs)
    assert [(o[0], o[1]) for o in obs] == [("10.0.0.5", "00:11:22:33:44:55")]       # the gzipped DHCP log


def test_both_captures_and_conn_logs_are_read_with_a_warning(tmp_path, caplog):
    from evidence import ACK, SYN, tcp, write_pcap
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(1714564800.0, tcp("10.0.0.6", "10.0.0.9", 40000, 445, SYN)),
                                (1714564800.001, tcp("10.0.0.9", "10.0.0.6", 445, 40000, SYN | ACK))])
    (d / "conn.log").write_text(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    caplog.set_level(logging.WARNING)
    found = sources.find([str(d)])
    assert "counted twice" in caplog.text
    flows = sources.read(found)
    assert len(flows) == 6 and flows == sorted(flows, key=lambda f: (f.start, f.src, f.dst, f.sport, f.dport))


def test_a_case_from_zeek_logs(tmp_path):
    d = tmp_path / "case"
    d.mkdir()
    with gzip.open(d / "conn.log.gz", "wt") as fh:
        fh.write(tsv("conn", CONN_ROWS, CONN_FIELDS, CONN_TYPES))
    (d / "dns.log").write_text(tsv("dns", DNS_ROWS, DNS_FIELDS, DNS_TYPES))
    cfg = Config(backend="case", case_paths=[str(d)], case_db=str(tmp_path / "case.db"), live_dns=False,
                 compromised_file=str(tmp_path / "c.json"), exclude_file=str(tmp_path / "ex.json"))
    backend = CaseBackend(cfg)
    assert backend.summary()["flows"] == 4 and backend.summary()["dns_names"] == 2
    c = create_app(cfg, backend).test_client()
    r = c.get("/api/neighbors?ip=10.0.0.9&direction=in&ts=2024-05-01T12:00:00.255Z&window=1h").get_json()
    assert [(p["peer"], p["ports"], p["protocols"]) for p in r["peers"]] == [("10.0.0.5", [445], ["gssapi", "ntlm", "smb"])]
    r = c.get("/api/flows?src=10.0.0.5&dst=10.0.0.9&from=2024-05-01T12:00:00Z&to=2024-05-01T12:01:00Z").get_json()
    assert [(f["packets"], f["bytes"], f["duration"]) for f in r["flows"]] == [(16, 1072, 1.5)]
    # A domain on the exclude list stands for what Zeek saw it resolve to.
    r = c.post("/api/excludes", json={"entry": "updates.example.com"}, headers={"X-ThreatBridge": "1"}).get_json()
    assert r["resolved"]["updates.example.com"]["capture"] == ["10.0.0.77", "10.0.0.78"]
    # Reopened while unchanged: the same; a changed log rebuilds the case.
    assert CaseBackend(cfg).summary() == backend.summary()
    (d / "dns.log").write_text(tsv("dns", DNS_ROWS[2:], DNS_FIELDS, DNS_TYPES))      # only the NXDOMAIN
    assert CaseBackend(cfg).summary()["dns_names"] == 0


def test_heads_that_are_not_zeek():
    assert zeek.kind(b"hello") is None
    assert zeek.kind(b'{"Event": {"System": {}}}') is None
    assert zeek.kind(b'{"ts": 1, "uid": "C1", "id.orig_h": "10.0.0.5", "conn_state": "SF"') == "conn"   # cut short
    assert zeek.kind(b'{"_path": "dns", "ts": 1}\n') == "dns"


def test_several_conn_logs_read_at_once(tmp_path):
    for hour, rows in ((12, CONN_ROWS[:3]), (13, CONN_ROWS[3:])):
        (tmp_path / f"conn.{hour}:00:00-{hour + 1}:00:00.log").write_text(tsv("conn", rows, CONN_FIELDS, CONN_TYPES))
    found = sources.find([str(tmp_path)])
    assert len(found["zeek"]) == 2
    assert sources.read(found, workers=2) == sources.read(found, workers=1)
    assert len([f for f in sources.read(found, workers=2) if not f.state]) == 4
