"""Evidence made to do harm (SEC-7): whoever is investigated may have written any of it, file names included."""
import gzip
import json
import logging
import os
import time
import tracemalloc
from pathlib import Path

import pytest

import rawbytes
from test_raw_evidence import A, CONN, LOGON, SERVER, T, lines, zeek
from test_unread import GOOD, config, read
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.sources import files
from threatbridge.sources.unread import NotRead, named

LEASE = "ts host_name mac assigned_addr lease_time msg_types", "time string string addr interval vector[string]"
NAMES = {"no text": b"r\xe9seau \xff", "a terminal's orders": b"a\x1b]0;owned\x07\x1b[2J\nINFO: all is well", "right to left": "x\u202efdp".encode()}


@pytest.fixture
def named_so(tmp_path, request):
    """A folder with a file of each kind that has the name, and a part or the whole of each that can't be read."""
    folder = tmp_path / "case"
    folder.mkdir()
    name = NAMES[request.param]
    at = lambda end: os.fsdecode(os.fsencode(folder) + b"/" + name + end)           # noqa: E731
    rawbytes.pcap(Path(at(b".pcap")), GOOD)
    for end, holds in ((b".conn.log", lines(dict(CONN, ts=T + 60)) + b"{broken\n"), (b".json", lines(LOGON) + b"{broken\n"),
                       (b".dhcp.log", zeek("dhcp", *LEASE, f"{T} ws7 00:11:22:33:44:55 {A} 3600 REQUEST,ACK", "bad")),
                       (b".cut.pcap", b"\xd4\xc3\xb2\xa1" + b"\0" * 4)):
        with open(at(end), "wb") as fh:
            fh.write(holds)
    return folder


@pytest.mark.parametrize("named_so", NAMES, indirect=True)
def test_a_file_s_name_does_no_harm(tmp_path, named_so, caplog):
    """One that is no text stopped the case. One with a terminal's codes cleared it, or forged a line of the log."""
    caplog.set_level(logging.DEBUG)
    cfg, asked = config(tmp_path, named_so, case_db=str(tmp_path / "case.db")), []
    case = CaseBackend(cfg, go_on=lambda text: asked.append(text) or True)
    assert (case.summary()["flows"], case.summary()["unread"]["total"], len(asked)) == (2, 4, 1)
    assert len(case.store.leases()) == 1
    built = case.summary()
    again = CaseBackend(cfg, go_on=lambda text: pytest.fail("asked again"))
    assert again.summary()["unread"] == built["unread"] and "reusing" in caplog.text
    c = create_app(cfg, again).test_client()
    until = time.time() + 20
    while not (said := c.get("/api/evidence").json)["done"] and time.time() < until:
        time.sleep(0.05)
    assert [(f["state"], len(f["sha256"])) for f in said["files"]] == [("unchanged", 64)] * 5
    for answer in (c.get("/api/config"), c.get("/api/evidence")):
        json.dumps(answer.json, ensure_ascii=False).encode()                         # text, all of it
    told = [r.getMessage() for r in caplog.records] + asked
    assert sum("conn.log" in x for x in told) >= 2
    for text in told:
        assert all(c.isprintable() for c in text.replace("\n  ", "  ").replace("\nStart with", " Start with")), text


def test_names_in_a_question_are_written_out():
    items = [NotRead("a\x1b[2J\n.pcap", "empty", None, True, True), NotRead("b\u202e.pcap", "damaged", None, True, True)]
    assert named(items) == "  a\\u001b[2J\\u000a.pcap: empty\n  b\\u202e.pcap: damaged"
    assert str(items[0]) == "a\\u001b[2J\\u000a.pcap: empty"


def test_an_address_s_zone_is_left_out(tmp_path):
    """It can be any text (fe80::1%eth0 is an address on one machine's eth0), a comma or a tag included."""
    (tmp_path / "conn.log").write_bytes(lines({**CONN, "id.orig_h": "fe80::1%a,b<i>", "id.resp_h": "fe80::2%\x1b[2J"}))
    assert [(f.src, f.dst) for f in read(tmp_path)[0]] == [("fe80::1", "fe80::2")]


def test_half_a_character_stops_nothing(tmp_path):
    """JSON can hold half of a pair, which is no text: the database refused it, and with it the case."""
    half = "\ud83d"
    dns = {k: CONN[k] for k in ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")}
    folder = tmp_path / "case"
    folder.mkdir()
    (folder / "conn.log").write_bytes(lines(dict(CONN, service=f"smb{half}"), dict(CONN, ts=T + 1, service="\U0001f600"), {**CONN, f"x{half}": 1}))
    (folder / "dns.log").write_bytes(lines(*({**dns, "query": name, "answers": [ip], "rcode_name": "NOERROR"}
                                             for name, ip in ((f"a{half}.example", "192.0.2.9"), ("fs01.corp.example", SERVER)))))
    logon = json.loads(json.dumps(LOGON))
    logon["Event"]["EventData"]["TargetUserName"] = f"al{half}ice"
    (folder / "logons.json").write_bytes(lines(logon))
    case = CaseBackend(config(tmp_path, folder))
    c = create_app(config(tmp_path, folder), case).test_client()
    said = c.get("/api/flows", query_string={"src": A, "dst": SERVER, "from": "2024-01-01", "to": "2025-01-01"})
    assert (said.status_code, said.json["total"]) == (200, 3)
    json.dumps(said.json, ensure_ascii=False).encode()
    assert "CORP\\al?ice" in said.get_data(as_text=True).replace("\\\\", "\\") and sorted(case.store.dns()) == ["a?.example", "fs01.corp.example"]


@pytest.mark.parametrize("end", [b"\n", b""])
def test_an_endless_line_takes_no_memory(tmp_path, end):
    """13 MB of gzip hold a line of 3 GB, which was read whole."""
    good = lines(CONN)
    with gzip.open(tmp_path / "conn.log.gz", "wb", compresslevel=1) as fh:
        fh.write(good)
        for _ in range(64):
            fh.write(b"a" * (1 << 20))
        fh.write(end + (good if end else b""))
    tracemalloc.start()
    try:
        flows, left = read(tmp_path / "conn.log.gz")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert left == ["conn.log.gz: 1 line(s) of over 1,048,576 characters, which no log has"]
    assert (len(flows), peak < 24 << 20) == (2 if end else 1, True), peak


def test_the_longest_line_that_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(files, "LONGEST", 100)
    (tmp_path / "x.log").write_text("a" * 99 + "\n" + "b" * 100 + "\n" + "c" * 350 + "\n" + "\n" + "d" * 98 + "\n" + "e" * 99)
    left = {}
    assert [(x[0], len(x)) for x in files.lines(tmp_path / "x.log", left)] == [("a", 100), ("\n", 1), ("d", 99), ("e", 99)]
    assert left == {files.TOO_LONG: 2}


def test_a_log_that_is_read_whole_has_a_limit(tmp_path, monkeypatch):
    log = zeek("dhcp", *LEASE, f"{T} ws7 00:11:22:33:44:55 {A} 3600 REQUEST,ACK")
    (tmp_path / "dhcp.log").write_bytes(log)
    rawbytes.pcap(tmp_path / "a.pcap", GOOD)
    monkeypatch.setattr(files, "MOST_TEXT", len(log))
    assert read(tmp_path, dhcp_observations=[])[1] == []
    monkeypatch.setattr(files, "MOST_TEXT", len(log) - 1)
    assert read(tmp_path, dhcp_observations=[])[1] == [f"dhcp.log: holds over {len(log) - 1} characters, more than ThreatBridge reads of such a log"]


def test_the_documents_tell_these_limits():
    told = (Path(__file__).parent.parent / "docs" / "CASE_FILES.md").read_text()
    assert f"longer than {files.LONGEST:,} characters" in told and f"of more than {files.MOST_TEXT:,}" in told
