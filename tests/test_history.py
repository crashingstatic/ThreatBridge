"""Who changed what the analysts share, and that a save either happens or changes nothing (fix plan
items 54 to 58, D56, D57)."""
import errno
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from flask import Response
from flask.testing import FlaskClient

from rawbytes import T
from threatbridge import history
from threatbridge import excludes as excludes_mod
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend
from threatbridge.config import Config
from threatbridge.excludes import ExcludeStore
from threatbridge.jsonstore import StoreError
from threatbridge.model import Flow
from threatbridge.query import ValidationError
from threatbridge.sessions import Conflict, SessionStore
from threatbridge.web import limits

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A, B, C = "10.0.0.5", "10.0.0.9", "10.0.0.20"
WRITE = {"X-ThreatBridge": "1"}
FLOW = {"src": A, "dst": B, "start": "2024-05-01T12:00:00.000Z", "sport": 50000, "dport": 445, "proto": "tcp"}


class OverTLS(socket.socket):
    """The server's end of a connection whose client showed a certificate for `subject`."""
    def getpeercert(self):
        return {"subject": self.subject, "serialNumber": "0A1B"} if self.subject is not None else {}


@pytest.fixture
def ask(tmp_path):
    """ask(who, method, path, body=None) -> the answer, as asked by who (a certificate's name; None: no certificate)."""
    cfg = Config(backend="case", live_dns=False, exclude_file=str(tmp_path / "x.json"),
                 compromised_file=str(tmp_path / "c.json"), sessions_dir=str(tmp_path / "s"))
    flows = [Flow(a, b, 50000, 445, "tcp", t, t + 1, 4, 500, "x.pcap", "smb") for a, b, t in ((A, B, T), (B, C, T + 60))]
    client = create_app(cfg, CaseBackend(cfg, flows=flows)).test_client()

    def do(who, method, path, body=None, subject=None, status=200):
        with OverTLS() as connection:
            connection.subject = subject if subject is not None else (((("commonName", who),), (("organizationalUnitName", "x"),)) if who else None)
            r = client.open(path, method=method, json=body, headers=WRITE, environ_overrides={"gunicorn.socket": connection})
        assert r.status_code == status, r.text
        return r.get_json()
    do.folder, do.client = tmp_path, client
    return do


def logged(ask):
    return [(c["by"], c["did"], c["what"]) for c in ask(None, "GET", "/api/changes")["changes"]]


def made(items):
    return {i.get("ip") or i.get("entry") or i.get("src"): i["by"] for i in items}


# ---- names, and the log -----------------------------------------------------------------------

def test_every_change_has_the_name_in_the_certificate(ask):
    before = history.now()
    ask("alice", "POST", "/api/compromised", {"ip": A, "time": "2024-05-01T12:00:00Z"})
    ask("bob", "POST", "/api/compromised/flows", FLOW)
    r = ask("bob", "POST", "/api/excludes", {"entry": "10.9.0.0/16"})
    assert r["added"]["10.9.0.0/16"]["by"] == "bob" and before <= r["added"]["10.9.0.0/16"]["at"] <= history.now()
    assert ask("alice", "POST", "/api/sessions", {"name": "first", "map": {}})["by"] == "alice"
    marks = ask(None, "GET", "/api/compromised")
    assert (made(marks["marked"]), made(marks["flows"])) == ({A: "alice"}, {A: "bob"})
    assert before <= marks["marked"][0]["at"] <= history.now()
    assert ask(None, "GET", "/api/sessions")["sessions"][0]["by"] == ask(None, "GET", "/api/sessions?name=first")["by"] == "alice"
    ask("carol", "DELETE", "/api/compromised", {"ip": A})
    ask("carol", "DELETE", "/api/excludes", {"entry": "10.9.0.0/16"})
    ask("carol", "DELETE", "/api/sessions", {"name": "first"})
    ask(None, "POST", "/api/compromised", {"ip": C, "since": "2024-05-01T12:30:00Z"})
    assert logged(ask) == [
        (None, "mark", f"{C}, active from 2024-05-01T12:30:00.000Z"), ("carol", "delete", "first"), ("carol", "unexclude", "10.9.0.0/16"),
        ("carol", "unmark", f"{A}, with 1 marked flow(s)"), ("alice", "save", "first"), ("bob", "exclude", "10.9.0.0/16"),
        ("bob", "mark", f"the flow {A} → {B} at 2024-05-01T12:00:00.000Z"), ("alice", "mark", f"{A}, in by 2024-05-01T12:00:00.000Z")]
    # What was taken away is in the file, for whoever has to put it back.
    lines = [json.loads(line) for line in (ask.folder / "changes.jsonl").read_text().splitlines()]
    assert [(line["did"], len(line["was"])) for line in lines if "was" in line] == [("unmark", 2), ("unexclude", 1), ("delete", 3)]
    assert lines[4]["was"][0]["ip"] == A and lines[4]["was"][0]["by"] == "alice" and lines[4]["was"][1]["src"] == A


def test_unmarking_one_flow_is_logged_with_what_it_took(ask):
    ask("alice", "POST", "/api/compromised", {"ip": B})
    ask("alice", "POST", "/api/compromised/flows", dict(FLOW, note="psexec"))
    ask("alice", "POST", "/api/compromised/flows", dict(FLOW, sport=50001))
    left = ask("bob", "DELETE", "/api/compromised/flows", FLOW)
    assert [f["sport"] for f in left["flows"]] == [50001] and [h["ip"] for h in left["marked"]] == [B]
    assert logged(ask)[0] == ("bob", "unmark", f"the flow {A} → {B} at 2024-05-01T12:00:00.000Z")
    was = json.loads((ask.folder / "changes.jsonl").read_text().splitlines()[-1])["was"]
    assert [(m["sport"], m["note"], m["by"]) for m in was] == [(50000, "psexec", "alice")]
    # What a mark made anew replaced is kept too.
    ask("bob", "POST", "/api/compromised", {"ip": B, "note": "EDR alert"})
    ask("alice", "POST", "/api/compromised", {"ip": B, "note": "false alarm"})
    was = json.loads((ask.folder / "changes.jsonl").read_text().splitlines()[-1])["was"]
    assert [(m["ip"], m["note"], m["by"]) for m in was] == [(B, "EDR alert", "bob")]
    # A host's own mark, without marked flows: nothing said of any.
    ask("bob", "POST", "/api/compromised", {"ip": C})
    ask("bob", "DELETE", "/api/compromised", {"ip": C})
    assert logged(ask)[0] == ("bob", "unmark", C)


def test_what_changes_nothing_is_not_logged_and_stays_its_makers(ask):
    ask("alice", "POST", "/api/compromised", {"ip": A, "note": "EDR"})
    ask("alice", "POST", "/api/compromised/flows", FLOW)
    ask("alice", "POST", "/api/excludes", {"entry": "10.9.9.9"})
    n = len(logged(ask))
    ask("bob", "POST", "/api/compromised", {"ip": A})
    ask("bob", "POST", "/api/compromised", {"ip": A, "note": "EDR", "time": ""})
    ask("bob", "POST", "/api/compromised/flows", FLOW)
    ask("bob", "POST", "/api/excludes", {"entry": "10.9.9.9"})
    ask("bob", "DELETE", "/api/excludes", {"entry": "10.8.8.8"})
    ask("bob", "DELETE", "/api/compromised", {"ip": C})
    ask("bob", "DELETE", "/api/compromised/flows", dict(FLOW, sport=1))
    marks = ask("bob", "GET", "/api/compromised")
    ask("alice", "POST", "/api/compromised", {"ip": C})
    marks = ask("bob", "GET", "/api/compromised")
    was = (ask.folder / "c.json").read_text()
    ask("bob", "PUT", "/api/compromised", {"hosts": marks["marked"][::-1], "flows": marks["flows"], "version": marks["version"]})
    assert (ask.folder / "c.json").read_text() == was and len(logged(ask)) == n + 1
    # The version is of what the marks say: taken off and made again, they are the same ones to replace.
    ask("carol", "DELETE", "/api/compromised", {"ip": C})
    assert ask("carol", "POST", "/api/compromised", {"ip": C})["version"] == marks["version"]
    ask("carol", "DELETE", "/api/compromised", {"ip": C})
    marks = ask("bob", "GET", "/api/compromised")
    assert (made(marks["marked"]), made(marks["flows"])) == ({A: "alice"}, {A: "alice"})
    assert ask("bob", "GET", "/api/excludes")["added"]["10.9.9.9"]["by"] == "alice"
    assert made(ask("bob", "POST", "/api/compromised", {"ip": A, "note": "seen in EDR, too"})["marked"]) == {A: "bob"}


def test_sharing_a_maps_marks_keeps_the_makers_of_those_there_already(ask):
    ask("alice", "POST", "/api/compromised", {"ip": A})
    ask("alice", "POST", "/api/compromised", {"ip": B})
    ask("alice", "POST", "/api/compromised", {"ip": C, "note": "old"})
    version = ask(None, "GET", "/api/compromised")["version"]
    # Who made a mark is the server's to say, not the request's.
    hosts = [{"ip": A, "by": "mallory"}, {"ip": C, "note": "new", "by": "mallory"}]
    before = history.now()
    r = ask("bob", "PUT", "/api/compromised", {"hosts": hosts, "flows": [FLOW], "version": version})
    assert (made(r["marked"]), made(r["flows"])) == ({A: "alice", C: "bob"}, {A: "bob"})
    assert all(before <= m["at"] <= history.now() for m in [*r["marked"], *r["flows"]] if m["by"] == "bob")
    assert logged(ask)[0] == ("bob", "share", "with 2 host(s) and 1 flow(s)")
    assert [m["ip"] for m in json.loads((ask.folder / "changes.jsonl").read_text().splitlines()[-1])["was"]] == [A, B, C]


def test_names_that_are_missing_or_odd(ask, caplog):
    caplog.set_level("INFO")
    ask(None, "POST", "/api/compromised", {"ip": A}, subject=())
    ask(None, "POST", "/api/compromised", {"ip": B}, subject=((("commonName", "eve\n2026 bob: marked\u202e"),),))
    marks = ask(None, "GET", "/api/compromised")
    assert made(marks["marked"]) == {A: "certificate 0A1B", B: "eve\\u000a2026 bob: marked\\u202e"}
    log = ask.folder / "changes.jsonl"
    assert len(log.read_text().splitlines()) == 2 and log.stat().st_mode & 0o777 == 0o600
    said = [r.getMessage() for r in caplog.records if r.getMessage().endswith(B)]           # no line of its own in the server's log
    assert said == [f"eve\\u000a2026 bob: marked\\u202e: marked compromised {B}"]


def test_lists_from_before_there_were_names_and_ones_edited_by_hand(ask):
    (ask.folder / "x.json").write_text(json.dumps({"entries": ["10.1.1.1", {"entry": "10.2.2.2", "by": 7, "at": "soon"},
                                                                {"entry": "10.3.3.3", "by": "al\tice", "at": "2026-12-01"}, {}, 5]}))
    r = ask(None, "GET", "/api/excludes")
    assert r["added"] == {"10.1.1.1": {"by": None, "at": None}, "10.2.2.2": {"by": None, "at": None},
                          "10.3.3.3": {"by": "al\\u0009ice", "at": "2026-12-01T00:00:00.000Z"}}
    ask("bob", "DELETE", "/api/excludes", {"entry": "10.1.1.1"})
    assert ask(None, "GET", "/api/excludes")["entries"] == ["10.2.2.2", "10.3.3.3"]
    (ask.folder / "s").mkdir()
    store = SessionStore(str(ask.folder / "s"))
    (ask.folder / "s" / store._file("old")).write_text('{"name":"old","map":{"version":1}}')
    (ask.folder / "s" / store._file("by hand")).write_text(json.dumps({"map": {"version": 1}, "by": "bob"}, indent=1))
    assert {s["name"]: s["by"] for s in ask(None, "GET", "/api/sessions")["sessions"]} == {"old": None, "by hand": "bob"}


def test_sharing_marks_from_before_there_were_names_as_they_are_is_no_change(ask):
    (ask.folder / "c.json").write_text(json.dumps({"hosts": [{"ip": A, "time": None, "note": "EDR"}], "flows": []}))
    marks = ask(None, "GET", "/api/compromised")
    was = (ask.folder / "c.json").read_text()
    ask("bob", "PUT", "/api/compromised", {"hosts": [{"ip": A, "note": "EDR"}], "flows": [], "version": marks["version"]})
    assert (ask.folder / "c.json").read_text() == was and logged(ask) == []


def test_a_damaged_log_costs_one_line(ask, caplog):
    log = ask.folder / "changes.jsonl"
    log.write_text('{"at": "2026-12-01T00:00:00.000Z", "by": "alice", "did": "exclude", "what": "10.1.1.1"}\n'
                   '{"at": 5}\n[]\n{"at": "2026-12-01T00:00:00.000Z", "by": null, "did": "?", "what": ""}\n'
                   '{"at": "2026-12-01T00:00:00.000Z", "by": null, "did": "mark", "what": 7}\n{"at": "soon", "by": null, "did": "mark", "what": "x"}\n'
                   '{"at": "2026-12-01T00:00:00.000Z", "by": null, "did": [], "what": "x"}\n' + "[" * 100_000 + '\n{"at": "2026-')   # cut short
    ask("bob", "POST", "/api/excludes", {"entry": "10.2.2.2"})
    assert logged(ask) == [("bob", "exclude", "10.2.2.2"), ("alice", "exclude", "10.1.1.1")]
    assert ask(None, "GET", "/api/changes")["total"] == 10
    log.unlink()
    log.mkdir()                                                          # can't be written: the change stands, and it is said
    ask("bob", "POST", "/api/excludes", {"entry": "10.3.3.3"})
    assert "10.3.3.3" in ask(None, "GET", "/api/excludes")["entries"]
    assert "changes.jsonl: this change is not in it: Is a directory" in caplog.text.replace("[Errno 21] ", "")


def test_the_latest_changes_of_many(ask):
    log = history.History(str(ask.folder / "changes.jsonl"))
    for i in range(history.MAX_CHANGES + 5):
        log.add("bob", "exclude", f"10.0.{i // 256}.{i % 256}")
    r = ask(None, "GET", "/api/changes")
    assert (r["total"], len(r["changes"])) == (history.MAX_CHANGES + 5, history.MAX_CHANGES)
    assert r["changes"][0]["what"] == f"10.0.0.{history.MAX_CHANGES + 4}"


# ---- saving ----------------------------------------------------------------------------------

def files(folder):
    return {os.path.relpath(os.path.join(d, f), folder): open(os.path.join(d, f), "rb").read()
            for d, _, names in os.walk(folder) for f in names if not f.endswith(".lock")}


@pytest.mark.parametrize("fails", ["fsync", "replace", "mkstemp"])
@pytest.mark.parametrize("method, path, body", [
    ("POST", "/api/compromised", {"ip": B}), ("POST", "/api/excludes", {"entry": "10.2.2.2"}),
    ("POST", "/api/sessions", {"name": "second", "map": {}}), ("DELETE", "/api/compromised", {"ip": A})])
def test_a_save_that_fails_changes_nothing(ask, monkeypatch, fails, method, path, body):
    ask("alice", "POST", "/api/compromised", {"ip": A})
    ask("alice", "POST", "/api/excludes", {"entry": "10.1.1.1"})
    ask("alice", "POST", "/api/sessions", {"name": "first", "map": {}})
    before = files(ask.folder)

    def full(*_, **__):
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
    with monkeypatch.context() as m:
        if fails == "mkstemp":
            m.setattr("threatbridge.jsonstore.tempfile.mkstemp", full)
        else:
            m.setattr(f"threatbridge.jsonstore.os.{fails}", full)
        r = ask("bob", method, path, body, status=500)
    assert "can't be written: No space left on device. Nothing was changed." in r["error"]
    assert files(ask.folder) == before                                   # no part of a file left behind either
    ask("bob", method, path, body)
    assert logged(ask)[0][0] == "bob"


def test_a_save_is_on_the_disk_before_it_takes_the_old_ones_place(ask, monkeypatch):
    ask("alice", "POST", "/api/excludes", {"entry": "10.1.1.1"})
    done, fsync, replace = [], os.fsync, os.replace

    def synced(fd):
        done.append(("sync", os.readlink(f"/proc/self/fd/{fd}")))
        fsync(fd)

    def replaced(a, b):
        done.append(("replace", a))
        replace(a, b)
    monkeypatch.setattr("threatbridge.jsonstore.os.fsync", synced)
    monkeypatch.setattr("threatbridge.jsonstore.os.replace", replaced)
    ask("alice", "POST", "/api/excludes", {"entry": "10.2.2.2"})
    [(_, first), (_, moved), (_, last)] = done
    assert [what for what, _ in done] == ["sync", "replace", "sync"] and first == moved and last == str(ask.folder)


def test_two_first_saves_of_one_name(tmp_path):
    """One of them is told that the name is taken (before: both were told theirs was saved)."""
    for n in range(20):
        stores = [SessionStore(str(tmp_path / "s")) for _ in range(4)]

        def save(i):
            try:
                stores[i].save(f"map {n}", {"from": i})
                return i
            except Conflict:
                return None
        with ThreadPoolExecutor(4) as pool:
            [won] = [i for i in pool.map(save, range(4)) if i is not None]
        assert stores[0].get(f"map {n}")["map"] == {"from": won}


def test_a_map_saved_again_meanwhile_is_not_replaced_or_deleted_unseen(ask):
    seen = ask("alice", "POST", "/api/sessions", {"name": "case", "map": {"n": 1}})
    os.utime(ask.folder / "s" / SessionStore("")._file("case"), (T, T))
    [seen] = ask("alice", "GET", "/api/sessions")["sessions"]
    r = ask("bob", "POST", "/api/sessions", {"name": "case", "map": {"n": 2}}, status=409)
    assert r["there"] == seen == {"name": "case", "saved": "2024-05-01T12:00:00.000Z", "by": "alice"}
    now = ask("bob", "POST", "/api/sessions", {"name": "case", "map": {"n": 2}, "replaces": seen["saved"]})
    was = json.loads((ask.folder / "changes.jsonl").read_text().splitlines()[-1])["was"]
    assert (was["name"], was["by"], was["saved"]) == ("case", "alice", seen["saved"])
    r = ask("alice", "POST", "/api/sessions", {"name": "case", "map": {"n": 3}, "replaces": seen["saved"]}, status=409)
    assert r["error"] == "the map 'case' has been saved again since" and r["there"]["by"] == "bob"
    r = ask("alice", "DELETE", "/api/sessions", {"name": "case", "saved": seen["saved"]}, status=409)
    assert r["there"]["saved"] == now["saved"]
    assert ask(None, "GET", "/api/sessions?name=case")["map"] == {"n": 2}
    ask("alice", "DELETE", "/api/sessions", {"name": "case", "saved": now["saved"]})
    ask("alice", "DELETE", "/api/sessions", {"name": "case", "saved": now["saved"]}, status=404)
    ask("alice", "POST", "/api/sessions", {"name": "case", "map": {}, "replaces": now["saved"]})     # deleted since: a new one


# ---- limits ----------------------------------------------------------------------------------

@pytest.mark.parametrize("letter", ["é", "漢", "🦊"])
def test_a_name_of_a_hundred_letters_of_any_script(ask, letter):
    names = [letter * 100, letter * 99 + "x", letter * 99 + "y"]
    for name in names:
        ask("alice", "POST", "/api/sessions", {"name": name, "map": {"of": name}})
    ask("alice", "POST", "/api/sessions", {"name": names[0], "map": {}}, status=409)
    assert {s["name"] for s in ask(None, "GET", "/api/sessions")["sessions"]} == set(names)
    for name in names:
        assert ask.client.get("/api/sessions", query_string={"name": name}).get_json()["map"] == {"of": name}
    ask("alice", "DELETE", "/api/sessions", {"name": names[1]})
    assert {s["name"] for s in ask(None, "GET", "/api/sessions")["sessions"]} == {names[0], names[2]}
    [first, _] = [f for f in os.listdir(ask.folder / "s") if f.endswith(".json")]
    (ask.folder / "s" / ("~" + "0" * 64 + ".json")).write_bytes((ask.folder / "s" / first).read_bytes())     # not its own name
    (ask.folder / "s" / ("~" + "1" * 64 + ".json")).write_text("{")
    assert len(ask(None, "GET", "/api/sessions")["sessions"]) == 2


def test_a_map_nested_too_deep(ask):
    def nested(n):
        return {"a": nested(n - 1)} if n > 1 else {}
    assert ask(None, "POST", "/api/sessions", {"name": "deep", "map": nested(50)})["name"] == "deep"
    r = ask(None, "POST", "/api/sessions", {"name": "deeper", "map": nested(51)}, status=400)
    assert r["error"] == "the map is nested more than 50 deep"
    lists = {"a": json.loads("[" * 60 + "]" * 60)}
    ask(None, "POST", "/api/sessions", {"name": "deeper", "map": lists}, status=400)
    ask(None, "GET", "/api/sessions?name=deep")


def test_the_exclude_list_has_an_end(tmp_path, monkeypatch):
    monkeypatch.setattr(excludes_mod, "MAX_EXCLUDES", 2)
    store = ExcludeStore(str(tmp_path / "x.json"))
    store.add("10.0.0.1")
    store.add("10.0.0.2")
    store.add("10.0.0.2")
    with pytest.raises(ValidationError, match="the exclude list has 2 entries, the most it can hold: remove some first"):
        store.add("10.0.0.3")
    store.remove("10.0.0.1")
    assert store.add("10.0.0.3") == ["10.0.0.2", "10.0.0.3"]


def test_a_request_larger_than_any_honest_one(ask):
    body = json.dumps({"entry": "x" * limits.MAX_BODY})
    r = ask.client.post("/api/excludes", data=body, headers=WRITE)
    assert (r.status_code, r.get_json()["error"]) == (413, "the request is larger than 16 MB")


def test_every_error_is_json(ask, monkeypatch):
    plain = FlaskClient(ask.client.application, Response)                # these aren't in the API's document
    assert (plain.get("/api/nothing").get_json(), plain.patch("/api/excludes", headers=WRITE).get_json()) == \
        ({"error": "The requested URL was not found on the server. If you entered the URL manually please check your spelling and "
                   "try again."}, {"error": "The method is not allowed for the requested URL."})
    monkeypatch.setitem(ask.client.application.view_functions, "shared.excludes", lambda: 1 / 0)
    ask.client.application.config["PROPAGATE_EXCEPTIONS"] = False
    r = plain.get("/api/excludes")
    assert (r.status_code, r.get_json()) == (500, {"error": "the server failed; its log says how"})


def test_an_unreadable_store_error_is_kept_apart(tmp_path):
    (tmp_path / "x.json").write_text("[" * 100_000)
    with pytest.raises(StoreError, match="is not valid JSON"):
        ExcludeStore(str(tmp_path / "x.json")).list()


# ---- as shipped: gunicorn, mutual TLS and certificates --------------------------------------------

def make_certs(folder, *args, fails=False):
    r = subprocess.run([os.path.join(ROOT, "scripts", "make-certs.sh"), *args], capture_output=True, text=True,
                       env={**os.environ, "CERT_DIR": str(folder), "P12_PASS": "test"})
    assert (r.returncode != 0) == fails, r.stderr
    return r.stderr


@pytest.mark.parametrize("name", ["ca", "server", "CA", "Server"])
def test_a_client_cant_take_the_name_of_the_authority_or_the_server(tmp_path, name):
    make_certs(tmp_path, "ca")
    make_certs(tmp_path, "server", "localhost")
    before = files(tmp_path)
    assert f"'{name}' is the name of" in make_certs(tmp_path, "client", name, fails=True)
    assert files(tmp_path) == before
    make_certs(tmp_path, "client", "carol")


def test_the_service_as_shipped(tmp_path):
    """Two analysts over mutual TLS: their names, the server's log, a long address, and a body that is too big."""
    certs = tmp_path / "certs"
    make_certs(certs, "ca")
    make_certs(certs, "server", "localhost")
    contexts = {}
    for who in ("alice", "bob"):
        make_certs(certs, "client", who)
        subprocess.run(["openssl", "pkcs12", "-in", certs / f"{who}.p12", "-nodes", "-passin", "pass:test", "-out", certs / f"{who}.pem"],
                       check=True, capture_output=True)
        contexts[who] = ssl.create_default_context(cafile=str(certs / "ca.crt"))
        contexts[who].load_cert_chain(str(certs / f"{who}.pem"))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith("TB_")}
    env.update(TB_BACKEND="demo", TB_PORT=str(port), TB_WORK_DIR=str(tmp_path / "data"), TB_LIVE_DNS="false", TB_WORKERS="2",
               TB_TLS_CERT=str(certs / "server.crt"), TB_TLS_KEY=str(certs / "server.key"), TB_TLS_CLIENT_CA=str(certs / "ca.crt"))
    with open(tmp_path / "log", "wb") as log:
        server = subprocess.Popen([sys.executable, "-m", "gunicorn", "-c", "gunicorn.conf.py"], cwd=ROOT, env=env, stdout=log,
                                  stderr=subprocess.STDOUT)

    def ask(who, method, path, body=None, chunks=None):
        conn = http.client.HTTPSConnection("localhost", port, context=contexts[who], timeout=20)
        try:
            conn.request(method, path, body=chunks or (body and json.dumps(body)), headers=WRITE, encode_chunked=bool(chunks))
            r = conn.getresponse()
            return r.status, json.loads(r.read())
        finally:
            conn.close()
    try:
        for _ in range(150):
            assert server.poll() is None, (tmp_path / "log").read_text()
            try:
                if ask("alice", "GET", "/healthz")[0] == 200:
                    break
            except OSError:
                time.sleep(0.2)
        assert ask("alice", "POST", "/api/compromised", {"ip": A})[0] == 200
        assert ask("bob", "POST", "/api/excludes", {"entry": "10.9.9.9"})[0] == 200
        assert ask("bob", "GET", "/api/compromised")[1]["marked"][0]["by"] == "alice"
        assert [c["by"] for c in ask("alice", "GET", "/api/changes")[1]["changes"]] == ["bob", "alice"]
        assert ask("alice", "GET", "/api/neighbors?ip=10.0.0.5&ts=2024-05-01T12:00:00Z&filter=" + "%20" * 499 + "SMB")[0] == 400
        assert ask("alice", "GET", "/api/filter?filter=" + "%20" * 497 + "SMB&more=" + "y" * 6000)[1] == {"filter": "SMB"}
        assert ask("alice", "POST", "/api/neighbors", {"ip": A, "ts": "2024-05-01T12:00:00Z", "filters": ["NOT DNS"] * 20})[0] == 200
        assert ask("alice", "POST", "/api/excludes", chunks=(b"x" * 2**20 for _ in range(17))) == \
            (413, {"error": "the request is larger than 16 MB"})
        assert ask("alice", "GET", "/healthz")[0] == 200
    finally:
        server.terminate()
        server.wait(40)
    said = (tmp_path / "log").read_text()
    assert "marks, excludes and saved maps are kept in" in said
    assert f"[INFO] alice: marked compromised {A}\n" in said and "[INFO] bob: excluded 10.9.9.9\n" in said
