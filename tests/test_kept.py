"""Where the analysts' own work is kept: marks, excludes and saved maps, apart for every case (D54)."""
import json
import logging
import os

import pytest

from rawbytes import T, session
from test_unread import frames
import rawbytes
from threatbridge.app import create_app
from threatbridge.config import Config
from threatbridge.model import SourceError

WRITE = {"X-ThreatBridge": "1"}
A, B, C = "10.0.0.5", "10.0.0.9", "10.0.0.20"
MAP = {"name": "first", "map": {"version": 2}}


def capture(path, *ends):
    """A capture of one session per (source, destination)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rawbytes.pcap(path, [p for i, (a, b) in enumerate(ends) for p in frames(session(a, b, 50000 + i, 445, T + i))])
    return path


@pytest.fixture
def start(tmp_path, monkeypatch):
    """Start a server on case files, from one folder; returns its client."""
    here = tmp_path / "work"
    here.mkdir()
    monkeypatch.chdir(here)

    def start(*evidence, backend="case", **settings):
        return create_app(Config(backend=backend, case_paths=[str(p) for p in evidence], live_dns=False,
                                 read_workers=1, **settings)).test_client()
    start.here = here
    return start


def work_on(client, ip=A):
    """A mark, an exclude and a saved map."""
    for path, body in (("compromised", {"ip": ip}), ("excludes", {"entry": "10.9.9.9"}), ("sessions", MAP)):
        assert client.post("/api/" + path, json=body, headers=WRITE).status_code == 200


def kept(client):
    """(marked hosts, excludes, saved maps)."""
    return ([h["ip"] for h in client.get("/api/compromised").get_json()["hosts"]],
            client.get("/api/excludes").get_json()["entries"],
            [m["name"] for m in client.get("/api/sessions").get_json()["sessions"]])


NOTHING, ALL = ([], [], []), ([A], ["10.9.9.9"], ["first"])


def everything(folder):
    return sorted(os.path.relpath(os.path.join(d, f), folder) for d, _, names in os.walk(folder) for f in names)


def test_the_next_case_has_none_of_the_last_ones_work(tmp_path, start):
    one, two = capture(tmp_path / "one/a.pcap", (A, B)), capture(tmp_path / "two/a.pcap", (A, B), (A, C))
    first = start(one.parent, case_db="one.db")
    work_on(first)
    assert kept(first) == ALL
    assert kept(start(two.parent, case_db="two.db")) == NOTHING
    assert kept(start(one.parent, case_db="one.db")) == ALL          # its own is there still
    assert [f for f in everything(start.here) if "sessions" not in f and not f.endswith(".lock")] == [
        "one.db", "one.db.work/changes.jsonl", "one.db.work/compromised.json", "one.db.work/exclude.json", "two.db"]


def test_without_a_database_it_goes_with_the_evidence(tmp_path, start):
    one, two = capture(tmp_path / "one/a.pcap", (A, B)), capture(tmp_path / "two/a.pcap", (A, B), (A, C))
    first = start(one.parent)
    assert kept(first) == NOTHING and everything(start.here) == []   # looking leaves nothing behind
    work_on(first)
    folder, = os.listdir(start.here)
    assert folder.startswith("threatbridge-") and folder.endswith(".db.work")
    assert kept(start(one.parent)) == ALL
    assert kept(start(two.parent)) == NOTHING
    # Naming the database it would have had keeps it, also when evidence is added.
    named = folder[:-len(".work")]
    assert kept(start(one.parent, case_db=named)) == ALL
    capture(tmp_path / "one/b.pcap", (B, C))
    assert kept(start(one.parent)) == NOTHING
    assert kept(start(one.parent, case_db=named)) == ALL


def test_work_is_kept_and_looked_for_in_the_work_folder(tmp_path, start, caplog):
    caplog.set_level(logging.INFO)
    one, there = capture(tmp_path / "one/a.pcap", (A, B)), tmp_path / "els[e]where"
    there.mkdir()
    work_on(start(backend="demo", work_dir=str(there)))
    assert os.listdir(there) == ["threatbridge-demo.work"] and everything(start.here) == []
    work_on(start(one.parent, work_dir=str(there)))
    folder, = set(os.listdir(there)) - {"threatbridge-demo.work"}
    assert f"\nStart with --db {there / folder[:-len('.work')]} to keep them" in caplog.text
    # With evidence added: where the work was, and what of it can still be read.
    (there / folder / "compromised.json").write_text("{ cut")
    capture(tmp_path / "one/b.pcap", (B, C))
    caplog.clear()
    start(one.parent, work_dir=str(there))
    assert f"start with\n  --db {there / folder[:-len('.work')]} (can't be read, 1 exclude, 1 saved map, " in caplog.text


def test_a_case_moved_with_its_folder_keeps_its_work(tmp_path, start):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    work_on(start(one.parent, case_db=str(tmp_path / "work/case.db")))
    (tmp_path / "work").rename(tmp_path / "elsewhere")
    assert kept(start(one.parent, case_db=str(tmp_path / "elsewhere/case.db"))) == ALL


def test_a_database_with_another_cases_work_is_refused(tmp_path, start):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    for i in range(3):
        capture(tmp_path / f"one/more{i}.pcap", *[(A, C)] * (i + 2))
    two = capture(tmp_path / "two/b.pcap", (A, B), (A, C), (B, C))
    client = start(one.parent, case_db="case.db")
    assert client.post("/api/excludes", json={"entry": "10.9.9.9"}, headers=WRITE).status_code == 200
    before = (start.here / "case.db").read_bytes()
    with pytest.raises(SourceError) as e:
        start(two.parent, case_db="case.db")
    said = str(e.value)
    assert "case.db holds another case: of the 4 evidence file(s) it was made from, 0 are here" in said
    assert "1 exclude" in said and "--db" in said and os.path.join("case.db.work") in said
    assert (start.here / "case.db").read_bytes() == before
    # So is one that shares a file with it only by chance.
    chance = tmp_path / "three"
    capture(chance / "more0.pcap", (A, C), (A, C))
    for i in range(3):
        capture(chance / f"own{i}.pcap", *[(B, C)] * (i + 5))
    assert os.path.getsize(chance / "more0.pcap") == os.path.getsize(tmp_path / "one/more0.pcap")
    with pytest.raises(SourceError, match=r"of the 4 evidence file\(s\) it was made from, 1 is here"):
        start(chance, case_db="case.db")
    # The same case with evidence added, taken away, or in another place isn't.
    for i in range(8):
        capture(tmp_path / f"one/new{i}.pcap", *[(B, C)] * (i + 9))
    assert kept(start(one.parent, case_db="case.db"))[1] == ["10.9.9.9"]
    (tmp_path / "one").rename(tmp_path / "moved")
    assert kept(start(tmp_path / "moved/a.pcap", case_db="case.db"))[1] == ["10.9.9.9"]
    # Nor is any case once the database is gone, or when nothing was kept of the one it held.
    os.remove("case.db")
    assert kept(start(two.parent, case_db="case.db"))[1] == ["10.9.9.9"]
    assert kept(start(one.parent if one.exists() else tmp_path / "moved", case_db="scratch.db")) == NOTHING
    assert kept(start(two.parent, case_db="scratch.db")) == NOTHING


def test_a_foreign_or_older_database_file_is_no_other_case(tmp_path, start):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    work_on(start(one.parent, case_db="case.db"))
    (start.here / "case.db").write_bytes(b"")
    assert kept(start(one.parent, case_db="case.db")) == ALL


def test_files_from_before_are_named_and_not_loaded(tmp_path, start, caplog):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    (start.here / "compromised.json").write_text(json.dumps({"hosts": [{"ip": C, "time": None, "note": ""}], "flows": []}))
    (start.here / "exclude.json").write_text(json.dumps({"entries": []}))          # nothing in it: nothing to say
    work_on(start(backend="elastic"), B)                                            # Security Onion mode uses them still
    assert kept(start(backend="elastic")) == ([C, B], ["10.9.9.9"], ["first"])
    caplog.clear()
    caplog.set_level(logging.WARNING)
    assert kept(start(one.parent, case_db="case.db")) == NOTHING
    said, = [r.getMessage() for r in caplog.records if "not used" in r.getMessage()]
    for part in (str(start.here / "compromised.json") + " (2 marks)", str(start.here / "exclude.json") + " (1 exclude)",
                 str(start.here / "sessions") + " (1 saved map)", str(start.here / "case.db.work")):
        assert part in said
    assert str(start.here / "changes.jsonl") + " (3 logged changes)" in said
    for name in ("compromised.json", "changes.jsonl", "sessions"):                  # as the message says to
        os.makedirs("case.db.work", exist_ok=True)
        os.rename(name, os.path.join("case.db.work", name))
    (start.here / "exclude.json").write_text("{ cut")
    caplog.clear()
    assert kept(start(one.parent, case_db="case.db")) == ([C, B], [], ["first"])
    said, = [r.getMessage() for r in caplog.records if "not used" in r.getMessage()]
    assert "exclude.json (can't be read)" in said and "compromised" not in said
    os.remove("exclude.json")
    caplog.clear()
    start(one.parent, case_db="case.db")
    assert not [r for r in caplog.records if "not used" in r.getMessage()]


def test_the_start_says_what_is_kept_and_where(tmp_path, start, caplog):
    caplog.set_level(logging.INFO)

    def said():
        lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("marks, excludes and saved maps")]
        caplog.clear()
        return lines
    one = capture(tmp_path / "one/a.pcap", (A, B))
    client = start(one.parent, case_db="case.db")
    assert said() == [f"marks, excludes and saved maps are kept in {start.here / 'case.db.work'}: none yet"]
    work_on(client)
    start(one.parent, case_db="case.db")
    assert said() == [f"marks, excludes and saved maps are kept in {start.here / 'case.db.work'}: "
                      "1 mark, 1 exclude, 1 saved map, 3 logged changes"]
    work_on(start(one.parent))
    folder, = [f for f in os.listdir(start.here) if f.startswith("threatbridge-")]
    caplog.clear()
    capture(tmp_path / "one/b.pcap", (B, C))                 # evidence added, and no database named: where the rest is
    start(one.parent)
    line, = said()
    assert "none yet" in line and f"--db {folder[:-len('.work')]}" in line


def test_nothing_is_written_among_the_evidence(tmp_path, start, monkeypatch, caplog):
    capture(tmp_path / "one/a.pcap", (A, B))
    (tmp_path / "one/sub").mkdir()
    for folder in ("one", "one/sub"):
        monkeypatch.chdir(tmp_path / folder)
        with pytest.raises(SourceError, match="--db"):
            start(tmp_path / "one")
    os.symlink(tmp_path / "one", tmp_path / "link")
    monkeypatch.chdir(tmp_path / "one")
    with pytest.raises(SourceError, match="--db"):
        start(tmp_path / "link")
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SourceError, match="--db"):
        start(tmp_path / "one", work_dir="link")
    capture(tmp_path / "two/b.pcap", (A, B))
    for first, then in (("one", "two"), ("two", "one")):                       # one folder of several is enough
        with pytest.raises(SourceError, match="--db"):
            start(tmp_path / first, tmp_path / then, work_dir="link")
    monkeypatch.chdir(tmp_path / "one")
    assert everything(tmp_path / "one") == ["a.pcap"]
    # A folder named for it, a database elsewhere, or a file as evidence is fine; a database there is the analyst's choice.
    for settings in ({"work_dir": str(tmp_path / "work")}, {"case_db": str(tmp_path / "work/case.db")}):
        work_on(start(tmp_path / "one", **settings))
        assert everything(tmp_path / "one") == ["a.pcap"]
    start(tmp_path / "one/a.pcap")
    caplog.clear()
    assert kept(start(tmp_path / "one", case_db="case.db")) == NOTHING
    assert [r for r in caplog.records if "among the evidence" in r.getMessage()]
    # Its own files there are no evidence, and aren't asked about.
    work_on(start(tmp_path / "one", case_db="case.db"))
    again = start(tmp_path / "one", case_db="case.db")
    assert kept(again) == ALL
    assert again.get("/api/config").get_json()["case"]["unread"]["total"] == 0


def test_settings_that_name_a_file_go_first(tmp_path, start, caplog):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    named = {"exclude_file": str(tmp_path / "x/e.json"), "compromised_file": str(tmp_path / "x/c.json"),
             "sessions_dir": str(tmp_path / "x/maps")}
    (start.here / "exclude.json").write_text(json.dumps({"entries": ["10.1.1.1"]}))
    work_on(start(one.parent, case_db="case.db", **named))
    assert kept(start(one.parent, case_db="case.db", **named)) == ALL
    assert {f.split(os.sep)[0] for f in everything(tmp_path / "x")} == {"e.json", "e.json.lock", "c.json", "c.json.lock", "maps",
                                                                         "changes.jsonl"}
    caplog.clear()
    assert kept(start(one.parent, case_db="case.db", exclude_file=named["exclude_file"])) == ([], ["10.9.9.9"], [])
    assert not [r for r in caplog.records if "not used" in r.getMessage()]           # the setting says what is
    # The log is beside the marks, so it isn't an unused one from before either.
    here = {"exclude_file": named["exclude_file"], "compromised_file": "compromised.json"}
    work_on(start(one.parent, case_db="case.db", **here), C)
    caplog.clear()
    start(one.parent, case_db="case.db", **here)
    assert (start.here / "changes.jsonl").exists() and not [r for r in caplog.records if "not used" in r.getMessage()]


def test_the_demo_and_security_onion_are_apart_too(start):
    work_on(start(backend="demo"))
    assert kept(start(backend="demo")) == ALL
    assert kept(start(backend="elastic")) == NOTHING
    assert kept(start(backend="demo", case_db="case.db")) == ALL     # TB_CASE_DB is another case's
    work_on(start(backend="elastic", work_dir="data"), B)
    assert [f for f in everything(start.here / "data") if not f.endswith(".lock") and "sessions" not in f] == [
        "changes.jsonl", "compromised.json", "exclude.json"]


def test_every_case_file_a_server_reads_is_ignored_by_git(start, tmp_path):
    """A case's work must not end up in a commit when a server is started from the repository."""
    ignored = open(os.path.join(os.path.dirname(__file__), "..", ".gitignore")).read().split()
    assert {"*.db", "*.db.lock", "*.db.new", "*.db.work/", "exclude.json", "compromised.json", "sessions/"} <= set(ignored)


def test_reading_needs_no_right_to_write(tmp_path, start):
    one = capture(tmp_path / "one/a.pcap", (A, B))
    work_on(start(one.parent, case_db="case.db"))
    for name in everything(start.here / "case.db.work"):
        if name.endswith(".lock"):
            os.remove(start.here / "case.db.work" / name)
    before = everything(start.here)
    assert kept(start(one.parent, case_db="case.db")) == ALL
    assert everything(start.here) == before
