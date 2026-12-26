"""The evidence files' SHA-256 for the report (item 9, D31): hashed when asked, in the
background, kept until a file changes."""
import hashlib
import os
import time

from evidence import ACK, SYN, tcp, write_pcap
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, DemoBackend
from threatbridge.config import Config

T = 1_714_564_800.0


def until_done(client):
    for _ in range(200):
        r = client.get("/api/evidence").get_json()
        if r["done"]:
            return r
        time.sleep(0.02)
    raise AssertionError("hashing never finished")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def test_the_evidence_files_and_their_digests(tmp_path, monkeypatch):
    from threatbridge import hashing
    monkeypatch.setattr(hashing, "CHUNK", 64)              # several reads per file
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T, tcp("10.0.0.5", "10.0.0.9", 50000, 445, SYN)),
                                (T + 0.001, tcp("10.0.0.9", "10.0.0.5", 445, 50000, SYN | ACK))])
    (d / "dhcpd.leases").write_text("lease 10.0.0.5 {\n  starts 3 2024/05/01 08:00:00;\n"
                                    "  hardware ethernet 00:11:22:33:44:55;\n}\n")
    hosts = tmp_path / "hosts"
    hosts.write_text("10.0.0.9 fs01\n")
    cfg = Config(backend="case", case_paths=[str(d)], hosts_file=str(hosts), live_dns=False,
                 compromised_file=str(tmp_path / "c.json"), exclude_file=str(tmp_path / "ex.json"))
    client = create_app(cfg, CaseBackend(cfg)).test_client()
    r = until_done(client)
    paths = [str(d / "cap.pcap"), str(d / "dhcpd.leases"), str(hosts)]
    assert [f["path"] for f in r["files"]] == sorted(paths)
    assert all(f["state"] == "unchanged" and f["sha256"] == sha(f["path"]) for f in r["files"])
    assert r["total"] == r["hashed"] == sum(os.path.getsize(p) for p in paths)
    assert r["settings"] == {"TB_DHCP_TIMEZONE": "UTC", "TB_LOGON_TOLERANCE": "2m"}
    assert r["files"][0]["modified"].endswith("Z")
    # Asked again while nothing changed: the same digests, not hashed again.
    assert client.get("/api/evidence").get_json() == r
    # A file changed since the case was built: hashed again, its digest of what it holds now.
    with open(d / "dhcpd.leases", "a") as fh:
        fh.write("# edited\n")
    os.utime(d / "dhcpd.leases", ns=(time.time_ns(), time.time_ns() + 10**9))
    r = until_done(client)
    changed = {f["path"]: f for f in r["files"]}[str(d / "dhcpd.leases")]
    assert changed["state"] == "changed" and changed["sha256"] == sha(d / "dhcpd.leases")
    assert changed["size"] == os.path.getsize(d / "dhcpd.leases")
    # A file gone: missing, without a digest.
    os.remove(hosts)
    r = until_done(client)
    gone = {f["path"]: f for f in r["files"]}[str(hosts)]
    assert (gone["state"], gone["sha256"], gone["size"]) == ("missing", None, len("10.0.0.9 fs01\n"))


def test_a_file_that_can_t_be_read_stops_no_other(tmp_path):
    from threatbridge import hashing
    folder, one, two = tmp_path / "a-folder", tmp_path / "b", tmp_path / "c"
    folder.mkdir()                                         # opening it fails
    one.write_text("one")
    two.write_text("two")
    os.utime(two, ns=(0, 1_714_564_800_123_000_000))
    manifest = [(str(tmp_path / "gone"), 7, 0), (str(folder), 0, 0), (str(one), 3, 0), (str(two), 3, 1_714_564_800_123_000_000),
                ("setting X=a=b", 0, 0)]
    h = hashing.Hashing(manifest)
    assert h.thread.daemon                                 # it keeps no server from stopping
    assert (h.report()["done"], h.report()["left"], h.report()["hashed"]) == (False, None, 0)
    h.start().thread.join(10)
    r = h.report()
    assert r["done"] and r["settings"] == {"X": "a=b"} and [f["state"] for f in r["files"]] == ["missing", "missing", "changed", "unchanged"]
    assert [f["sha256"] for f in r["files"]] == [None, None, sha(one), sha(two)]
    assert r["files"][3]["modified"] == "2024-05-01T12:00:00.123Z"                 # UTC, whatever the server's own time


def test_how_long_the_hashing_still_takes(tmp_path, monkeypatch):
    from threatbridge import hashing
    (tmp_path / "a").write_bytes(b"x" * 400)
    clock = [100.0]
    monkeypatch.setattr(hashing.time, "monotonic", lambda: clock[0])
    h = hashing.Hashing([(str(tmp_path / "a"), 400, 0)])
    left = []
    for clock[0], h.hashed in ((100.5, 100), (101, 0), (101, 100), (106, 300), (108, 500)):
        left.append(h.report()["left"])
    assert left == [None, None, 3.0, 2.0, 0.0]       # too soon, nothing read, 100 a second, 50 a second, a file that grew


def test_a_case_given_flows_has_no_files(tmp_path):
    from threatbridge.model import Flow
    cfg = Config(backend="case", live_dns=False, compromised_file=str(tmp_path / "c.json"))
    flows = [Flow("10.0.0.5", "10.0.0.9", 50000, 445, "tcp", T, T + 1, 2, 120, "x", "smb")]
    client = create_app(cfg, CaseBackend(cfg, flows=flows)).test_client()
    assert until_done(client) == {"done": True, "hashed": 0, "total": 0, "left": 0.0, "files": [], "settings": {}}


def test_evidence_needs_the_case_backend(tmp_path):
    cfg = Config(backend="demo", live_dns=False, compromised_file=str(tmp_path / "c.json"))
    assert create_app(cfg, DemoBackend(cfg)).test_client().get("/api/evidence").status_code == 501


def test_how_long_hashing_would_take(tmp_path):
    """The report asks first when hashing is projected to take more than 5 minutes (D37): the
    estimate from reading and hashing a sample of the largest file."""
    from threatbridge import hashing
    d = tmp_path / "case"
    d.mkdir()
    write_pcap(d / "cap.pcap", [(T + i, tcp("10.0.0.5", "10.0.0.9", 50000 + i, 445, SYN)) for i in range(50)])
    (d / "dhcpd.leases").write_text("lease 10.0.0.5 {\n  starts 3 2024/05/01 08:00:00;\n"
                                    "  hardware ethernet 00:11:22:33:44:55;\n}\n")
    manifest = [(str(d / "cap.pcap"), 0, 0), (str(d / "dhcpd.leases"), 0, 0), ("setting TB_DHCP_TIMEZONE=UTC", 0, 0)]
    total = os.path.getsize(d / "cap.pcap") + os.path.getsize(d / "dhcpd.leases")
    ticks = iter([0.0, 2.0])
    assert hashing.estimate(manifest, sample=64, clock=lambda: next(ticks)) == {"total": total, "seconds": total * 2 / 64}
    assert hashing.estimate([("setting X=1", 0, 0), (str(d / "gone"), 0, 0)]) == {"total": 0, "seconds": 0.0}
    # Its largest file is the sample, read to its end when it is smaller than one; the clock starts anywhere.
    ticks = iter([5.0, 6.0])
    assert hashing.estimate(manifest[::-1], clock=lambda: next(ticks)) == \
        {"total": total, "seconds": total / os.path.getsize(d / "cap.pcap")}
    folder = tmp_path / "folder"                           # one that can't be opened: no estimate
    folder.mkdir()
    size = os.path.getsize(folder)
    assert hashing.estimate([(str(folder), 0, 0)]) == {"total": size, "seconds": 0.0}
    cfg = Config(backend="case", case_paths=[str(d)], live_dns=False, compromised_file=str(tmp_path / "c.json"),
                 exclude_file=str(tmp_path / "ex.json"))
    client = create_app(cfg, CaseBackend(cfg)).test_client()
    est = client.get("/api/evidence/estimate").get_json()
    assert est["total"] == total and est["seconds"] >= 0
    report = until_done(client)
    assert report["left"] == 0.0
    assert client.get("/api/evidence/estimate").get_json() == {"total": total, "seconds": 0.0}    # known
    demo_cfg = Config(backend="demo", live_dns=False, compromised_file=str(tmp_path / "c2.json"))
    assert create_app(demo_cfg, DemoBackend(demo_cfg)).test_client().get("/api/evidence/estimate").status_code == 501
