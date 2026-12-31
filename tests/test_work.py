"""D43: a search ends when it is done or nobody waits for it, and the same search is made once."""
import http.client
import json
import os
import random
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from contextlib import suppress
from datetime import datetime, timedelta, timezone

import pytest
from werkzeug.serving import make_server

from threatbridge import filters, work
from threatbridge.analysis import Mark
from threatbridge.app import create_app
from threatbridge.backends import CaseBackend, Scope
from threatbridge.compromised import parse_flow
from threatbridge.config import Config
from threatbridge.graph import build_graph
from threatbridge.model import Flow

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = 1_714_564_800.0
A, B = "10.0.0.250", "10.0.0.251"


class Client:
    """Stands for a request's client."""

    def __init__(self, patient=False):
        self.here, self.patient = True, patient
        self.ours, self.theirs = socket.socketpair()
        self.work = work.Work(self.ours, patient)

    def leave(self):
        self.theirs.close()


def ask(answers, key, search, client):
    """answers.get() in a thread of its own, for `client`: the thread, and a list for what came of it."""
    out = []

    def run():
        with work.doing(client.work):
            try:
                out.append(answers.get(key, search))
            except Exception as e:
                out.append(e)
    thread = threading.Thread(target=run)
    thread.start()
    return thread, out


def until(condition, within=5.0):
    end = time.monotonic() + within
    while not condition():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.005)


def endless(calls):
    """A search that ends only when it is stopped."""
    def search():
        calls.append(1)
        while True:
            work.check()
            time.sleep(0.001)
    return search


# ---- whether the client is still there --------------------------------------------------------

@pytest.mark.parametrize("linux", [True, False])
def test_a_client_that_left_is_noticed(monkeypatch, linux):
    if not linux:                                    # elsewhere select has no POLLRDHUP
        monkeypatch.delattr(work.select, "POLLRDHUP", raising=False)
    client = Client()
    assert not client.work.gone()
    client.theirs.sendall(b"the next request")       # still there, whatever it sends
    assert not client.work.gone()
    assert client.ours.recv(100) == b"the next request"               # which is left for the server to read
    client.leave()
    assert client.work.gone()
    client.ours.close()
    assert work.Work(client.ours).gone()


def test_reading_would_tell_over_tls_so_a_client_counts_as_there(monkeypatch):
    monkeypatch.delattr(work.select, "POLLRDHUP", raising=False)
    ours, theirs = socket.socketpair()
    with ours, ssl.create_default_context().wrap_socket(ours, server_hostname="so", do_handshake_on_connect=False) as over_tls:
        theirs.close()
        assert not work.Work(over_tls).gone()


def test_a_request_without_a_connection_is_never_gone():
    w = work.Work()
    assert not w.gone()
    with work.doing(w):
        work.check()
    work.check()                                     # nor is there anything to check outside a request


def test_work_stops_within_a_second():
    client, calls = Client(), []
    thread, out = ask(work.Answers(2), "k", endless(calls), client)
    until(lambda: calls)
    client.leave()
    thread.join(1)
    assert not thread.is_alive() and isinstance(out[0], work.Unwanted)


# ---- the same search, once ---------------------------------------------------------------------

def test_an_answer_is_kept_for_the_next_to_ask():
    answers, calls = work.Answers(2), []
    for key in ("a", "a", "b", "a", "c", "a", "b"):      # "c" makes "b" go: "a" was used later
        assert answers.get(key, lambda: calls.append(key) or key.upper()) == key.upper()
    assert calls == ["a", "b", "c", "b"]


def test_two_that_ask_at_once_share_one_search():
    answers, calls, go = work.Answers(2), [], threading.Event()

    def search():
        calls.append(1)
        go.wait(5)
        return "found"
    asked = [ask(answers, "k", search, Client()) for _ in range(4)]
    until(lambda: answers.waiting("k") == 4)
    go.set()
    for thread, _ in asked:
        thread.join(5)
    assert calls == [1] and [out for _, out in asked] == [["found"]] * 4


@pytest.mark.parametrize("leaver", [0, 1])               # the one whose thread searches, or one who waits
def test_a_search_goes_on_while_anyone_waits(leaver):
    answers, calls, clients = work.Answers(2), [], [Client(), Client()]
    found = threading.Event()

    def search():
        calls.append(1)
        while not found.is_set():
            work.check()
            time.sleep(0.001)
        return "found"
    asked = [ask(answers, "k", search, clients[0])]
    until(lambda: calls)
    asked.append(ask(answers, "k", search, clients[1]))
    until(lambda: answers.waiting("k") == 2)
    clients[leaver].leave()
    time.sleep(3 * work.LOOK_EVERY)
    found.set()
    for thread, _ in asked:
        thread.join(5)
    assert calls == [1] and asked[1 - leaver][1] == ["found"]
    assert leaver == 0 or isinstance(asked[1][1][0], work.Unwanted)      # it didn't wait for the end


def test_nobody_left_stops_the_search_for_all():
    answers, calls, clients = work.Answers(2), [], [Client(), Client(), Client()]
    asked = [ask(answers, "k", endless(calls), c) for c in clients]
    until(lambda: answers.waiting("k") == 3)
    for c in clients:
        c.leave()
    for thread, out in asked:
        thread.join(1)
        assert not thread.is_alive() and isinstance(out[0], work.Unwanted)
    assert calls == [1] and answers.waiting("k") == 0                    # and none began it anew
    assert answers.get("k", lambda: "found") == "found"                  # what was stopped isn't an answer


def test_one_who_waited_and_left_does_not_begin_the_search_anew():
    # Both leave at once: the search stops before the one who waited has looked at its own client.
    answers, calls, clients = work.Answers(2), [], [Client(), Client()]
    stop = threading.Event()

    def search():
        calls.append(1)
        stop.wait(5)
        raise work.Unwanted
    asked = [ask(answers, "k", search, c) for c in clients]
    until(lambda: answers.waiting("k") == 2)
    for c in clients:
        c.leave()
    stop.set()
    for thread, out in asked:
        thread.join(5)
        assert isinstance(out[0], work.Unwanted)
    assert calls == [1]


def test_an_error_is_told_to_all_and_not_kept():
    answers, go, calls = work.Answers(2), threading.Event(), []

    def search():
        calls.append(1)
        go.wait(5)
        raise ValueError("no such host")
    asked = [ask(answers, "k", search, Client()) for _ in range(2)]
    until(lambda: answers.waiting("k") == 2)
    go.set()
    for thread, out in asked:
        thread.join(5)
        assert str(out[0]) == "no such host"
    assert calls == [1]
    assert answers.get("k", lambda: "found") == "found"


def test_one_search_within_another():
    # A search that needs a filter's graph, which another search may be making (CaseBackend._view).
    searches, graphs, made = work.Answers(2), work.Answers(2), []

    def search():
        return graphs.get("filter", lambda: made.append(1) or "graph") + " searched"
    assert searches.get("k", search) == "graph searched"
    assert graphs.get("filter", lambda: made.append(1) or "graph") == "graph" and made == [1]
    client, calls = Client(), []
    thread, out = ask(searches, "m", lambda: graphs.get("other", endless(calls)), client)
    until(lambda: calls)
    client.leave()
    thread.join(1)
    assert isinstance(out[0], work.Unwanted)


def test_a_database_query_stops_too():
    client, conn = Client(), sqlite3.connect(":memory:")
    work.stoppable(conn)
    slow = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT count(*) FROM n"
    client.leave()
    answers = work.Answers(2)
    with work.doing(client.work), pytest.raises(work.Unwanted):
        answers.get("k", lambda: conn.execute(slow).fetchone())
    assert conn.execute("SELECT 1").fetchone() == (1,)                   # the next query is another request's
    with pytest.raises(sqlite3.OperationalError):                        # an error of its own stays one
        answers.get("k", lambda: conn.execute("SELECT nothing"))


def test_making_a_graph_stops_too():
    client = Client()
    client.leave()
    with work.doing(client.work), pytest.raises(work.Unwanted):
        build_graph([("a", "b", 1, 2)])


def test_a_search_is_another_when_anything_it_depends_on_is(tmp_path):
    backend = CaseBackend(Config(backend="case"), flows=[
        Flow(A, B, 50000, 445, "tcp", T, T + 1, 4, 400, "x"), Flow(A, B, 50001, 80, "tcp", T + 5, T + 6, 4, 400, "x"),
        Flow(B, "10.0.0.9", 50002, 445, "tcp", T + 9, T + 10, 4, 400, "x")])
    marked = parse_flow({"src": A, "dst": B, "start": "2024-05-01T12:00:05.000Z", "sport": 50001, "dport": 80, "proto": "tcp"})
    hour, end = timedelta(hours=1), "10.0.0.9"

    def ask(a=A, tb=None, window=hour, hops=6, exclude=(), bounds=(None, None), flt="dport 445", marked=(), marks=None):
        scope = Scope(filters.parse(flt), marked)
        return json.dumps(backend.paths_between(a, end, None, tb, window, hops, list(exclude), bounds, 10, scope, marks))
    first = ask()
    assert ask() == first and backend._searches.waiting() == 0
    kept = len(backend._searches)
    early = datetime.fromtimestamp(T, timezone.utc)
    others = [dict(a=B), dict(tb=early), dict(window=2 * hour), dict(hops=1), dict(exclude=[B]), dict(bounds=(None, early)),
              dict(flt="dport 80"), dict(marked=[marked]), dict(marks={B: Mark(early.timestamp(), None)})]
    backend._searches.keep = 50
    for n, other in enumerate(others, 1):
        ask(**other)
        assert len(backend._searches) == kept + n, other
    assert ask(marks={}) == first and len(backend._searches) == kept + len(others) + 1


# ---- a search that would take very long asks first (D37) ----------------------------------------

def test_long_work_asks_first(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(work.time, "monotonic", lambda: now[0])
    asked, told = work.Work(), work.Work(patient=True)
    for w in (asked, told):
        with work.doing(w):
            work.project(0, 100)                     # nothing to go by yet
            now[0] += 9
            work.project(1, 100)                     # 15 minutes at this rate, but it is early to tell
    now[0] += 1
    with work.doing(asked), pytest.raises(work.TooLong) as e:
        work.project(2, 100)
    assert e.value.seconds == pytest.approx(19 * 50)
    with work.doing(told):
        work.project(2, 100)
    with work.doing(asked):
        work.project(7, 100)                         # 4 min 31 s: no question
    work.project(1, 10 ** 9)                         # outside a request


# ---- through the server ------------------------------------------------------------------------

def hard_case():
    """Twelve hosts all talking, and a target reached half a day after anyone could have been: 20 hops
    are a search of minutes."""
    r = random.Random(12)
    names = [f"10.0.0.{i}" for i in range(1, 11)]
    flows = []
    for i in range(20000):
        src, dst = r.sample(names, 2)
        t = T + r.uniform(0, 86400)
        flows.append(Flow(src, dst, 40000 + i % 20000, 445, "tcp", t, t + 1, 4, 400, "case"))
    flows.append(Flow(A, names[0], 50000, 445, "tcp", T + 5, T + 6, 4, 400, "case"))
    flows.append(Flow(names[0], B, 50000, 445, "tcp", T + 86400 + 1800, T + 86400 + 1801, 4, 400, "case"))
    return flows


HARD = f"/api/paths?src={A}&dst={B}&window=20m&hops=20"


def get(port, path, timeout=5, context=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context) if context else \
        http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("GET", path)
    return conn


@pytest.fixture
def served(tmp_path):
    cfg = Config(backend="case", exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                 sessions_dir=str(tmp_path / "s"), live_dns=False)
    backend = CaseBackend(cfg, flows=hard_case())
    server = make_server("127.0.0.1", 0, create_app(cfg, backend), threaded=True)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server.server_port, backend
    server.shutdown()
    thread.join(5)
    server.server_close()


def test_cancel_stops_the_servers_search_within_a_second(served, caplog):
    port, backend = served
    caplog.set_level("INFO")
    conn = get(port, HARD)
    until(lambda: backend.searching() == 1)
    time.sleep(0.3)
    assert backend.searching() == 1                                      # it is a long one
    conn.close()
    until(lambda: backend.searching() == 0, within=1)
    until(lambda: "nobody waits" in caplog.text, within=1)


def test_other_requests_are_answered_during_a_search(served):
    port, backend = served
    searches = [get(port, HARD), get(port, HARD.replace("20m", "19m"))]
    until(lambda: backend.searching() == 2)
    for path in ("/healthz", "/api/config", "/api/neighbors?ip=10.0.0.1&window=24h&ts=2024-05-02T00:00:00Z&direction=in",
                 "/api/flows?src=10.0.0.1&dst=10.0.0.2&from=2024-05-01T00:00:00Z&to=2024-05-03T00:00:00Z&limit=50",
                 "/api/paths?src=10.0.0.1&dst=10.0.0.2&hops=2"):
        started = time.monotonic()
        with get(port, path).getresponse() as r:
            assert r.status == 200 and json.loads(r.read())
        assert time.monotonic() - started < 2, path
    for conn in searches:
        conn.close()
    until(lambda: backend.searching() == 0, within=2)


def test_threads_take_short_turns(served):
    assert sys.getswitchinterval() == pytest.approx(work.TURN)


def test_the_same_search_from_two_analysts_is_made_once(served):
    port, backend = served
    first, second = get(port, HARD), get(port, HARD)
    until(lambda: backend.waiting() == 2)
    assert backend.searching() == 1
    first.close()
    time.sleep(0.5)
    assert backend.searching() == 1                                      # the second still waits
    second.close()
    until(lambda: backend.searching() == 0, within=1)


def test_a_search_projected_to_take_too_long_says_how_long(tmp_path, monkeypatch):
    cfg = Config(backend="case", exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                 sessions_dir=str(tmp_path / "s"), live_dns=False)
    client = create_app(cfg, CaseBackend(cfg, flows=hard_case()[:2000])).test_client()
    for i in range(1, 5):
        client.post("/api/compromised", json={"ip": f"10.0.0.{i}"}, headers={"X-ThreatBridge": "1"})
    monkeypatch.setattr(work, "JUDGE_AFTER", 0)
    monkeypatch.setattr(work, "LONG", 0)
    r = client.get("/api/paths")
    assert r.status_code == 409 and r.json["seconds"] >= 0 and "go_on" in r.json["error"]
    r = client.get("/api/paths?go_on=true")
    assert r.status_code == 200 and len(r.json["pairs"]) == 12
    assert client.get("/api/paths").status_code == 200                   # known by now
    assert client.get("/api/paths?go_on=perhaps").status_code == 400


def test_a_threads_next_work_is_not_the_last_requests(tmp_path):
    cfg = Config(backend="demo", exclude_file=str(tmp_path / "x.json"), compromised_file=str(tmp_path / "c.json"),
                 sessions_dir=str(tmp_path / "s"), live_dns=False)
    client = create_app(cfg).test_client()
    assert client.get("/healthz").status_code == 200 and work.current() is None


def certificates(folder):
    env = {**os.environ, "CERT_DIR": str(folder), "P12_PASS": "test-only"}
    make = os.path.join(ROOT, "scripts", "make-certs.sh")
    for command in ([make, "ca"], [make, "server", "localhost"], [make, "client", "tester"],
                    ["openssl", "pkcs12", "-in", f"{folder}/tester.p12", "-nodes", "-passin", "env:P12_PASS",
                     "-out", f"{folder}/tester.pem"]):
        subprocess.run(command, check=True, capture_output=True, env=env)


@pytest.mark.skipif(sys.platform != "linux", reason="what the server tells over TLS on Linux")
def test_cancelled_searches_leave_gunicorn_free(tmp_path):
    # One worker, mutual TLS, as shipped. More cancelled searches than it has threads; then it answers.
    certs = tmp_path / "certs"
    certificates(certs)
    with open(tmp_path / "conn.log", "w") as fh:
        for f in hard_case():
            fh.write(json.dumps({"ts": f.start, "uid": "C1", "id.orig_h": f.src, "id.orig_p": f.sport, "id.resp_h": f.dst,
                                 "id.resp_p": f.dport, "proto": "tcp", "duration": f.end - f.start, "orig_bytes": 100,
                                 "resp_bytes": 100, "conn_state": "SF", "history": "ShADFf", "orig_pkts": 2,
                                 "orig_ip_bytes": 200, "resp_pkts": 2, "resp_ip_bytes": 200}) + "\n")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "TB_BACKEND": "case", "TB_CASE_PATHS": str(tmp_path / "conn.log"), "TB_WORKERS": "1",
           "TB_PORT": str(port), "TB_TLS_CERT": str(certs / "server.crt"), "TB_TLS_KEY": str(certs / "server.key"),
           "TB_TLS_CLIENT_CA": str(certs / "ca.crt"), "TB_LIVE_DNS": "false", "TB_EXCLUDE_FILE": str(tmp_path / "x.json"),
           "TB_COMPROMISED_FILE": str(tmp_path / "c.json"), "TB_SESSIONS_DIR": str(tmp_path / "s")}
    context = ssl.create_default_context(cafile=str(certs / "ca.crt"))
    context.check_hostname = False
    context.load_cert_chain(str(certs / "tester.pem"))
    server = subprocess.Popen([sys.executable, "-m", "gunicorn", "-c", "gunicorn.conf.py"], cwd=ROOT, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        def ready():
            assert server.poll() is None, server.stdout.read()
            with suppress(OSError, http.client.HTTPException):
                return get(port, "/healthz", context=context).getresponse().status == 200
        until(ready, within=30)
        for minutes in range(1, 25):                                     # as many different searches
            get(port, HARD.replace("20m", f"{minutes}m"), context=context).close()
        conn = get(port, HARD, context=context)
        time.sleep(0.5)
        started = time.monotonic()
        with get(port, "/healthz", context=context).getresponse() as r:
            assert r.status == 200
        assert time.monotonic() - started < 2
        conn.close()
        time.sleep(1.5)
        def used():
            with open(f"/proc/{server.pid}/task/{server.pid}/children") as fh:
                [worker] = fh.read().split()
            with open(f"/proc/{worker}/stat") as fh:
                return sum(map(int, fh.read().rsplit(")", 1)[1].split()[11:13])) / os.sysconf("SC_CLK_TCK")
        before = used()
        time.sleep(1)
        assert used() - before < 0.3, "nothing is searched any more"
    finally:
        server.terminate()
        server.wait(40)
        server.stdout.close()
